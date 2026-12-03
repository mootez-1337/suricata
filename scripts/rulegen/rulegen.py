#!/usr/bin/env python3
"""Draft Suricata rules with a local LLM, then validate them with Suricata.

    rulegen.py --findings findings.json --pcap-dir PCAPS --out OUTDIR
               [--model sigmashift-suricata:v1-q4km] [--suricata suricata]
               [--config suricata.yaml] [--attempts 3] [--sid-base 9100000]

For each finding (a CVE or threat description):

  1. ask the model (Ollama, local) for a rule and extract it
  2. normalise it: one rule, sid assigned from --sid-base, rev set
  3. load test: suricata -T with only this rule; on failure the error is
     sent back to the model and a fix is requested, up to --attempts
  4. behaviour test: the rule must alert on the finding's attack pcap and
     must not alert on any of its benign pcaps
  5. lint: warnings for patterns that tend to be slow or noisy

Results go to OUTDIR/report.md and OUTDIR/report.json. Rules that pass are
written to OUTDIR/draft.rules, marked as drafts: they are not deployed, and
a person must review them before use.

Only the Python standard library is needed. The model runs locally through
the Ollama HTTP API (default http://127.0.0.1:11434); nothing leaves the
machine.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ACTIONS = ("alert", "drop", "reject", "pass", "rejectsrc", "rejectdst", "rejectboth")
RULE_RE = re.compile(r"^\s*(%s)\s+\S+\s+.*\(.*\)\s*$" % "|".join(ACTIONS))


# ------------------------------------------------------------------ model
def ollama(url, model, prompt, timeout):
    req = urllib.request.Request(
        url.rstrip("/") + "/api/generate",
        data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode(),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        resp = json.load(r)
    return resp.get("response", ""), time.time() - t0


def repair_prompt(finding, rule, error):
    return (
        "Security finding:\n%s\n\nThis Suricata rule failed to load:\n%s\n\nSuricata error:\n%s\n\n"
        "Fix the rule so that it loads and still detects the finding. Output only the "
        "<suricata> block with ONE rule." % (finding, rule, error)
    )


def behaviour_prompt(finding, rule, problem):
    return (
        "Security finding:\n%s\n\nThis Suricata rule loads but %s\n%s\n\n"
        "Rewrite the rule so that it matches the exploit pattern described in the finding "
        "precisely. Use the right sticky buffer (for example http.uri, http.user_agent, "
        "http.request_body, http.header). Output only the <suricata> block with ONE rule."
        % (finding, problem, rule)
    )


# --------------------------------------------------------------- parsing
def extract_rule(text):
    """First rule line in the <suricata> block, or anywhere in the text."""
    m = re.search(r"<suricata>(.*?)(</suricata>|$)", text, re.S)
    body = m.group(1) if m else text
    body = body.replace("```suricata", "").replace("```", "")
    for line in body.splitlines():
        if RULE_RE.match(line):
            return line.strip()
    return None


def normalise(rule, sid):
    """Force our sid and a rev; leave everything else as the model wrote it."""
    rule = re.sub(r"\bsid\s*:\s*\d+\s*;", "sid:%d;" % sid, rule)
    if "sid:%d;" % sid not in rule:
        rule = rule.rstrip()[:-1].rstrip() + " sid:%d;)" % sid
    if not re.search(r"\brev\s*:\s*\d+\s*;", rule):
        rule = rule.rstrip()[:-1].rstrip() + " rev:1;)"
    return rule


def lint(rule):
    w = []
    if not re.search(r"\bcontent\s*:", rule):
        w.append("no content match: every packet of the protocol is inspected")
    if re.search(r"\bpcre\s*:", rule) and not re.search(r"\bcontent\s*:", rule):
        w.append("pcre without content: slow, no fast pattern")
    if not re.search(r"\bflow\s*:", rule):
        w.append("no flow keyword (e.g. flow:established,to_server)")
    if re.search(r"^\s*(drop|reject)", rule):
        w.append("blocking action: review before any IPS use")
    if re.search(r"\$EXTERNAL_NET\s+\S+\s+->\s+\$EXTERNAL_NET", rule):
        w.append("external to external: will rarely match")
    return w


# -------------------------------------------------------------- suricata
class Suricata:
    def __init__(self, binary, config, home_net):
        self.binary, self.config, self.home_net = binary, config, home_net

    def _run(self, rulefile, logdir, extra):
        cmd = [self.binary, "-c", self.config, "-S", rulefile, "-l", logdir, "--init-errors-fatal",
               "--set", "vars.address-groups.HOME_NET=%s" % self.home_net] + extra
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        log = ""
        lp = os.path.join(logdir, "suricata.log")
        if os.path.exists(lp):
            log = open(lp, errors="replace").read()
        return p.returncode, log + p.stdout + p.stderr

    def load_test(self, rule, workdir):
        """(ok, error text)"""
        rf = os.path.join(workdir, "test.rules")
        open(rf, "w").write(rule + "\n")
        logdir = tempfile.mkdtemp(prefix="load-", dir=workdir)
        rc, out = self._run(rf, logdir, ["-T"])
        if rc == 0 and "1 rules successfully loaded" in out:
            return True, ""
        errs = []
        for line in out.splitlines():
            if "Error:" not in line:
                continue
            e = line.split("Error:", 1)[1].strip()
            e = re.sub(r"\s*\[\w+:[\w.-]+:\d+\]$", "", e)  # [Function:file.c:line]
            e = re.sub(r" from file \S+ at line \d+", "", e)  # temp paths
            if e not in errs:
                errs.append(e)
        return False, "\n".join(errs[:4]) or "suricata -T exit code %d" % rc

    def alerts(self, rule, sid, pcap, workdir):
        """number of alerts with this sid on the pcap"""
        rf = os.path.join(workdir, "test.rules")
        open(rf, "w").write(rule + "\n")
        logdir = tempfile.mkdtemp(prefix="run-", dir=workdir)
        rc, out = self._run(rf, logdir, ["-r", pcap, "-k", "none", "--runmode", "single"])
        if rc != 0:
            raise RuntimeError("suricata failed on %s: %s" % (pcap, out[-500:]))
        n = 0
        with open(os.path.join(logdir, "eve.json")) as f:
            for line in f:
                ev = json.loads(line)
                if ev.get("event_type") == "alert" and ev["alert"].get("signature_id") == sid:
                    n += 1
        return n


# ------------------------------------------------------------------ main
def process(f, sid, a, suri, workroot):
    res = {"id": f["id"], "sid": sid, "attempts": [], "verdict": "fail"}
    workdir = tempfile.mkdtemp(prefix=f["id"] + "-", dir=workroot)
    attack = os.path.join(a.pcap_dir, f["attack_pcap"])
    benign = [os.path.join(a.pcap_dir, b) for b in f.get("benign_pcaps", [])]
    prompt = f["finding"]
    for attempt in range(1, a.attempts + 1):
        text, secs = ollama(a.ollama, a.model, prompt, a.timeout)
        raw = extract_rule(text)
        step = {"attempt": attempt, "seconds": round(secs, 1), "raw": raw}
        res["attempts"].append(step)
        if raw is None:
            step["result"] = "no rule in model output"
            step["output"] = text[:2000]
            prompt = f["finding"] + "\n\nOutput the <suricata> block with ONE complete rule."
            continue
        rule = normalise(raw, sid)
        step["rule"] = rule
        ok, err = suri.load_test(rule, workdir)
        if not ok:
            step["result"] = "load failed"
            step["error"] = err
            prompt = repair_prompt(f["finding"], rule, err)
            continue
        hits = suri.alerts(rule, sid, attack, workdir)
        fps = {os.path.basename(b): suri.alerts(rule, sid, b, workdir) for b in benign}
        step.update(attack_alerts=hits, benign_alerts=fps, lint=lint(rule))
        if hits == 0:
            step["result"] = "no alert on the attack pcap"
            prompt = behaviour_prompt(f["finding"], rule, "does not alert on the exploit traffic:")
            continue
        if any(fps.values()):
            step["result"] = "alerts on benign traffic"
            prompt = behaviour_prompt(f["finding"], rule, "also alerts on normal traffic (too broad):")
            continue
        step["result"] = "pass"
        res.update(verdict="pass", rule=rule, lint=step["lint"])
        break
    return res


def write_report(out, results, a):
    json.dump(results, open(os.path.join(out, "report.json"), "w"), indent=1)
    with open(os.path.join(out, "draft.rules"), "w") as rf:
        rf.write("# DRAFT rules generated by %s and validated by rulegen.py.\n" % a.model)
        rf.write("# Loading and pcap tests passed. NOT reviewed: a person must review every rule\n")
        rf.write("# before use.\n")
        for r in results:
            if r["verdict"] == "pass":
                rf.write("\n# %s\n%s\n" % (r["id"], r["rule"]))
    L = ["# Rule generation report", "", "Model: `%s` (local, Ollama). Attempts per finding: %d." % (a.model, a.attempts), "",
         "| finding | verdict | attempts | final rule loads | attack alerts | benign alerts | lint |",
         "|---|---|---|---|---|---|---|"]
    for r in results:
        last = r["attempts"][-1] if r["attempts"] else {}
        L.append("| %s | **%s** | %d | %s | %s | %s | %s |" % (
            r["id"], r["verdict"], len(r["attempts"]),
            "yes" if "attack_alerts" in last else "no",
            last.get("attack_alerts", "-"),
            sum(last.get("benign_alerts", {}).values()) if "benign_alerts" in last else "-",
            "; ".join(last.get("lint", [])) or "-"))
    for r in results:
        L += ["", "## %s (sid %d): %s" % (r["id"], r["sid"], r["verdict"])]
        for s in r["attempts"]:
            L.append("")
            L.append("Attempt %d (%.0f s): %s" % (s["attempt"], s["seconds"], s.get("result")))
            if s.get("rule"):
                L += ["", "```", s["rule"], "```"]
            if s.get("error"):
                L += ["", "Suricata error:", "", "```", s["error"], "```"]
            if s.get("output"):
                L += ["", "Model output:", "", "```", s["output"][:600], "```"]
    open(os.path.join(out, "report.md"), "w").write("\n".join(L) + "\n")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--findings", required=True)
    p.add_argument("--pcap-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="sigmashift-suricata:v1-q4km")
    p.add_argument("--ollama", default="http://127.0.0.1:11434")
    p.add_argument("--suricata", default="suricata")
    p.add_argument("--config", default="suricata.yaml")
    p.add_argument("--home-net", default="[10.0.0.0/8]")
    p.add_argument("--attempts", type=int, default=3)
    p.add_argument("--sid-base", type=int, default=9100000)
    p.add_argument("--timeout", type=int, default=900, help="seconds per model call")
    p.add_argument("--only", help="comma-separated finding ids")
    a = p.parse_args()

    if shutil.which(a.suricata) is None:
        sys.exit("suricata binary not found: %s" % a.suricata)
    findings = json.load(open(a.findings))
    if a.only:
        keep = set(a.only.split(","))
        findings = [f for f in findings if f["id"] in keep]
    os.makedirs(a.out, exist_ok=True)
    workroot = tempfile.mkdtemp(prefix="work-", dir=a.out)
    suri = Suricata(a.suricata, a.config, a.home_net)
    results = []
    for i, f in enumerate(findings):
        print("[%d/%d] %s ..." % (i + 1, len(findings), f["id"]), flush=True)
        r = process(f, a.sid_base + i, a, suri, workroot)
        print("        %s after %d attempt(s)" % (r["verdict"], len(r["attempts"])), flush=True)
        results.append(r)
        write_report(a.out, results, a)
    n = sum(r["verdict"] == "pass" for r in results)
    print("%d/%d findings produced a validated draft rule; see %s" % (n, len(results), os.path.join(a.out, "report.md")))


if __name__ == "__main__":
    main()
