# rulegen: LLM-drafted Suricata rules, validated by Suricata

`rulegen.py` asks a local language model for a Suricata rule that detects a
security finding (for example a CVE description), then checks the rule with
Suricata itself:

1. **Load test**: `suricata -T` with only that rule. If it fails, Suricata's
   error message goes back to the model with a request to fix the rule.
2. **Behaviour test**: the rule must alert on an attack pcap and must not
   alert on benign pcaps. A rule that misses the attack, or is too broad, also
   goes back to the model.
3. **Lint**: warnings for slow or noisy patterns (no `content`, no `flow`,
   blocking actions).

Rules that pass are written to `draft.rules`. They are **drafts**: nothing is
deployed, and a person must review each rule before it is used. Passing the
pcap tests shows the rule matches these samples, not that it is complete or
free of false positives on real traffic.

The model runs locally with [Ollama](https://ollama.com); nothing is sent to
an external service.

## Model

The default model is `wagonbomb/sigmashift-suricata-v1` from Hugging Face
(Mistral-7B fine-tuned on Emerging Threats Open rules, Apache-2.0, 4.4 GB
GGUF). Its card reports only structural checks (parentheses, `msg`, `sid`);
this tool adds the checks that matter: does Suricata load the rule, and does
it detect the attack without firing on normal traffic.

```sh
# download, then check the file against the sha256 shown on the model page
curl -LO https://huggingface.co/wagonbomb/sigmashift-suricata-v1/resolve/main/sigmashift-suricata-v1-q4km.gguf
sha256sum sigmashift-suricata-v1-q4km.gguf
# a665c8051bf1df121fe17b0dda7977b6a07bcbf02d838b96d32491eb8bff26a3

# register with Ollama, using the Modelfile in this directory
cp scripts/rulegen/Modelfile .
ollama create sigmashift-suricata:v1-q4km -f Modelfile
```

Use `scripts/rulegen/Modelfile`, not the `Modelfile.q4km` from the model
repo. That one sets no prompt template, so Ollama sends the bare prompt:
the system instructions are dropped and the model does not get the Mistral
`[INST] ... [/INST]` format it was fine-tuned with. The Modelfile here is
the same file with that template added.

### Hardware and speed

The model is a 4.4 GB Q4_K_M quantisation of a 7B model. Ollama uses an
NVIDIA GPU through CUDA when one is found and puts as many layers on it as
fit; the rest run on the CPU. Check with `ollama ps` (the PROCESSOR column)
or the `offloaded N/33 layers to GPU` line in the Ollama server log.

Measured on a laptop with a GTX 1650 (4 GB): 19 of 33 layers on the GPU,
about 5 tokens per second, so one rule takes about 100 seconds. Loading the
model the first time takes a few minutes more. A full run of the four
example findings takes 10 to 25 minutes, depending on how many repair
attempts are needed. A GPU with 6 GB or more holds the whole model and is
several times faster.

### What to expect from the model

First tests show why the validation steps are needed. Asked about
Log4Shell, the model produced a well-formed rule that

- matched the example string from the finding literally
  (`content:"${jndi:ldap://host/a}"`), so it would miss real exploits that
  use another host;
- reused the sid and metadata of an existing Emerging Threats rule, a sign
  that it partly recalls its training data.

`rulegen.py` replaces the sid with its own and sends a rule that does not
alert on the attack pcap back to the model. The Zeek script it writes is
ignored.

Any other Ollama model can be used with `--model`.

## Run

```sh
python3 scripts/rulegen/gen_test_pcaps.py /tmp/rulegen-pcaps
python3 scripts/rulegen/rulegen.py \
    --findings scripts/rulegen/findings.json --pcap-dir /tmp/rulegen-pcaps \
    --suricata src/suricata --config suricata.yaml --home-net '[10.0.0.2/32]' \
    --out /tmp/rulegen-out
```

`findings.json` lists the findings: an id, the finding text, an attack pcap
and benign pcaps. The included examples are four well-known web exploits
(Log4Shell, Shellshock, Apache CVE-2021-41773, Spring4Shell) with synthetic
pcaps from `gen_test_pcaps.py`; the benign pcap contains look-alike requests
(`/cgi-bin/` without an exploit, form posts with `class=` parameters,
URL-encoded paths).

Generated rules get sids from `--sid-base` (default 9100000), outside the
ml-detect plugin's range (9000000-9000099).

## Output

- `report.md`: per finding, every attempt with the rule, Suricata's error or
  the alert counts, and the verdict
- `report.json`: the same, for scripts
- `draft.rules`: the rules that passed, as drafts to review

## Files

- `rulegen.py`: the generate and validate loop (Python standard library only)
- `gen_test_pcaps.py`: writes the example attack and benign pcaps
- `findings.json`: the example findings
- `Modelfile`: Ollama model definition with the prompt template

## Results so far

First full run with `sigmashift-suricata:v1-q4km` on a GTX 1650 (19 of 33
layers on the GPU), three attempts per finding: **0 of 4 findings produced
a rule that passed.** The model's rules kept misspelling keywords and
values (`flow:estaablished`, `pipeline.fiRST.pattern`), so Suricata
refused to load them, and the repair prompts did not fix the typos. The
validation did its job: no broken rule reached `draft.rules`. Whether the
typos come from the model or from the Q4 quantisation is not known yet;
trying another model with `--model` is the next step.

## Limitations

- The pcap tests show that a rule matches these samples. They do not show
  that it catches other variants of the attack (encodings, other headers,
  obfuscation such as `${${lower:j}ndi:`), or that it stays quiet on real
  traffic. Review every rule, and test it on more traffic before use.
- The model follows the style of Emerging Threats rules it was trained on
  and can copy their sids, references and metadata. Check references
  before keeping them.
- The example pcaps are synthetic and small: one request per attack and
  eight benign requests.
