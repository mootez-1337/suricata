#!/usr/bin/env bash
#
# Adversarial robustness sweeps for the ml-detect behavioural detectors.
#
# Measures where an attacker who tunes the traffic evades each detector, by
# generating synthetic pcaps (advgen.py) across a parameter and recording
# whether the matching signature fires.
#
#   beacon   interval jitter (cv) vs detection       (sid 9000012)
#   dga      distinct high-entropy domains vs detect  (sid 9000013)
#   dga      per-label entropy vs detection           (sid 9000013)
#
# Run from the Suricata source root after building with --enable-ml-detect:
#   scripts/ml-eval/sweep.sh [out_dir]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(pwd)"
SURI="$ROOT/src/suricata"
PLUGIN="$ROOT/plugins/ml-detect/.libs/ml-detect.so"
RULES="$ROOT/plugins/ml-detect/ml-detect.rules"
OUT="${1:-$HERE/results}"; mkdir -p "$OUT"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

fired() { # $1 pcap, $2 sid, rest extra suricata args
  local pcap="$1" sid="$2"; shift 2
  rm -f "$TMP/eve.json"
  "$SURI" -c suricata.yaml -r "$pcap" -l "$TMP" -S "$RULES" \
    --set plugins.0="$PLUGIN" "$@" --runmode single -k none >/dev/null 2>&1
  local c; c=$(grep -c "\"signature_id\":$sid" "$TMP/eve.json" 2>/dev/null)
  [ "${c:-0}" -ge 1 ] && echo 1 || echo 0
}

echo "target_cv,actual_cv,detected" > "$OUT/beacon.csv"
for cv in 0 0.05 0.10 0.15 0.20 0.25 0.30 0.35 0.40 0.50; do
  det=0
  for s in $(seq 1 10); do
    acv=$(python3 -I "$HERE/advgen.py" beacon "$TMP/b.pcap" "$cv" "$s")
    d=$(fired "$TMP/b.pcap" 9000012 --set ml-detect.beacon.min-sizes=0)
    det=$((det+d)); echo "$cv,$acv,$d" >> "$OUT/beacon.csv"
  done
  echo "beacon target_cv=$cv -> $det/10"
done

echo "n_domains,detected" > "$OUT/dga_count.csv"
for n in 1 2 4 6 8 9 10 11 12 14 16 18; do
  python3 -I "$HERE/advgen.py" dga-count "$TMP/d.pcap" "$n"
  d=$(fired "$TMP/d.pcap" 9000013); echo "$n,$d" >> "$OUT/dga_count.csv"
  echo "dga n=$n -> $d"
done

echo "alphabet_k,mean_entropy,detected" > "$OUT/dga_entropy.csv"
for k in 2 4 6 8 10 12 14 16 20 24 32; do
  ent=$(python3 -I "$HERE/advgen.py" dga-entropy "$TMP/d.pcap" "$k" 7)
  d=$(fired "$TMP/d.pcap" 9000013); echo "$k,$ent,$d" >> "$OUT/dga_entropy.csv"
  echo "dga k=$k entropy=$ent -> $d"
done
echo "results in $OUT"
