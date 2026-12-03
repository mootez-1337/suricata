#!/usr/bin/env bash
#
# Throughput overhead of the ml-detect plugin, offline pcap mode.
#
# Compares Suricata engine time with the plugin loaded (its 6 rules active) vs.
# not loaded, on a flow-dense pcap. Reports median engine time, packets/s and
# peak RSS over N iterations.
#
# Run from the Suricata source root, after building with --enable-ml-detect:
#   scripts/ml-eval/bench.sh path/to/base.pcap [iterations]
#
# base.pcap is multiplied into distinct flows by flowmul.py so the per-flow
# GBDT scoring is actually exercised. Suricata runs with -k none (checksums
# off), which is why flowmul leaves checksums stale.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(pwd)"
SURI="$ROOT/src/suricata"
PLUGIN="$ROOT/plugins/ml-detect/.libs/ml-detect.so"
RULES="$ROOT/plugins/ml-detect/ml-detect.rules"
BASE="${1:?usage: bench.sh base.pcap [iterations]}"
N="${2:-12}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
: > "$TMP/empty.rules"

[ -x "$SURI" ] || { echo "build Suricata first (src/suricata missing)"; exit 1; }
[ -f "$PLUGIN" ] || { echo "build with --enable-ml-detect (plugin .so missing)"; exit 1; }

python3 -I "$HERE/flowmul.py" "$BASE" "$TMP/flows.pcap" 60
NPKTS=$(python3 -I -c "import struct,sys;d=open('$TMP/flows.pcap','rb').read();o=24;n=0
while o+16<=len(d):
 il=struct.unpack('>I' if d[0]==0xa1 else '<I',d[o+8:o+12])[0];o+=16+il;n+=1
print(n)")

run() { # $1 label, rest args
  local label="$1"; shift
  local out="$TMP/$label"; mkdir -p "$out"
  "$SURI" -c suricata.yaml -r "$TMP/flows.pcap" -l "$out" "$@" --runmode single -k none >/dev/null 2>&1
  local times=() peakmax=0
  for i in $(seq 1 "$N"); do
    "$SURI" -c suricata.yaml -r "$TMP/flows.pcap" -l "$out" "$@" --runmode single -k none >/dev/null 2>&1 &
    local pid=$! peak=0 hwm
    while kill -0 "$pid" 2>/dev/null; do
      hwm=$(awk '/VmHWM/{print $2}' /proc/$pid/status 2>/dev/null)
      [ -n "$hwm" ] && [ "$hwm" -gt "$peak" ] && peak=$hwm
      sleep 0.01
    done
    wait "$pid"
    times+=("$(grep -oE 'time elapsed [0-9.]+s' "$out/suricata.log" | tail -1 | grep -oE '[0-9.]+')")
    [ "$peak" -gt "$peakmax" ] && peakmax=$peak
  done
  local med; med=$(printf '%s\n' "${times[@]}" | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2}')
  local mn; mn=$(printf '%s\n' "${times[@]}" | sort -n | head -1)
  printf '%s: median=%ss min=%ss pps=%.0f peakRSS=%dMB (n=%d)\n' \
    "$label" "$med" "$mn" "$(echo "$NPKTS/$med" | bc -l)" "$((peakmax/1024))" "$N"
}

echo "pcap: $NPKTS packets"
run off -S "$TMP/empty.rules"
run on  -S "$RULES" --set plugins.0="$PLUGIN"
