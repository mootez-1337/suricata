# ml-detect evaluation tooling

Reproducible measurements for the `ml-detect` plugin: runtime overhead and the
robustness of the three behavioural detectors. All of it drives the built
Suricata binary and the plugin's own signatures — no external data or services.

Build first (from the Suricata source root):

```
./configure --enable-ml-detect && make -j$(nproc)
```

## Performance overhead — `bench.sh`

```
scripts/ml-eval/bench.sh <base.pcap> [iterations]
```

Multiplies `base.pcap` into 60× distinct flows (`flowmul.py`, unique source /24
per copy) so the per-flow GBDT scoring is actually exercised, then times
Suricata with the plugin loaded vs. not, over N iterations. Reports median
engine time, packets/s and peak RSS.

Measured on one host, flow-dense offline single-thread workload
(`results/bench.csv`):

| mode | median engine time | pps | peak RSS |
| --- | --- | --- | --- |
| plugin off | 0.40 s | 145,600 | 51 MB |
| plugin on  | 0.50 s | 116,600 | 51 MB |

~25 % more engine time / ~20 % lower throughput, ~1.7 µs/packet, ~89 µs/flow for
feature extraction + the 261-tree GBDT + the three detectors. Memory is flat —
the model is compiled into the binary.

## Adversarial robustness — `sweep.sh`

```
scripts/ml-eval/sweep.sh [out_dir]
```

Generates synthetic pcaps across a parameter (`advgen.py`) and records whether
the matching signature fires. Each curve lands on the detector's configured
threshold (`results/*.csv`):

- **beacon vs interval jitter** (sid 9000012): 10/10 detected below cv 0.15,
  falling through the detector's `beacon.max-interval-cv = 0.25` cutoff to 2/10
  at cv 0.5. An attacker who jitters the beacon interval past ~25 % evades.
- **dga vs distinct-domain count** (sid 9000013): steps on at 11 distinct
  high-entropy domains (`dga.threshold = 10`). Staying under the threshold per
  window evades.
- **dga vs per-label entropy** (sid 9000013): evades at ≤ 3.15 bits, detects at
  ≥ 3.34 bits — the `dga.min-entropy = 3.2` cutoff. A dictionary-word DGA
  (low per-label entropy) slips under it.

These are honest limits, not failures: they show the exact knob an attacker
would turn, and where to set the thresholds for a given tolerance.

## Files

- `flowmul.py` — pcap flow multiplier (pure Python, no scapy).
- `advgen.py` — adversarial pcap generator (beacon / dga-count / dga-entropy).
- `bench.sh`, `sweep.sh` — runners.
- `results/` — the CSVs behind the numbers above.
