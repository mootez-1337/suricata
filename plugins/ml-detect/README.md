# ml-detect

Behavioural detection plugin: scores every flow record with a gradient boosted
tree model compiled to C, runs three rule-based detectors (DNS tunnel, beacon,
DGA), and adds the `ml.score` and `ml.detector` rule keywords.

User documentation: `doc/userguide/plugins/ml-detect.rst`.

## Build

```sh
./autogen.sh
./configure --enable-ml-detect
make
```

## Files

| file | what |
|---|---|
| `ml-detect.c` | the plugin: EVE and flow hooks, feature extraction, host tables, keywords |
| `ml-behav.c`, `ml-behav.h` | DNS tunnel, beacon and DGA detectors |
| `ml_model.c`, `ml_model.h` | the model, **generated** by `onnx2c.py`; do not edit |
| `onnx2c.py` | compiles a LightGBM ONNX export into dependency-free C |
| `model-card.json` | model card: feature order, training data, metrics, thresholds (`tiers`) |
| `ml-detect.rules` | example rules (sids 9000010-9000013) |

## Regenerating the model

The ONNX model and the training pipeline live in the suricata-ml project.
After retraining:

```sh
python3 -I onnx2c.py /path/to/gbdt_eve_vN.onnx -o ml_model.c
```

The feature order in `ml-detect.c` (`EveVector`) must match the
`features` list of the model card.

## Tests

suricata-verify tests live in the suricata-verify repository, branch
`ml-detect-tests` (tests `ml-detect-*`: DNS tunnel, beacon, DGA, flow scoring,
keywords, and invalid keyword values). They load the plugin from the build
tree, so build first, then from the Suricata source directory:

```sh
python3 ../suricata-verify/run.py ml-detect
```

They are skipped when the plugin was not built.

## Related

`scripts/rulegen/` drafts signature rules with a local LLM and validates
them with Suricata (load test and pcap tests). It is separate from this
plugin: the plugin detects behaviour, rulegen helps write signatures.
