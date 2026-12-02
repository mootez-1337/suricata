# ml-detect

Behavioural detection plugin: scores every flow record with a gradient boosted
tree model compiled to C, and adds the `ml.score` rule keyword.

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
| `ml-detect.c` | the plugin: EVE hook, feature extraction, host tables, `ml.score` |
| `ml_model.c`, `ml_model.h` | the model, **generated** by `onnx2c.py`; do not edit |
| `onnx2c.py` | compiles a LightGBM ONNX export into dependency-free C |
| `model-card.json` | model card: feature order, training data, metrics, thresholds (`tiers`) |
| `ml-detect.rules` | example rule (sid 9000010) |

## Regenerating the model

The ONNX model and the training pipeline live in the suricata-ml project.
After retraining:

```sh
python3 -I onnx2c.py /path/to/gbdt_eve_vN.onnx -o ml_model.c
```

The feature order in `ml-detect.c` (`EveVector`) must match the
`features` list of the model card.
