# iBOT reconstruction

The recovery starts from the surviving task evidence and a small offline
model for graph normalization. [Optimization parity](docs/OPTIMIZATION-PARITY.md)
tracks the reconstructions and the remaining comparisons with Intel.

The model uses the Python 3.12 standard library. From the Git checkout root,
run the verification cases with:

```sh
python3 -m unittest discover -s ibot/tests -v
```
