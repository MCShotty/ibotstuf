# iBOT reconstruction

The recovery starts from the surviving task evidence and offline models
for graph normalization, inliner scheduling, and indirect promotion.
[Optimization parity](docs/OPTIMIZATION-PARITY.md)
tracks the reconstructions and the remaining comparisons with Intel.

The model uses the Python 3.12 standard library. From the Git checkout root,
run the verification cases with:

```sh
python3 -m unittest discover -s ibot/tests -v
```

The Intel dispatch audit uses pefile, Capstone, and GNU objdump. It checks the
official reference DLL's SHA-256 before analyzing its dispatcher and writes
the verified pass sites to JSON. The inliner and promotion audits also use
Unicorn to check isolated instruction spans with synthetic block and profile objects.
[Reference acquisition and
analysis](docs/OPTIMIZATION-PARITY.md#reconstruction-2--official-intel-reference-and-pass-order)
