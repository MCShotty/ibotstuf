# `ibotstuf` Complete Clean-Room Upstream Bundle — Reconstructions 803–806

Complete clean-room upstream package for [`MCShotty/ibotstuf`](https://github.com/MCShotty/ibotstuf), bundling all Python reference models, runnable CLI verifiers, unit test suites, XED `skipdata_keys` intake invariance patch, clean-room Markdown references, and the publication-ready PDF + 220-DPI benchmark figure.

## Quick Start (2-Step Apply, Test & Push)

```bash
# Step 1: Unzip the bundle next to your local MCShotty/ibotstuf clone
unzip ibotstuf-complete-upstream-bundle.zip -d ibotstuf-upstream-bundle

# Step 2: Copy ibot/ tree, apply patches idempotently, run full unittest suite, commit & push
python3 ibotstuf-upstream-bundle/apply_to_ibotstuf.py --repo /path/to/ibotstuf --commit --push
```

*(Add `--include-pdf-docs` to also copy `docs/intel-ibot-pgo-cyberpunk2077-geekbench.pdf` and `docs/figures/ibot_benchmarks_chart.png` into your clone's `docs/` folder, or omit `--commit --push` to inspect `git diff` manually before committing.)*

## Local CLI Commands to Regenerate `.json` Evidence Receipts

Once applied to your local `MCShotty/ibotstuf` clone with extracted Intel IPPP `v26.08.100.3` binaries:

```bash
# 1. Reconstruction 803: Full ibtpgo64.dll binary anatomy, RTTI, .pdata & Unicorn 0x34000 wire audit
python3 -m ibot.tools.audit_ibtpgo_binary_anatomy /path/to/ibtpgo64.dll \
  --out ibot/evidence/intel-1.0.10072.1125/ibtpgo-full-binary-anatomy.json

# 2. Reconstruction 804: Co-translated SEH handler GSWriter binding & 20-register RtlVirtualUnwind audit
python3 -m ibot.tools.check_translated_handler_unwind --self-test --pe /path/to/ibtpgo64.dll \
  --out ibot/evidence/intel-1.0.10072.1125/cleanroom-translated-handler-unwind.json

# 3. Reconstruction 805: Miss-selected Mono whole-module native writer parity (placements 0 & 1 + merge)
python3 -m ibot.tools.audit_package_mono_miss_writer /path/to/ibtpgo64.dll /path/to/tables.json \
  --members /path/to/members.json --xed-kit /path/to/xed --placement-index 0 --out /tmp/mono_base0.json
python3 -m ibot.tools.audit_package_mono_miss_writer /path/to/ibtpgo64.dll /path/to/tables.json \
  --members /path/to/members.json --xed-kit /path/to/xed --placement-index 1 --out /tmp/mono_base1.json
python3 -m ibot.tools.audit_package_mono_miss_writer /path/to/ibtpgo64.dll /path/to/tables.json \
  --members /path/to/members.json --xed-kit /path/to/xed --merge /tmp/mono_base0.json /tmp/mono_base1.json \
  --out ibot/evidence/intel-1.0.10072.1125/package-mono-miss-promotion.json

# 4. Reconstruction 806: .pdata AMD64 UNWIND_INFO 91,464-record symbol index digest
python3 -m ibot.reference.pdata_unwind_index /path/to/ibtpgo64.dll \
  --out ibot/evidence/intel-1.0.10072.1125/ibtpgo-pdata-symbol-index.json

# 5. ESIF apo.config 21-segment LZMA_ALONE policy & canceled 290K Plus forensic summary
python3 -m ibot.tools.decode_apo_config /path/to/apo.config \
  --dump-dir /tmp/apo_segments --out ibot/evidence/intel-1.0.10072.1125/apo-config-policy-summary.json
```

## Bundle File Manifest & Verified SHA-256 Digests

| Archive Path | Size (Bytes) | SHA-256 Digest |
| :--- | ---: | :--- |
| `ibot/reference/binary_anatomy.py` | `35,410` | `7212f37dae602af2df54bf391f087b4bdd0d68bb44ffecc2210aef5009a14f08` |
| `ibot/reference/pdata_unwind_index.py` | `12,158` | `081ed919710efd4aaebdda3725f63a09431d7cd4f95c9f9209e98846938c684b` |
| `ibot/reference/seh_handler_unwind.py` | `24,912` | `c731cdc216a73eb8dae87779cfa159ba2620bb213ce1b8d9b794fc9e1aeff14c` |
| `ibot/tools/audit_ibtpgo_binary_anatomy.py` | `12,728` | `f0c001ad9d47812d88a6c4c78bf6a7a9cb87ee311cfe79aa58176764db145a50` |
| `ibot/tools/audit_package_mono_miss_writer.py` | `14,999` | `0b38df1d28c5c8de333503fca23343fc55ee19acdb5aab69fc932ef2e8dfc63b` |
| `ibot/tools/check_translated_handler_unwind.py` | `4,811` | `264047983f852082c2c1bd1860f3be2475a511efac58831f801ce51b3c6fe774` |
| `ibot/tools/decode_apo_config.py` | `11,423` | `8afb39ba09abd1df51ffe5c6f9fb0036cc3ee467c4a0d6992634c24ec06aa245` |
| `ibot/tests/test_binary_anatomy.py` | `18,373` | `bf77cf88fbe09e903ebd0e4575c93baed7be96bfc8c8f62e944238622ca8f939` |
| `ibot/tests/test_decode_apo_config.py` | `6,235` | `f39ebf0429e9123deb0fc904ef81dcb162b88aa34a4ca94551329645142bcf7d` |
| `ibot/tests/test_mono_miss_writer_and_pdata_index.py` | `6,620` | `1e39ae219d7b2eae64df7a1e5bb85c07dd2c5aedbbdeefe5ab1df2257fa32fe6` |
| `ibot/tests/test_translated_handler_unwind.py` | `9,184` | `c499320accc2f5c8a81d294973b70f3ec1ee557c8ff48ab33c95eb22c3748127` |
| `ibot/docs/REVERSE-ENGINEERING.md` | `36,028` | `a80f070b59389c50c46f7fbab5c328e28f2db2da17a8316f33c62f341070f0e1` |
| `ibot/docs/PGO-CYBERPUNK2077-GEEKBENCH6.md` | `49,952` | `a4722f9c5b462e3eb1f88aa88f9a96f66a7069e0dff2d4879e222ed4a712a7ee` |
| `docs/intel-ibot-pgo-cyberpunk2077-geekbench.pdf` | `609,508` | `92e1adee55ae9e6f40ecc7dfc71dc8d806367d49d7c3725c3d0f8586581ece04` |
| `docs/figures/ibot_benchmarks_chart.png` | `313,111` | `6d2b0158fa5f4705d343a4728996072d7defbee005770ea6384f8256613a4a63` |
| `patches/audit_package_mono_compiler_intake.patch` | `669` | `b51f0ce05c59c556641fa974df7e0fb6ffd3231818634eb7aa706ff1b9054e5e` |
| `patches/OPTIMIZATION-PARITY-reconstructions-803-806.md` | `6,158` | `b69baa8a04177e7a398f39439da632c5e73f9dcbd8889d067d7dcdad3b6b9f8d` |
| `apply_to_ibotstuf.py` | `6,884` | `2fa3eccf6813e97bf70524ee37b9e99e92689304f17bafba03df547ad7b6042c` |
| `README-UPSTREAM.md` | *(manifest)* | *(this manifest file)* |
