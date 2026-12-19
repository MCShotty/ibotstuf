# `ibotstuf` — Unified Clean-Room Reverse Engineering & Compiler Parity for Intel iBOT (`ibtpgo64.dll`)

Unified, GitHub-ready repository merging upstream **`MCShotty/ibotstuf`** (commit `d6bdb7f`, Reconstructions `1`–`802`) with the **Reconstructions `803`–`806`** architecture, binary anatomy, SEH unwind, `apo.config` decoder, Mono miss-writer parity, documentation, and packaging suite.

Intel's **Binary Optimization Tool (iBOT)** is a post-link, profile-guided binary translator shipped inside the Intel Platform Performance Package (IPPP `v26.08.100.3`). It injects `ibtpgo64.dll` (`v1.0.10072.1125`) into commercial Windows x64 executables and DLLs, fetches pre-recorded hardware Last Branch Record (LBR) profiles over `\\.\pipe\bt_ipc`, disassembles hot functions with Intel XED, optimizes them through an embedded LLVM `19.1.7` BOLT + `AngelFire` pipeline, synthesizes Windows x64 SEH unwind tables, caches translated code in `%LOCALAPPDATA%\ibt`, and redirects live function entry points via 5-byte `E9 <rel32>` jumps.

> **Methodology & Scope**
> - **Static, Unicorn & Wine-SEH verification**: Binary landmarks, `.pdata` zone boundaries, MSVC RTTI vtables, `skr-ipc` FlatBuffers schemas, `AGLF` v4.0 cache framing, and compiler/unwind parity proofs were verified via static PE/XED/UNWIND inspection, Unicorn x86-64 emulation of `ibtpgo64.dll` native routines (`0x34000`, `0x569d0`, `0x1fd8ae`, `0x175ef0`–`0x18ac01`, `0x14f410`, `0xe1ba0`), and Wine 10 `ntdll.dll` `RtlVirtualUnwind` testing (`96` dispatches, `2,124` boundary checks, `0` register differences across all 20 Win64 registers). Bare-metal Windows 11 Ring-0 Thread Director / PMU LBR hardware capture on physical Arrow Lake or Panther Lake silicon is outside this Linux verification environment.
> - **July 2026 retail DLL vs. March 2026 reviewer build**: Every RVA, SHA-256 digest, and retail lockout proof targets the July 2026 retail `ibtpgo64.dll` (`v1.0.10072.1125`, built `2026-07-13`, shipped in IPPP `v26.08.100.3`). The March 2026 Geekbench 6 `+1,366%` (`~14.6x`) vectorization jump analyzed by Primate Labs came from an earlier pre-lockout reviewer build; in retail `v1.0.10072.1125`, `geekbench_avx2.exe` is removed from the 57-stem preset whitelist and `DoVect` remains `0` across all presets.
> - **Zone 12 LLVM backend scope**: Zones 1–11 (Intel host runtime, `skr-ipc`, `AGLF` cache, XED discovery, 23-site pass dispatcher, BOLT/AngelFire passes, and `AngelFireVect` IR lifting helpers) are mapped at the function and pass level. Zone 12 (`0x0879000..0x16ecc00`, `15,154,176` B raw / `14,463,208` B `.pdata`-summed) is upstream LLVM `19.1.7` `SelectionDAG`/CodeGen/analysis linked for the `AngelFireVect` IR backend and is indexed at the `.pdata` symbol/zone level rather than re-implemented pass-by-pass.
> - **No proprietary binaries**: Zero Intel IPPP proprietary binaries (`ibtpgo64.dll`, `apo.config`, `ipf_cmp.dll`, etc.) are included in this repository. All unit tests run on synthetic fixtures and clean-room models.

---

## Repository Map (Reconstructions 1–806)

| Path | Contents |
| :--- | :--- |
| `README.md` | Unified overview, methodology & scope, directory map, and quickstart commands |
| `pyproject.toml` | Package metadata (`ibotstuf` `0.806.0`) and optional `[audit]` dependencies (`pefile`, `capstone`, `unicorn`) |
| `ibot/reference/` | Core clean-room Python library for Reconstructions 1–806, including `binary_anatomy.py`, `branch_profile_writer.py`, `pdata_unwind_index.py`, `profile_records.py`, `seh_handler_unwind.py`, `translation_metadata.py`, and all compiler/pass parity modules |
| `ibot/tools/` | Standalone CLI auditors & verification harnesses, including `decode_apo_config.py`, `audit_ibtpgo_binary_anatomy.py`, `audit_package_mono_miss_writer.py`, `check_translated_handler_unwind.py`, and `audit_package_mono_compiler_intake.py` (with the `skipdata_keys` invariance patch already applied) |
| `ibot/tests/` | Full `unittest` suite covering Reconstructions 1–806 (`test_binary_anatomy.py`, `test_decode_apo_config.py`, `test_mono_miss_writer_and_pdata_index.py`, `test_translated_handler_unwind.py`, plus all upstream compiler-parity tests) |
| `ibot/docs/` | Upstream technical records: `OPTIMIZATION-PARITY.md` (Reconstructions 1–806), `HISTORICAL-REVIEW.md`, and `REVERSE-ENGINEERING.md` |
| `ibot/evidence/` | Historical evidence JSON receipts, assembly/C fixtures, and scrubbed historical chapters |
| `docs/ARCHITECTURE.md` | Architectural map of IPPP `v26.08.100.3` (7 binaries), 13 `.text` zones, `apo.config`, `skr-ipc`/`AGLF` wire protocols, 23 pass sites, `PerformanceController`, and SEH/switch-table gates |
| `docs/reference/` | Indexed reverse-engineering reference docs (`INDEX.md`, `REVERSE-ENGINEERING.md`, `OPTIMIZATION-PARITY-reconstructions-803-806.md`, `UPSTREAM-BUNDLE-MANIFEST.md`) |
| `win11-validation/` | Windows 11 & Core 0 Lion Cove validation update (`IPPP 26.08.100.3`): native `ntdll.dll` unwind checks, AngelFire pass re-tests, static RE scripts, Core 0 benchmarks/CSVs, regenerated evidence JSONs, and verification reports |
| `patches/` | Archived upstream diff `audit_package_mono_compiler_intake.patch` (already applied to `ibot/tools/audit_package_mono_compiler_intake.py`) |

---

## Quick Start

### 1. Run the Full Unit Test Suite (Reconstructions 1–806)

```bash
python3 -m unittest discover -s ibot/tests -v
```

`ibot/tests/test_translated_handler_unwind.py` automatically skips the `validate_wine_unwind_receipt` check when `pefile` is not installed (`@unittest.skipUnless(_HAS_PEFILE, ...)`), while still running the full clean-room 20-register SEH unwind matrix.

### 2. Install Audit Extras (Optional)

```bash
pip install -e ".[audit]"
```

### 3. Run the Reconstructions 803–806 CLI Tools

```bash
# Self-test the Reconstruction 804 clean-room 20-register AMD64 SEH unwind matrix
python3 -m ibot.tools.check_translated_handler_unwind --self-test

# Inspect CLI options for any tool
python3 -m ibot.tools.decode_apo_config --help
python3 -m ibot.tools.audit_ibtpgo_binary_anatomy --help
python3 -m ibot.tools.check_translated_handler_unwind --help
python3 -m ibot.tools.audit_package_mono_miss_writer --help
```

### 4. Audit Extracted Local IPPP `v26.08.100.3` Binaries (Not Bundled)

```bash
python3 -m ibot.tools.decode_apo_config /path/to/apo.config --dump-dir /tmp/apo_segments --out apo_summary.json
python3 -m ibot.tools.audit_ibtpgo_binary_anatomy /path/to/ibtpgo64.dll --out ibtpgo_anatomy.json
python3 -m ibot.tools.check_translated_handler_unwind --self-test --pe /path/to/ibtpgo64.dll --out seh_report.json
```

---

## Key Reference Highlights (Reconstructions 803–806)

- **Reconstruction 803** (`ibot/reference/binary_anatomy.py`, `ibot/tools/audit_ibtpgo_binary_anatomy.py`): Full `.pdata` zone map, MSVC RTTI vtable inventory, `skr-ipc` FlatBuffers builders/validators, and `AGLF` v4.0 cache framing for `ibtpgo64.dll` `v1.0.10072.1125`.
- **Reconstruction 804** (`ibot/reference/seh_handler_unwind.py`, `ibot/tools/check_translated_handler_unwind.py`): GSWriter two-path SEH handler emission (`0x011F180`), `UNWIND_INFO` encoding, and 20-register AMD64 `RtlVirtualUnwind` parity verification.
- **Reconstruction 805** (`ibot/tools/decode_apo_config.py`): Clean-room ESIF `apo.config` LZMA_ALONE segment scanner, `IpfDecompress` decoder, and JSON policy summarizer.
- **Reconstruction 806** (`ibot/reference/pdata_unwind_index.py`, `ibot/tools/audit_package_mono_miss_writer.py`): `.pdata` symbol/unwind indexer and Mono miss-selected switch writer harness, with the `skipdata_keys` intake invariance patch pre-applied in `ibot/tools/audit_package_mono_compiler_intake.py`.
