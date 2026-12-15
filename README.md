# `ibotstuf` — Clean-Room Reverse Engineering & Compiler Parity for Intel iBOT (`ibtpgo64.dll`)

Intel's **Binary Optimization Tool (iBOT)** is a post-link, profile-guided binary translator shipped inside the Intel Platform Performance Package (IPPP `v26.08.100.3`). Instead of requiring source code or a developer recompile, iBOT injects `ibtpgo64.dll` (`v1.0.10072.1125`) into commercial Windows x64 executables and DLLs, fetches pre-recorded hardware Last Branch Record (LBR) profiles over a local named pipe (`\\.\pipe\bt_ipc`), disassembles hot functions with Intel XED, optimizes them through an embedded LLVM `19.1.7` BOLT + `AngelFire` pipeline, synthesizes Windows x64 SEH unwind tables, caches the result in `%LOCALAPPDATA%\ibt`, and redirects live function entry points via 5-byte `E9 <rel32>` jumps.

This repository packages the **clean-room Python reference models, runnable CLI inspection/audit tools, unit test suite, technical architecture reference, and 3-chapter deep-dive article (Markdown + PDF)** covering Reconstructions `803`–`806` of `ibtpgo64.dll` and the surrounding IPPP runtime stack.

> **Methodology & Scope**
> - **Static, Unicorn & Wine-SEH verification**: All `.pdata` zone boundaries, MSVC RTTI vtables, `skr-ipc` FlatBuffers schemas, `AGLF` v4.0 cache framing, and compiler/unwind parity proofs were verified via static PE/XED/UNWIND inspection, Unicorn x86-64 emulation of `ibtpgo64.dll` native routines (`0x34000`, `0x569d0`, `0x1fd8ae`, `0x175ef0`–`0x18ac01`, `0x14f410`, `0xe1ba0`), and Wine 10 `ntdll.dll` `RtlVirtualUnwind` testing (`96` dispatches, `2,124` boundary checks, `0` register differences across all 20 Win64 registers). Bare-metal Windows 11 Ring-0 Thread Director / PMU LBR hardware capture on physical Arrow Lake or Panther Lake silicon is outside this Linux verification environment.
> - **July 2026 retail DLL vs. March 2026 reviewer build**: Every RVA, SHA-256 digest, and retail lockout proof targets the July 2026 retail `ibtpgo64.dll` (`v1.0.10072.1125`, built `2026-07-13`, shipped in IPPP `v26.08.100.3`). The March 2026 Geekbench 6 `+1,366%` (`~14.6x`) vectorization jump analyzed by Primate Labs came from an earlier pre-lockout reviewer build; in retail `v1.0.10072.1125`, `geekbench_avx2.exe` is removed from the 57-stem preset whitelist and `DoVect` remains `0` across all presets.
> - **Zone 12 LLVM backend scope**: Zones 1–11 (Intel host runtime, `skr-ipc`, `AGLF` cache, XED discovery, 23-site pass dispatcher, BOLT/AngelFire passes, and `AngelFireVect` IR lifting helpers) are mapped at the function and pass level. Zone 12 (`0x0879000..0x16ecc00`, `15,154,176` B raw / `14,463,208` B `.pdata`-summed) is upstream LLVM `19.1.7` `SelectionDAG`/CodeGen/analysis linked for the `AngelFireVect` IR backend and is indexed at the `.pdata` symbol/zone level rather than re-implemented pass-by-pass.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `README.md` | Project overview, methodology & scope, directory map, and quickstart commands |
| `pyproject.toml` | Modern Python (`src`-layout) package metadata and optional `[audit]` dependencies (`pefile`, `unicorn`) |
| `docs/ARCHITECTURE.md` | Architectural map of IPPP `v26.08.100.3` (7 binaries), 13 `.text` zones, `apo.config`, `skr-ipc`/`AGLF` wire protocols, 23 pass sites, `PerformanceController`, and SEH/switch-table gates |
| `docs/article/` | 3-chapter technical article (`PGO-CYBERPUNK2077-GEEKBENCH6.md`, `intel-ibot-pgo-cyberpunk2077-geekbench.pdf`, and `figures/ibot_benchmarks_chart.png`) |
| `docs/reference/` | Indexed reverse-engineering reference docs (`INDEX.md`, `REVERSE-ENGINEERING.md`, `OPTIMIZATION-PARITY-reconstructions-803-806.md`, `UPSTREAM-BUNDLE-MANIFEST.md`) |
| `src/ibotstuf/` | Core clean-room Python library (`binary_anatomy.py`, `pdata_unwind_index.py`, `seh_handler_unwind.py`, `profile_records.py`, `branch_profile_writer.py`, `translation_metadata.py`) |
| `tools/` | Runnable standalone CLI inspection & audit scripts (`decode_apo_config.py`, `audit_ibtpgo_binary_anatomy.py`, `check_translated_handler_unwind.py`, `audit_package_mono_miss_writer.py`, `apply_to_ibotstuf.py`) |
| `tests/` | Self-contained `unittest` suite verifying binary anatomy, `skr-ipc` FlatBuffers, `apo.config` LZMA decoding, `.pdata` `UNWIND_INFO`, switch-table relocation gates, and 20-register SEH unwind parity |
| `patches/` | Upstream diff patches (`audit_package_mono_compiler_intake.patch`) with `patches/README.md` |

## Quick Start

### 1. Run the Unit Test Suite (Zero External Binary Dependencies)

```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -t . -v
```

Or install in editable mode (optional):

```bash
pip install -e .
# With PE/Unicorn CLI audit extras:
pip install -e ".[audit]"
```

### 2. Run the Standalone CLI Tools

Every script in `tools/` can be run directly with `PYTHONPATH=src`:

```bash
# Self-test the Reconstruction 804 clean-room 20-register AMD64 SEH unwind matrix
PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --self-test

# Inspect CLI options for any tool
PYTHONPATH=src python3 tools/decode_apo_config.py --help
PYTHONPATH=src python3 tools/audit_ibtpgo_binary_anatomy.py --help
PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --help
PYTHONPATH=src python3 tools/audit_package_mono_miss_writer.py --help
```

### 3. Audit Extracted Intel IPPP `v26.08.100.3` Binaries (When Available Locally)

```bash
# Decode ESIF apo.config (21 LZMA_ALONE segments + canceled 290K Plus fossil check)
PYTHONPATH=src python3 tools/decode_apo_config.py /path/to/apo.config \
  --dump-dir /tmp/apo_segments --out apo-config-policy-summary.json

# Audit ibtpgo64.dll anatomy, 91,464 .pdata records, 592 RTTI types, and 57 Unicorn 0x34000 vectors
PYTHONPATH=src python3 tools/audit_ibtpgo_binary_anatomy.py /path/to/ibtpgo64.dll \
  --out ibtpgo-full-binary-anatomy.json

# Build the deterministic 91,464-record .pdata UNWIND_INFO symbol index
PYTHONPATH=src python3 -m ibotstuf.pdata_unwind_index /path/to/ibtpgo64.dll \
  --out ibtpgo-pdata-symbol-index.json

# Verify SEH EHANDLER bindings & 0x21 chained cold fragments on a PE binary
PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --self-test \
  --pe /path/to/ibtpgo64.dll --out cleanroom-translated-handler-unwind.json
```

## Key Verified Landmarks (`ibtpgo64.dll` `v1.0.10072.1125`)

- **Target DLL**: `ibtpgo64.dll` (`36,988,664` bytes, SHA-256 `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`, `ImageBase = 0x180000000`).
- **Dual-Toolchain Split (`0x02089f0`)**: `91,464` `.pdata` entries = `11,709` `clang-cl` roots (`0` chained fragments) across Zones 1–5 + `51,072` MSVC PGO roots (`28,683` `UNW_FLAG_CHAININFO` cold fragments) across Zones 6–13.
- **RTTI & Compression**: `592` MSVC x64 `TypeDescriptor`s, `207` `CompleteObjectLocator`s, `207` vtables (`791` slots), including `WinCompressor` (`vt = 0x1ec2a28`) wrapping `Cabinet.dll` ordinals `(30, 31, 33, 35, 40, 43, 45)`.
- **Compiler & Unwind Parity**: Byte-identical linked code parity on Unity `mono-2.0-bdwgc.dll` (`601` functions, `1,504,272` B default / `1,503,640` B miss-selected), `zlib` (`23` functions, `43,788` B), and `xxHash`, plus `0`-difference Wine 10 `RtlVirtualUnwind` parity across `96` SEH dispatches and `2,124` boundary checks.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete architectural map and [`docs/article/PGO-CYBERPUNK2077-GEEKBENCH6.md`](docs/article/PGO-CYBERPUNK2077-GEEKBENCH6.md) for the full 3-chapter technical deep dive.
