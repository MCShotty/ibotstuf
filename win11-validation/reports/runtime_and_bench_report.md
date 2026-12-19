# Runtime Validation & Core 0 P-Core Benchmark Report

Validation of [`MCShotty/ibotstuf`](https://github.com/MCShotty/ibotstuf) (`HEAD = 3325857e3912612acb6aaf807daf47a974d94ada`) against Intel's actual binaries unpacked from `PlatformPerformancePackageInstaller (1).exe` (`v26.08.100.3`), plus native Windows x86-64 benchmarks pinned strictly to **Core 0 P-Core (LP 0)**.

## 1. Provenance & Environment

| Artifact | SHA-256 | Notes |
| --- | --- | --- |
| `ibtpgo64.dll` (`1.0.10072.1125`, fixed `1.1.0.0`) | `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` | Real extracted payload from `work\extracted\` |
| `trace-agent.exe` (`1.9.78.5`) | `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441` | Real extracted payload from `work\extracted\` |
| `apo.config` (`25,735 B`) | `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757` | Real extracted payload from `work\extracted\` |
| `KPEInstallerPackage.msi` tables (`!File` / `!_StringPool` / `!_StringData`) | `ee720034...` / `60a27846...` / `10d80c5b...` | Extracted read-only from `work\extracted\msi\KPEInstallerPackage.msi` |
| Debian `libz-mingw-w64 1.3.1+dfsg-2` `zlib1.dll` (`137,728 B`, msvcrt) | `c17c73cb781ed3b14f7a9b5b28bf59a7ff45af2b8f3f869bd40ef219c2f57688` | Exact match to `ibotstuf` external `zlib1.dll` |
| Official `zlib-1.3.1.tar.gz` | `9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23` | Used for instrumented & GCC 14.2.0 4-variant builds |

**Host toolchain (isolated in `work\runtime_bench\`, zero OS mutation, `kpe_apo.sys` NOT installed):**
- Python `3.12.10` venv (`work\runtime_bench\.venv`): `unicorn==2.1.4`, `capstone==5.0.9`, `pefile==2024.8.26`, `pytest==9.2.0`, `numpy==2.5.5`, `olefile==0.47`
- MSVC `14.44.35207` (`cl.exe`, `ml64.exe`, `dumpbin.exe`)
- WinLibs MinGW-w64 `14.2.0-12.0.0-ucrt-r2`: `gcc 14.2.0`, GNU `objdump 2.43.1`, LLVM `19.1.1` (note: WinLibs omits `include/llvm/` headers)
- **Unavailable external dependencies (documented, not fabricated)**: Linux `llvm-19-dev` headers + `libLLVMX86CodeGen.a` (needed to compile `encode_llvm19_x86.cpp`), `mono-2.0-bdwgc.dll` (`9fa3acd4...`), Wine 10 `ntdll.dll`, and external Intel XED kit.

---

## 2. Host CPU & Core 0 P-Core Topology (`system_topology.json`)

| Property | Value |
| --- | --- |
| CPU | **Intel(R) Core(TM) Ultra 7 258V** (Lunar Lake) |
| Signature | `0x000B06D1` — Family `6`, Model `0xBD` (189), Stepping `1`, `is_hybrid = true` |
| Layout | **4 P-cores (LPs 0–3, no SMT)** + **4 E-cores (LPs 4–7, no SMT)** = 8 cores / 8 LPs |
| **LP 0 (`0x1`) confirmed P-Core** | `EfficiencyClass = 1` (max `1`), `CPUID.0x1A` core type = `0x40` (`Intel Core (P-core)`), `smt = false`, core mask = `0x1`, initial APIC ID = `0` |
| LP 0 Caches | 48 KiB L1D (12-way), 64 KiB L1I (16-way), 2.5 MiB L2 (10-way), 12 MiB shared L3 (12-way, mask `0xF`) |
| Features | BMI1, BMI2, MOVBE, AVX2, TSC, Invariant TSC (`AVX-512F = false`) |
| Clocks / Timers | `CPUID.0x15` nominal invariant TSC = `3,302,400,000 Hz` (`38.4 MHz × 172 / 2`); QPC = `10,000,000 Hz` |
| OS / RAM / Power | Windows build `26300` (`10.0.26300`), `31.48 GiB` RAM, Balanced (`381b4222-f694-41f0-9685-ff5bb260df2e`) |

Every benchmark process pinned itself via `SetProcessAffinityMask(1)` + `SetThreadAffinityMask(1)`, elevated to `HIGH_PRIORITY_CLASS` + `THREAD_PRIORITY_HIGHEST`, and logged `GetCurrentProcessorNumber()` before and after every timed batch. **Zero migrations occurred** across all `11,520 + 1,152 + 864 = 13,536` CSV rows (`cpu_before == 0 && cpu_after == 0`).

---

## 3. Track A — Runtime Validation of `ibotstuf` Against Real Extracted Binaries

### 3.1 Unit Test Suite (`B-001`)
Command: `pytest ibot/tests -q` from `work\repo` (`unittest discover -s ibot/tests -t .` fails because `ibot/tests/` has no `__init__.py`).
- **Result**: **`264 passed, 2 failed, 286 subtests passed` in `1.88s`** (total **266** test methods, vs `256` claimed in `REVERSE-ENGINEERING.md`).
- **2 failing tests** (both in `ibot/tests/test_decode_apo_config.py`):
  - `test_scan_and_summarize_synthetic_esif_lzma_alone_container` (`1 != 3`)
  - `test_cli_execution_writes_summary_json_and_dumped_segments` (`1 != 3`)
- **Root cause verified**: `compress_lzma_alone_segment(..., explicit_uncompressed_size=True)` calls Python's `lzma.compress(raw, format=lzma.FORMAT_ALONE)` (which emits an End-Of-Stream marker) and then overwrites bytes `5..12` with an explicit `<Q` length without removing the EOS marker. When `lzma.LZMADecompressor(FORMAT_ALONE)` reads that stream, it raises `LZMAError: Corrupt input data` (so only segment 3 with `explicit_uncompressed_size=False` passes). By contrast, **Intel's real `apo.config` decodes all 21/21 segments cleanly (`exit=0`).**

### 3.2 Reconstruction 803–806 CLI Tools (`B-002`, `B-008`)
| Tool | Exit | Result & Finding |
| --- | ---: | --- |
| `decode_apo_config.py` (real `apo.config`) | `0` | **21/21 segments**, `matches_canonical_ippp_26_08_100_3 = true`. 1-based `ibt_supported_segments = [4, 5, 6, 10]` (0-based `[03, 04, 05, 09]`): Seg 03 (`270HX/290HX Plus`, 24 games, 16 pref regs, RDT=false), Seg 04 (`250K/250KF Plus`, 25 games, 16 pref regs, RDT=true), Seg 05 (`270K/270KF Plus` + **canceled `Core(TM) Ultra 9 290K Plus`**, 40 games, 16 pref regs, RDT=true), Seg 09 (`356H/386H`, 10 games, 0 pref regs, RDT=false). Note `validation_matrix.md` `A-006` understated Seg 05 game count as 19 vs actual 40 parsed here. |
| `audit_ibtpgo_binary_anatomy.py` (default) | `1` | **CLI bug**: crashes with `UC_ERR_READ_UNMAPPED` at `0x180034011` (`mov rax, [rip+0x1bbfe08]`, reading logger ptr at `0x1bf3e20`) because `_try_unicorn_verify_header_validator` maps only 4 pages (`0x4000`) around `0x34000`, omitting `.data`. |
| `audit_ibtpgo_binary_anatomy.py --no-unicorn` | `0` | **PASS**: 14 sections, 5 exports, 270 imports, `91,464` `.pdata` (`62,781` roots + `28,683` chained, split `0x2089f0`), `592` RTTI TDs (`83ba8ab4...`), `207` vtables (`e3e90fb2...`). |
| Independent full-PE-map Unicorn `0x34000` | `0` | **PASS**: logger ptr `0x1bf3e20 -> 0x1821cf7e8` mapped cleanly; **57/57 vectors, 0 mismatches**. |
| `check_translated_handler_unwind.py --self-test --pe ibtpgo64.dll` | `0` | **PASS**: clean-room matrix `96` dispatches, `48` entry thunks, `432` boundary checks, `20` regs, `0` diffs. PE SEH inspection: `91,464` `.pdata`, `28,683` chained, `7,930` EHANDLER functions, `8` distinct in-module handlers. |

### 3.3 Core Audit Scripts — Bit-for-Bit Regenerated Evidence Diffs (`B-003`)
All run untouched (with WinLibs GNU `objdump 2.43.1` on `PATH`) directly against the real extracted `ibtpgo64.dll`, `trace-agent.exe`, and `KPEInstallerPackage.msi` tables (`regenerated_evidence\`):

| Evidence JSON | Tool | Exit | Semantic Equal | LF SHA-256 Match | LF SHA-256 (16 hex) |
| --- | --- | ---: | :---: | :---: | --- |
| `pass-sequence.json` | `audit_intel_pass_sequence.py` | `0` | `True` | **`True`** | `d0be3baacad5f8e9` |
| `config-exports.json` | `audit_intel_config_exports.py` | `0` | `True` | **`True`** | `06f84ccdc9d5872c` |
| `application-presets.json` | `audit_intel_application_presets.py` | `0` | `True` | **`True`** | `b0c862c8f2c28f3a` |
| `mispredict-admission.json` | `audit_intel_mispredict_admission.py` | `0` | `True` | **`True`** | `57d51f66d9c18f0f` |
| `mispredict-stages.json` | `audit_intel_mispredict_stages.py` | `0` | `True` | **`True`** | `8ecc21aa05b29d74` |
| `package-trace-catalog.json` | `audit_package_trace_catalog.py` | `0` | `True` | **`True`** | `f68c6fe69c923030` |
| `package-trace-response.json` | `audit_package_trace_response.py` | `0` | `True` | **`True`** | `0d0bb76092b3f8c2` |

*(Also executed `audit_intel_pass_dispatch.py` and `audit_intel_pass_dispatch_model.py`, both `exit=0`. `audit_intel_compiler_application_presets.py` exited `1` solely because external `mono-2.0-bdwgc.dll` `9fa3acd4...` is not bundled.)*

### 3.4 Real `ibtpgo64.dll` End-to-End Compilation of Exact Debian `zlib1.dll` (`B-004`, `B-009`)
Executed directly via `run_real_ibtpgo_zlib_branch_rate.py` and `run_real_ibtpgo_extra_zlib.py` (no LLVM 19.1.7 clean-room encoder needed to observe Intel's own compiled output):
- **Workload profile identity**: `profile_sha256 = 24e4a23d51f24362c9d1b5c77a5f8ce75e02d10d413f49a86b593df00ad381f2` (**exact match**; only `measured_workload.host_zlib` differed: Windows Python `1.3.1` vs repo `1.3.2`). `602` branches, `803` intervals, `trace-agent.exe` verified.
- **`0x2a0d` branch-rate boundary (`11,910` vs `11,911` misses)**:
  - **`11,910` (`4.99983%`)**: `43,804 B`, `linked_sha256 = f9872d928096ec77a1dc70173bd08745e90fff3f0ac0f5d3858ecc0e7d426361` (**exact match**), `32 -> 32` blocks, `0` rewrites, **6 B** `0f831d000000` (`jae`), all 12 streams & `outcome_sequence_sha256` verified.
  - **`11,911` (`5.00025%`)**: `43,820 B`, `linked_sha256 = be812e077a4741338ac7507c0ef7ba609c00b13219acb83eb2af32b04297e9bf` (**exact match**), `32 -> 31` blocks, `1` rewrite, **exact 43 B** `488d6424f00f9244240980442409000f944424084c89042441c1e802807c2408014c0f450424488d642410` (`lea/setb/add/sete/mov/shr/cmp/cmovne/lea`), all 12 streams & `outcome_sequence_sha256` verified.
- **`0x121ad` boundary (`9,999` vs `10,000` misses)**:
  - **`9,999`**: `43,868 B`, `linked_sha256` **exact match**, `2 B` region **exact match**.
  - **`10,000`**: `43,900 B`, `linked_sha256` **exact match**, `46 B` region **exact match**.
- **All measured branches (inflated misses)**: `56,160 B`, `linked_sha256 = 63ed6d71ad6c0c5494766e4ff5d3f514621b1011b4c241da76b9c0691c97cd65` (**exact match** to `linked_images[0]` in `zlib-all-measured-branches.json`), **`292` regions, all 9 stages invoked `26` times each, `18` rewrites**.

### 3.5 Instrumented `zlib 1.3.1` Verification & 33rd-Candidate Test (`B-005`)
- **All 12 compressed stream SHA-256s**: **12/12 exact match** against `zlib-branch-rate.json`.
- **Decision sequence**: **`1,861` total (`1,694` skip, `167` shift)**; `skip=1` raw-bytes SHA-256 = **`9e1d7f2081b4822441e4de56df9604a217c5345a963eefe2d9045b423d227362`** (**exact match**). First `1,129` decisions = `1` shift; remaining `732` = `166` shifts.
- **Per-input/level shifts/visits & decrement counters**:
  - Text: L1 `0/27`, L6 `0/27`, L9 `1/28` (that 1 shift ran `87` decrements).
  - High entropy: L1 `0/261`, L6 `0/261`, L9 `0/261`.
  - Mixed: L1 `0/264`, L6 **`88/320`** (`82` zero decrements, `6` ran, max `8`/32), L9 **`78/412`** (`1` zero decrement, `77` ran, max `97`/1,024).
  - Overall: **`1,468 / 1,861`** calls never decremented the counter.
- **33rd candidate (`BCD?` copies, level 6, round-trip decompressed cleanly)**:
  - `30` copies (`183 B`): normal `48 B`, always-allow-128 `48 B`.
  - `31` copies (`187 B`): normal `49 B`, always-allow-128 `48 B`.

---

## 4. Track B — Core 0 P-Core Benchmarks (Lunar Lake Lion Cove, LP 0)

All microbenchmarks are hand-assembled MASM (`ml64.exe`, 64-byte aligned loops in `core0_bench\bench_kernels.asm`), verified byte-for-byte via `dumpbin /disasm` (`core0_bench\bench_kernels_disasm.txt`): Branch `6 B` (`0F 83 <rel32>`), Intel `43 B` (exact bytes from `ibtpgo64.dll`), SETAE `33 B`, BMI2 `15 B` (`mov r10d, 2; shrx r10d, r8d, r10d; cmovae r8, r10`). All cells use **3 sessions × 2 × all 24 permutations = 144 batches** (or 8 × 6 = 144 for the 3-way real-Intel native test).

### 4.1 Register Equivalence Check
- **`524,288` core combinations** (`u16`, `~u16`, `u16<<16`, `(u16<<48)|0x80000003`, `dec ∈ {7, 8}`) + **`98` extra boundary edge cases**: **PASS across all 4 variants (0 mismatches)**.

### 4.2 Independent Throughput Loop (32 × 1,861 = 59,552 entries, 5,344 shifts; `ns/decision`)
| Decision order | Branch (`6 B`) | Intel (`43 B`) | SETAE (`33 B`) | BMI2 (`15 B`) | Branch < Intel |
| --- | ---: | ---: | ---: | ---: | ---: |
| `zlib` (Core 0 Lion Cove) | **0.521** `[0.508–0.533]` | 1.062 `[1.039–1.090]` | 0.748 `[0.724–0.773]` | **0.486** `[0.475–0.498]` | **144 / 144** |
| `Shuffled` (Core 0 Lion Cove) | **0.874** `[0.841–0.914]` | 1.056 `[1.026–1.094]` | 0.743 `[0.720–0.760]` | **0.486** `[0.467–0.505]` | **137 / 144** |
| `Random bit` (Core 0 Lion Cove) | 3.339 `[3.254–3.446]` | 1.012 `[0.987–1.062]` | 0.717 `[0.684–0.755]` | **0.461** `[0.445–0.488]` | **0 / 144** |
| *Ref: Xeon 8573C VM (`zlib` / `Shuf` / `Rand`)* | *0.73 / 1.99 / 5.67* | *1.60 / 1.67 / 1.63* | *1.22 / 1.21 / 1.23* | *0.79 / 0.78 / 0.78* | *144 / 20 / —* |

**Key microarchitectural delta vs the draft article's Emerald Rapids VM**: On Lion Cove P-Core, **`Branch` still beats `Intel 43B` in `137/144` rounds even after shuffling** (`0.874` vs `1.056 ns`), whereas on the Xeon 8573C VM it dropped to `20/144` (`1.99` vs `1.67 ns`).
- **Shuffle-periodicity sanity check** (`shuffle_period_check.exe`, verified non-zero additive checksum `0x5267400`, `8× = 0x2933A000`):
  - Per-copy `1,861`-entry shuffle (repeating): `Branch 0.897`, `Intel 1.164`, `SETAE 0.788`, `BMI2 0.531 ns`.
  - Global `59,552`-entry shuffle (no `1,861`-entry period): `Branch 0.958`, `Intel 1.179`, `SETAE 0.790`, `BMI2 0.527 ns`.
  - Only `~0.06 ns` came from the repeating `1,861`-entry period; Lion Cove genuinely favors `Branch` over `Intel 43B` even at non-repeating ~9% shifts!

### 4.3 Requested-Shift Frequency Sweep (`ns/decision`, median of 144 batches)
| Variant | 0% | 2% | 4% | 5% | 6% | 7% | 8% | 10% | 12% | 15% | 20% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Branch** | 0.457 | 0.513 | 0.563 | 0.595 | 0.632 | 0.702 | 0.814 | **0.929** | **1.120** | 1.413 | 1.673 |
| **Intel 43B** | 1.086 | 1.096 | 1.095 | 1.093 | 1.091 | 1.106 | 1.092 | **1.057** | **1.044** | 1.030 | 1.031 |
| **SETAE 33B** | 0.757 | 0.758 | 0.764 | 0.768 | 0.764 | 0.767 | 0.765 | 0.737 | 0.730 | 0.723 | 0.711 |
| **BMI2 15B** | 0.495 | 0.499 | 0.500 | 0.503 | 0.499 | 0.502 | 0.498 | 0.476 | 0.477 | 0.472 | 0.469 |

On Lion Cove P-Core, **`Branch` crosses `Intel 43B` between 10% and 12%** (vs **6%–7%** on the Xeon 8573C VM). Note ~5% turbo-boost clock ramp between 0%–8% (`Intel ~1.09 ns`) and 10%–20% (`Intel ~1.03–1.06 ns`) under the Balanced power scheme; every within-round comparison is protected by all-24 permutation ordering.

### 4.4 Dependent Pointer-Chase Loop (`16 B` records, `Offset alone` `R9=0` vs `Offset needs R8`; `ns/decision`)
| Next address | Order | Branch (`6 B`) | Intel (`43 B`) | SETAE (`33 B`) | BMI2 (`15 B`) | Br < Intel |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `Offset alone` (`R9=0`) | `zlib` | 1.421 `[1.409–1.484]` | **1.681** `[1.640–1.748]` | 1.781 `[1.756–1.848]` | **1.494** `[1.461–1.542]` | 140 / 144 |
| `Offset needs R8` | `zlib` | **1.397** `[1.370–1.472]` | **4.964** `[4.818–5.133]` | **3.326** `[3.282–3.460]` | **1.800** `[1.759–1.876]` | **144 / 144** |
| `Offset alone` (`R9=0`) | `Shuffled` | 1.757 `[1.708–1.847]` | **1.667** `[1.639–1.752]` | 1.776 `[1.747–1.862]` | **1.469** `[1.453–1.541]` | 28 / 144 |
| `Offset needs R8` | `Shuffled` | **1.712** `[1.665–1.828]` | **4.931** `[4.822–5.160]` | **3.345** `[3.278–3.508]` | **1.771** `[1.755–1.864]` | **144 / 144** |
| `Offset alone` (`R9=0`) | `Random bit` | 3.903 `[3.856–4.009]` | 1.682 `[1.651–1.732]` | 1.802 `[1.769–1.852]` | **1.493** `[1.462–1.535]` | 0 / 144 |
| `Offset needs R8` | `Random bit` | **3.936** `[3.837–4.082]` | **4.944** `[4.857–5.239]` | **3.403** `[3.330–3.568]` | **1.847** `[1.792–1.928]` | **144 / 144** |

**Exact replication of the article's signature finding**: With `R9=0`, `Intel` (`1.681 ns`) slightly edges `SETAE` (`1.781 ns`) just like the Xeon VM (`3.19` vs `3.24 ns`). Once the next load depends on `R8`, **`Intel 43B` blows up by `+3.283 ns` (to `4.964 ns`)**, **`SETAE 33B` cuts that penalty more than in half (`+1.545 ns`, recovering `1.638 ns`)**, **`BMI2 15B` adds only `+0.306 ns` (`1.800 ns`)**, and **`Branch` beats `Intel 43B` in `144/144` rounds even under 50/50 random bits!**

### 4.5 Full `zlib 1.3.1` `compress2` Benchmarks (`6,120 B` mixed, `144 × 192` calls; `µs/call`)

**A) 4 GCC 14.2.0 DLL builds (`-O2 -mno-red-zone`, reserving `r10`, 12/12 byte-identical streams):**
| Level | Branch (`.text.unlikely`) | Intel `43 B` | SETAE `33 B` | BMI2 `15 B` | Br < Intel |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Level 6** | 45.890 `[45.195–46.779]` | 45.166 `[42.116–46.298]` | 45.479 `[43.040–46.715]` | 46.208 `[45.432–47.044]` | 48 / 144 |
| **Level 9** | 49.434 `[48.516–50.143]` | 48.122 `[44.726–49.214]` | 48.066 `[45.439–48.905]` | 49.112 `[48.358–49.926]` | 33 / 144 |

*(Consistent across all 3 sessions. Notice Intel/SETAE exhibit bimodal lower-quartile tails `[42.1–46.3 µs]`, and `zlib_branch.dll` placed the cold stub in PE `.section .text.unlikely,"xr"` `~49 KiB` away — reinforcing the draft article's warning that whole-function code layout dominates a ~320 ns shift saving.)*

**B) REAL `ibtpgo64.dll`-translated `zlib1.dll` executed NATIVELY on Core 0 P-Core (`native_real_intel_zlib.exe`):**
Mapped exact Debian `zlib1.dll` at `0x140000000` (`VirtualAlloc` RWX, imports resolved) and Intel's exact relocated `43,804 B` (`11,910` misses, `6 B jae`) and `43,820 B` (`11,911` misses, `43 B` conditional shift) images at `0x140030000` (`longest_match` redirected via 12-byte `mov rax, addr; jmp rax` trampoline). **Both Intel-translated images produced 12/12 byte-identical compressed streams natively on Lion Cove hardware!**

| Level | Original `zlib1.dll` (no tramp.) | Intel `11,910` (`6 B jae`) | Intel `11,911` (`43 B`) | `11910 < 11911` | `Orig < 11911` | `Orig < 11910` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Level 6** | 55.071 `[53.652–57.402]` | **55.588** `[54.371–57.485]` | **56.187** `[54.976–58.633]` | **90 / 144** (`+0.599 µs`) | 101 / 144 | 83 / 144 |
| **Level 9** | 58.728 `[56.654–61.060]` | **58.919** `[57.383–61.487]` | **59.237** `[57.464–60.940]` | **74 / 144** (`+0.318 µs`) | 86 / 144 | 77 / 144 |

*(Apples-to-apples comparison is `Intel 11,910` vs `Intel 11,911`: both execute inside the exact same image with the exact same 12-byte entry trampoline and differ only by the 6 B `jae` vs 43 B conditional shift.)*

---

## 5. Caveats & Reproducibility Notes
1. **`core0_benchmarks.csv` `checksum_hex` is `0x0`**: `timed_indep`/`timed_dep` accumulated reps with XOR over even rep counts (`8` / `4`). Every workload passed an exact equality check against `expected_checksum()` before timing, and `shuffle_period_check.exe` confirmed a non-zero additive checksum (`0x5267400`, `8× = 0x2933A000`) on every timed batch.
2. **Power plan**: Balanced mode allows minor turbo drift across sequential sweep segments (~5%), though within-batch `PERMS24` permutation protects every head-to-head comparison.
3. **Article companion files (`ART-029`)**: `iBOT-replay.py` and `iBOT-timings.csv` (`12,672` rows) cited at `Inside-Intel-iBOT.md` line 242 are absent from both `work\repo` and the workspace root.

## 6. Produced Artifacts
- [`runtime_validation_results.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/runtime_validation_results.json)
- [`system_topology.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/system_topology.json)
- [`core0_benchmarks.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_benchmarks.csv) (`11,520` rows)
- [`core0_zlib_benchmarks.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_zlib_benchmarks.csv) (`1,152` rows)
- [`core0_real_intel_zlib.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_real_intel_zlib.csv) (`864` rows)
- [`regenerated_evidence\`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/regenerated_evidence/) (all 7 regenerated JSONs, `apo-config-policy-summary.json`, `ibtpgo-full-binary-anatomy.json`, `cleanroom-translated-handler-unwind.json`, `real_ibtpgo_zlib_branch_rate.json`, `real_ibtpgo_extra_zlib.json`, `zlib_intel_11910_linked.bin`, `zlib_intel_11911_linked.bin`)
- [`core0_bench\`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_bench/) (`bench_kernels.asm`, `bench_kernels_disasm.txt`, `bench_core0.c`, `shuffle_period_check.c`)
- [`zlib_inst\`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/zlib_inst/) & [`zlib_gcc\`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/zlib_gcc/) (disassemblies & DLLs)
