# Independent Verification Sign-Off — `ibotstuf` vs Intel IPPP `26.08.100.3` & Core 0 P-Core Benchmarks

- **Verifier**: `@verifier` (independent skeptical audit; zero edits to installer, `Inside-Intel-iBOT.md`, `work\extracted\`, `work\repo\`, or other workers' directories)
- **Overall Verdict**: **PASS WITH DOCUMENTED MINOR DISCREPANCIES**
  - Every core binary claim regarding Intel's iBOT implementation (`ibtpgo64.dll` `1.0.10072.1125`, `trace-agent.exe` `1.9.78.5`, `apo.config`, 32 `BTF0` profiles, 23-site pass dispatcher, 57 application presets, `IBTMispredictOpt` gate & `lower_predicate_formula` `ADD8mi 0; SETCCm COND_E` codegen, real `ibtpgo64.dll` zlib translation `11,910` vs `11,911`) is **independently verified**.
  - All Core 0 P-Core (Lunar Lake Lion Cove, LP 0) benchmarks are **independently verified** against raw CSVs (13,536 rows, 0 core migrations), CPU topology APIs, affinity calls, and compiled/assembled machine code.
  - No `FAIL` exists on any core Intel binary claim or benchmark measurement. Two **synthetic/tooling bugs** exist inside `ibotstuf` itself (`test_decode_apo_config.py` EOS-marker bug; `audit_ibtpgo_binary_anatomy.py` 4-page Unicorn map), plus doc/manifest hygiene items (`DISC-01`–`DISC-10`), `ART-029` (missing companion files `iBOT-replay.py` / `iBOT-timings.csv`), and minor cross-worker reporting clarifications documented below.

---

## 1. Provenance & Workspace Integrity Audit

| Artifact | Size (B) | Independently Verified SHA-256 | Match / Status |
| --- | ---: | --- | --- |
| `PlatformPerformancePackageInstaller (1).exe` | 103,793,648 | `33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786` | **PASS** (untouched) |
| `ibtpgo64.dll` (`1.0.10072.1125` / fixed `1.1.0.0`, Valid Intel sig) | 36,988,664 | `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` | **PASS** (exact match across `extracted`, `repo` evidence, `static_re`, `runtime_bench`) |
| `trace-agent.exe` (`1.9.78.5`, Valid Intel sig) | 4,155,480 | `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441` | **PASS** |
| `IbtWer.dll` (`1.0.10072.1125` / fixed `1.1.0.0`) | 1,168,120 | `9c78746f197949e6af184fe0fe2617234a944f1a72699663fa8a944d92f59477` | **PASS** |
| `APO_PROCS64.dll` (`9.1.10011.2963`) | 59,640 | `97fef0e3ad94fc8c7497a1905c32936a93ffd308549932e60de804c76cf43aff` | **PASS** |
| `kpe_apo.sys` (`9.1.10011.2963`) | 133,880 | `c9dd2db9c3d776b77b95bbd1ac4fc74c98c8c9abb47c8fcbe6e0d8c56bd02ac6` | **PASS** (NOT installed on host OS) |
| `apo.config` (21 `LZMA_ALONE` segments) | 25,735 | `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757` | **PASS** |
| Debian `zlib1.dll` (`1.3.1+dfsg-2`, external runtime dep) | 137,728 | `c17c73cb781ed3b14f7a9b5b28bf59a7ff45af2b8f3f869bd40ef219c2f57688` | **PASS** (exact match to `ibotstuf` evidence) |
| `work\repo` (`MCShotty/ibotstuf`, `main`, 809 commits, 0 tags) | 42,104,728 | HEAD `3325857e3912612acb6aaf807daf47a974d94ada` | **PASS** (`git diff --stat` empty; 0 tracked edits; 22/22 article links match HEAD) |

- **OS Mutation Check**: Zero OS install performed; `kpe_apo.sys` NOT installed.
- **Stale / Cached JSON Check**: `static-re` read `work\extracted\` directly; `runtime-bench` regenerated evidence from `work\extracted\` + real Debian `zlib1.dll` into `work\runtime_bench\regenerated_evidence\`, matching repo evidence independently.

---

## 2. Independent Audit Findings by Phase

### 2.1 Extraction Completeness (`@extractor`, #7) — **PASS**
- All 10 WiX Burn payloads (`a0`–`a9`) verified against `ux\0` (`BurnManifest.xml`) SHA-512 digests and exact sizes.
- All 9 MSIs verified via Windows Installer COM `File` table queries: **448/448** extracted files match 1:1 (`ApoGUI`: 55, `DTT`: 47, `Intel_IPF`: 33, `System_Data`: 191, `IpfProviderGCL`: 8, `IPFProvidersDM`: 17, `IPPPPostBundle`: 3, `KPE`: 75, `PPM`: 19).
- MSI `Binary` tables: 17 CustomAction DLLs extracted; remaining rows in checked MSIs (`KPEInstallerPackage`, `ApoGUIInstallerPackage`) are WiX UI bitmaps/icons (`WixUI_Bmp_*`, `WixUI_Ico_*`).
- Unextracted nested archives under `work\extracted\packages\`: **0** `.cab/.msi/.msp/.msu/.zip/.7z/.rar/.gz/.tgz/.tar/.xz/.bz2/.zst/.wim/.esd/.iso/.sfx/.jar/.nupkg/.appx/.msix` (only 5 `.exe`s and 15 `.ppkg` MSWIM packages).
- Zero files matching `ibt|ibot|kpe|apo|trace|pgo|skr|btf|rsds|preset|profile|angelfire` outside `KPE`/`DTT`/`ApoGUI`.
- `VC_redist.x64.exe` (`a0`) is standard VC++ redist, properly left unextracted.

### 2.2 Repository Inventory (`@repo-auditor`, #8) — **PASS**
- `git ls-files` = **2,021** tracked files; `repo_file_inventory.json` covers **2,021/2,021** (0 missing, 0 extra).
- Counts confirmed: `ibot/tools` 922, `ibot/evidence` 901, `ibot/reference` 115 (115 across 11 `reference_domains`), `ibot/tests` 65 files / **266** `test_*` functions (AST verified), 0 bundled executables/DLLs/MSIs/CABs.
- All 22/22 `ibotstuf` links in `Inside-Intel-iBOT.md` resolve to commit `3325857e3912612acb6aaf807daf47a974d94ada`.
- **Minor typo caught in `validation_matrix.json` `A-008`**: `FarCry6` callback listed as `0x89be0` (which is the preceding function's epilogue `cli..ret; int3*12`) instead of **`0x89c00`** (`564224`).

### 2.3 Static Reverse-Engineering (`@static-re`, #9) — **PASS**
Independently verified directly against `work\extracted\...\ibtpgo64.dll`, `SKR\*.bin`, and `apo.config` via [`verify_static_independent.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/verify_static_independent.py):
- **PE & Exports**: `ImageBase=0x180000000`, 14 sections, EP `0x16ecda0`, `DllMain` (`0x569d0`: `mov eax, 1; ret`), all 5 exports (`#1` `0x26a260`, `?findme` `0x202aa0`, `IbtInit` `0x1f6610`, `SetIbtConfig` `0x202ac0`, `SetIbtConfigProxy` `0x203a00`).
- **PE Timestamp (`A-003` DIFF)**: Both PE `TimeDateStamp` and CodeView Debug Dir (`type=2`) are `0x6a54c69b` = **`2026-07-13T11:06:03Z`** (`04:06:03` PDT), 15 seconds later than `REVERSE-ENGINEERING.md` (`2026-07-13 04:05:48`, timezone omitted).
- **Pass dispatcher (`0x175ef0..0x1773ea`)**: 5,370 B, SHA-256 `a24ccd80c5bc2b5873175ad0911377a531f058910c17595e4b3773af8b1fe7c0`, 1,309 instructions (`push rbp` .. `int3`).
- **`IBTMispredictOpt` eligibility gate (`0x85c620..0x85c6be`)**:
  - `min_exec_count` (`0x222a208`) initialized to `0x3e8` (`1,000`) at `0x23316b`.
  - `miss != UINT64_MAX` at `0x85c652`.
  - 32-bit wrapped `add eax, dword ptr [r8]` at `0x85c68a`.
  - `min_known_rate` (`0x2229f68`) initialized to `5` at `0x23328b`, divided by `[0x1753f88]` (`100.0`), `comisd xmm1, xmm2; ja 0x85c935` at `0x85c6a6..0x85c6aa` (so `total == 0` -> Inf/NaN passes).
  - `min_known_misp_count` (`0x222a128`) initialized to `0x2710` (`10,000`) at `0x2334cb`.
- **Why Intel emits `setb; add byte ptr [rsp+9], 0; sete` (`lower_predicate_formula` @ `0x1161890`)**:
  - Checks `kind == 2` (`NOT`), `is_and == 0`, child `kind == 0`, then calls `X86MCPlusBuilder` vtable `0x1ba4d90`:
    - `+0x538` (`0x3a1050`): `mov eax, 0x3d; ret` (`X86::RSP`).
    - `+0x898` (`0x3ab1d0`, width=1 branch `0x3ab213`): `mov eax, 0x27f` (`X86::ADD8mi`), called with `r9d = 0`, `[rsp+0x20] = 1`.
    - `+0x938` (`0x39d4d0`): `mov eax, 4; ret` (`X86::COND_E`).
    - `+0x8c0` (`0x3ab910`): `mov dword ptr [rdx], 0x103e` (`X86::SETCCm`).
- **Presets & Config**: `FarCry6` real entry `0x89c00` (`HotThreadThreshold = 0xc` at `0x8a28e`), `Cyberpunk2077` `PinHotThreads = 0` at `0x8c98a`, `register_compiled_numeric_ids` (`0xfffffd89` at `0x69434`, `0xfffffd8a` at `0x6944c`), `SetIbtConfig` jump table `0x1ecea2c` (**103/103** entries land inside `[0x202ac0, 0x203a00)`), `[0x1ed4feb]` = `b'geekbench_avx2.exe'`.
- **`apo.config` Seg 05 (`290K Plus`) game-count reconciliation (clarifies `@static-re` "19" vs `@runtime-bench` "40")**:
  - Direct LZMA_ALONE decompression of all 4 `IBTSupported`-containing segments shows:
    - 0-based Seg 03 (`270HX/290HX Plus`): **24** `Applications` entries (24 `.exe`) — **19 `IBTSupported=true`**, 5 `false`.
    - 0-based Seg 04 (`250K/250KF Plus`): **25** `Applications` entries (25 `.exe`) — **19 `IBTSupported=true`**, 6 `false`.
    - 0-based Seg 05 (`270K/270KF/290K Plus` fossil): **41** unique `Applications` entries (**40** `.exe` + `msango.bin` *Dream Three Kingdoms 2*) — **19 `IBTSupported=true`**, 22 `false`.
    - 0-based Seg 09 (`386H/356H`): **10** `Applications` entries (10 `.exe`) — **5 `IBTSupported=true`**, 5 `false`.
    - Every single entry across all 4 segments has `IBTDefaultEnabled=false` and `IBTDriverFlags=0`.
- **32 `BTF0` Trace Profiles**: Direct FlatBuffers parsing matched `package-trace-response.json` **32/32** (SHA-256 + sizes + vector counts): **25** unique modules, **3,689,417** branches (40 B), **3,271,049** ranges (32 B), **252,255,656** `.bin` B, **252,257,960** reply B (overhead 7,712 B = 5,408 B `.bin` + 32×72 B GTR0). `SOTTR.exe` (`efa210c4`): 95,571 / 90,292 / 6,712,344 / 6,712,416 (overhead 232 B). 4× `ffxiv_dx11.exe`, 0× `Cyberpunk2077.exe`, 1× `nvwgf2umx.dll`.
- **6 B / 43 B / 46 B sequences**: Decoded directly via Capstone; exact byte lengths and instruction mnemonics match.
- **Clarification on `A-016`**: `git ls-files ibot/reference` shows **115** tracked `.py` files and **0** tracked `.pyc` files (the 111 `.pyc` files on disk are untracked local Python caches).

### 2.4 Runtime Validation & Core 0 P-Core Benchmarks (`@runtime-bench`, #11) — **PASS**
Independently verified via [`verify_diffs_and_csv.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/verify_diffs_and_csv.py):
- **Unit tests (`pytest`)**: `264 passed, 2 failed, 286 subtests passed` in `1.88s` (266 total vs 256 in docs). Verified `pytest_output.txt`: both failures are `test_decode_apo_config.py` (`1 != 3` synthetic EOS-marker bug), whereas real `apo.config` decodes 21/21 cleanly.
- **7/7 Canonical Evidence JSONs Bit-for-Bit LF SHA-256 Match**:
  - `config-exports.json` (`06f84ccd...`), `application-presets.json` (`b0c862c8...`), `mispredict-admission.json` (`57d51f66...`), `mispredict-stages.json` (`8ecc21aa...`), `package-trace-catalog.json` (`f68c6fe6...`), `package-trace-response.json` (`0d0bb760...`) — **ALL `True`**.
  - **Filename clarification caught**: `@runtime-bench` #11 cited `regenerated_evidence\pass-sequence.json` as matching `d0be3baacad5f8e9...`. On disk, the bit-for-bit matching file (`d0be3baacad5f8e9...`, 43,250 B LF) is **`regenerated_evidence\pass-sequence-exact.json`** (from `audit_intel_pass_sequence.py`), whereas `regenerated_evidence\pass-sequence.json` (`af33c3f2df57c8b5...`, 6,893 B LF) is the separate `audit_intel_pass_dispatch.py` output.
  - Note: `regenerated_evidence\audit_intel_*.err.txt` logs are leftover `FileNotFoundError: [WinError 2]` traces from the first run before WinLibs `objdump` was added to `PATH`.
- **Real `ibtpgo64.dll` zlib translation**:
  - `real_ibtpgo_zlib_branch_rate.json`: `all_exact_match: True` with exact provenance (`a76bf4c8...`, `c810ff30...`, `c17c73cb...`).
  - `zlib_intel_11910_linked.bin`: **43,804 B**, `f9872d928096ec77...` (**exact match** to repo `zlib-branch-rate.json`); contains 6 B `jae` (`0f831d000000`) **once**, 43 B sequence **0** times.
  - `zlib_intel_11911_linked.bin`: **43,820 B**, `be812e077a474133...` (**exact match** to repo `zlib-branch-rate.json`); contains 6 B `jae` **0** times, 43 B sequence **once**.
  - `real_ibtpgo_extra_zlib.json`: `0x121ad` (`9,999` -> 43,868 B / 2 B `jl`, `10,000` -> 43,900 B / 46 B) and `all_measured_branches` exact match confirmed.
- **CPU & Affinity Pinning**:
  - Independent `Win32_Processor` CIM query confirms `Intel(R) Core(TM) Ultra 7 258V` (`ProcessorId BFEBFBFF000B06D1`, 8 cores / 8 LPs, no SMT).
  - `probe_topology.c` confirmed calling `GetLogicalProcessorInformationEx(RelationProcessorCore/Cache)` and `__cpuidex(0x1A, 0)` per LP: LP 0 (`mask 0x1`) is **P-Core** (`EfficiencyClass=1`, `CPUID.0x1A=0x40`).
  - `SetProcessAffinityMask(1)`, `SetThreadAffinityMask(1)`, `HIGH_PRIORITY_CLASS`, and pre/post `GetCurrentProcessorNumber()` verified in `bench_core0.c`, `bench_zlib_core0.c`, and `native_real_intel_zlib.c`.
  - **0 core migrations** (`cpu_before == 0 && cpu_after == 0`) across all **13,536** CSV rows (`11,520 + 1,152 + 864`).
- **Instruction Sequence & DCE Verification**:
  - `bench_kernels_disasm.txt` (MASM `ml64`): All 16 kernel functions (`reg_check_*`, `indep_*`, `dep_alone_*`, `dep_r8_*`) are 64 B aligned, exact 6 B / 43 B / 33 B / 15 B sequences, zero spilling, `r8` accumulated into `r12` and returned (no DCE), `xor r11, r8` in `dep_r8_*` executes after `lea rsp, [rsp+10h]`.
  - `zlib_gcc\*_disasm.txt` (GCC 14.2.0): Exact inline-asm sequences verified inside `longest_match` (`zlib_branch.dll` jumps `+0xbebf` = **48,831 B** to `.text.unlikely`; `zlib_intel.dll`, `zlib_setae.dll`, `zlib_bmi2.dll` each have 1 exact hit at `longest_match` and identical DLL size `131,045 B` vs `131,096 B` for branch).
- **CSV Statistics Audit (100% Match to `0.001` Rounding)**:
  - `core0_benchmarks.csv` (`11,520` rows):
    - `indep_order`: `zlib` `0.521 / 1.062 / 0.748 / 0.486` (`Br<In 144/144`), `shuffled` `0.874 / 1.056 / 0.743 / 0.486` (`137/144`), `random_bit` `3.339 / 1.012 / 0.717 / 0.461` (`0/144`).
    - `indep_sweep`: ALL 11 rates × 4 variants exact; crossover **10%–12%** (`0.929` vs `1.057` at 10%, `1.120` vs `1.044` at 12%). Single transient outlier noted: `rate_20pct` `Branch` `max=9.44 ns` (median unaffected at `1.673`).
    - `dep_alone`: `zlib` `1.421 / 1.681 / 1.781 / 1.494` (`140/144`), `shuffled` `1.757 / 1.667 / 1.776 / 1.469` (`28/144`), `random_bit` `3.903 / 1.682 / 1.802 / 1.493` (`0/144`).
    - `dep_r8`: `zlib` `1.397 / 4.964 / 3.326 / 1.800` (`144/144`), `shuffled` `1.712 / 4.931 / 3.345 / 1.771` (`144/144`), `random_bit` `3.936 / 4.944 / 3.403 / 1.847` (`144/144`).
  - `core0_zlib_benchmarks.csv` (`1,152` rows): L6 `45.890 / 45.166 / 45.479 / 46.208` (`Br<In 48/144`), L9 `49.434 / 48.122 / 48.066 / 49.112` (`33/144`). Confirmed bimodal fast tail (`Intel`/`SETAE` `<44/47 µs`: 44–54/144 vs `Branch`/`BMI2`: 8–9/144) and single L6 OS spike (`85–91 µs`).
  - `core0_real_intel_zlib.csv` (`864` rows): L6 `Orig 55.071 / 11910_6B 55.588 / 11911_43B 56.187` (`11910<11911: 90/144`), L9 `Orig 58.728 / 11910_6B 58.919 / 11911_43B 59.237` (`74/144`). Single L6 spike (`95–97 µs`).
  - **Caveats confirmed**: `core0_benchmarks.csv` `checksum_hex` is `0x0` (XOR over even `reps`, verified in `bench_core0.c`; pre-checked against `expected_checksum()` before timing, plus non-zero additive checksum verified in `shuffle_period_check.exe`), Balanced power scheme causes ~5% ramp drift across sequential sweep segments (mitigated within-round by `PERMS24`), and `11910`/`11911` share a 12 B entry trampoline (apples-to-apples vs each other, not `Orig`).

---

## 3. Complete Status Matrix

### 3.1 `ibotstuf` Repository Scope (2,021 Tracked Files) & Lane A / Lane B / `DISC`

| Area / ID | Status | Notes |
| --- | --- | --- |
| Repo inventory (`2,021/2,021` files across `ibot/tools`, `ibot/evidence`, `ibot/reference`, `ibot/tests`, `docs`, `patches`) | **PASS** | Full SHA-256 catalog in `repo_file_inventory.json`; 0 bundled EXEs/DLLs. |
| `A-001`, `A-002`, `A-004`, `A-005`, `A-007`, `A-009`, `A-010`, `A-011`, `A-012`, `A-013`, `A-018`, `A-019` | **PASS** | Verified directly in `work\extracted\`. |
| `A-006` (`apo.config` silicon gating) | **PASS** (clarified) | Verified 21 segs, canceled `290K Plus` in Seg 05 (`19 IBTSupported=true` / `41` entries = `40` `.exe` + `msango.bin`). |
| `A-003` (`ibtpgo64.dll` PE metadata) | **DIFF** | PE & Debug Dir timestamp = `2026-07-13T11:06:03Z` (`04:06:03` PDT) vs doc `2026-07-13 04:05:48` (15s diff, no TZ). |
| `A-008` (57 application presets) | **PASS** (matrix typo) | All 57/57 presets & 15 callbacks pass; `validation_matrix.json` wrote `0x89be0` instead of `0x89c00` for `FarCry6`. |
| `A-014` (`PerformanceController` / `kpe_apo` / `DptfPolicy`) | **DIFF** | `VEN_10DE`/`APOParameters`/`mt19937(5489)`/`Prefetch`/`CAT`/`RDT`/`L3` verified; literal `HookMask` & `0x1a4`/`0xc90` strings absent. |
| `A-015` (`GSWriter` / relocator / StaticBT) | **DIFF** | Core RVAs/strings verified; `fixups_rejected` is a model label, not a literal DLL string. |
| `A-016` (`ibot/reference` inventory) | **PASS** (clarified) | 115 git-tracked `.py`, 0 tracked `.pyc` (111 local `.pyc` caches on disk). |
| `A-017` (`DISC-01`–`DISC-10` repo hygiene) | **DIFF** | All 10 discrepancies confirmed: 5 missing evidence receipts (`DISC-02`), `package-mono-miss-promotion.json` SHA mismatch (`DISC-03`), `UPSTREAM-BUNDLE-MANIFEST.md` mismatches + missing `apply_to_ibotstuf.py` (`DISC-01`), `OPTIMIZATION-PARITY.md` missing `801`/`802` (`DISC-04`), stale `src/ibotstuf/binary_anatomy.py` (`DISC-05`), `256` vs `266` tests (`DISC-06`), checkpoint-380 hash (`DISC-07`), external deps absent (`DISC-08`), dual version `1.0.10072.1125`/`1.1.0.0` (`DISC-09`), build-date context (`DISC-10`). |
| `B-001` (unit test suite) | **DIFF** | `264 passed, 2 failed` (`test_decode_apo_config.py` EOS-marker bug); `unittest discover` fails (no `__init__.py`). |
| `B-002` (Reconstruction 803–806 CLIs) | **DIFF** | `decode_apo_config.py` & `check_translated_handler_unwind.py` pass; `audit_ibtpgo_binary_anatomy.py` default mode crashes (`0x1bf3e20` unmapped), `--no-unicorn` + full-map `0x34000` (57/57) pass. |
| `B-003` (core replay audits) | **PASS** | 7/7 canonical JSONs match LF SHA-256 bit-for-bit (`pass-sequence-exact.json` = `d0be3baa...`); `compiler-application-presets` needs external `mono-2.0-bdwgc.dll`. |
| `B-004`, `B-005`, `B-006`, `B-009` (real `ibtpgo64.dll` zlib, instrumented zlib, Core 0 benches) | **PASS** | All verified end-to-end on real extracted binaries & Core 0 P-Core (note: `LLVM 19.1.7` headers for `encode_llvm19_x86.cpp` absent on Windows host). |
| `B-007` (remaining 922 tool scripts) | **UNVERIFIABLE** (partial) | Representative core/zlib/803–806 suites verified; full 922-script sweep blocked on absent external deps (`mono-2.0-bdwgc.dll`, Linux `llvm-19-dev`, Wine 10, Intel XED kit). |
| `B-008` (Mono & Wine 10 SEH) | **UNVERIFIABLE** | Clean-room SEH matrix passes (96/48/432, 0 diffs), but external `mono-2.0-bdwgc.dll` (`9fa3acd4...`) and Wine 10 `ntdll.dll` are absent. |

### 3.2 `Inside-Intel-iBOT.md` Cross-Reference (`ART-001`–`ART-031`)

| IDs | Status | Notes |
| --- | --- | --- |
| `ART-001`–`ART-004`, `ART-012`, `ART-013`, `ART-031` | **UNVERIFIABLE** | External press/ARK/Geekbench/SDE figures (arithmetic in `ART-013`/`ART-031` checked: `135.4/17.05 = 7.94`, `3119/2955 = 1.0555`). |
| `ART-005` (`ibotstuf` commit `3325857e...`) | **PASS** | Exact HEAD match; 22/22 links valid. |
| `ART-006` (`trace-agent.exe`, `ibtpgo64.dll` `1.0.10072.1125`, XED/LLVM 19.1.7/AngelFire) | **PASS** | Exact match (note fixed file version is `1.1.0.0`). |
| `ART-007`, `ART-008`, `ART-009`, `ART-010`, `ART-011` (32 profiles, 4× `ffxiv_dx11`, `SOTTR`, `Cyberpunk2077`, `nvwgf2umx`) | **PASS** | All 15 table numbers, 400 B diff, 232 B overhead, `PinHotThreads` 1→0 verified directly from `.bin`/DLL. |
| `ART-014` (`AngelFireVect` `DoVect=0`, Geekbench absent from 57 presets, `IBTMispredictOpt` on) | **PASS** | Verified directly in `ibtpgo64.dll`. |
| `ART-015`, `ART-016`, `ART-017`, `ART-018`, `ART-019`, `ART-020` (`zlib` `0x2a0d`, 1,861 decisions, 11,910 vs 11,911, 26/292->18, 6 B `jae`, 43 B sequence) | **PASS** | Reproduced directly with real `ibtpgo64.dll` + exact Debian `zlib1.dll` (`c17c73cb...`). |
| `ART-021`, `ART-022`, `ART-026`, `ART-028`, `ART-030` (SETAE 33 B / BMI2 15 B, 524,288 checks, decrements, 33rd candidate, 320/60,000 math) | **PASS** | Independently verified on Windows x86-64 / `zlib 1.3.1`. |
| `ART-023`, `ART-024`, `ART-025`, `ART-027` (original Xeon 8573C Linux VM timings) | **DIFF** | Original Linux VM host not re-run; Core 0 Lion Cove P-Core replicates the core mechanism (`dep_r8` blowup `+3.283 ns`, `SETAE` halves it) with notable microarch deltas: `Branch` still beats `Intel 43B` `137/144` shuffled (`10–12%` crossover vs `6–7%` on Xeon VM), and real-Intel `11910` beats `11911` `90/144` L6 / `74/144` L9 (GCC 14.2.0 `zlib` layout differs due to `.text.unlikely` + bimodal tails). |
| `ART-029` (companion `iBOT-replay.py` and `iBOT-timings.csv`, 12,672 rows) | **DIFF** | **Missing files**: neither file exists in `work\repo` or the workspace root. |

---

## 4. Article-Readiness Checklist (Chips and Cheese)
1. **Include the new root-cause finding**: Cite `lower_predicate_formula` (`0x1161890`) + `X86MCPlusBuilder` vtable `0x1ba4d90` (`+0x538` RSP, `+0x898` `ADD8mi` `0`, `+0x938` `COND_E`, `+0x8c0` `SETCCm`) — proves *why* Intel emits `setb; add [rsp+9], 0; sete`.
2. **State `apo.config` Seg 05 precisely**: 41 unique entries (40 `.exe` + `msango.bin`), **19 `IBTSupported=true`**, 22 `false`, all `IBTDefaultEnabled=false`.
3. **Note Core 0 Lunar Lake Lion Cove deltas vs Xeon 8573C VM**: Much stronger branch predictor on shuffled ~9% shifts (`137/144` vs `20/144`; crossover 10–12% vs 6–7%), while the `R8` store-forwarding/address-dependency blowup replicates cleanly (`+3.283 ns` Intel 43B vs `+1.545 ns` SETAE vs `+0.306 ns` BMI2).
4. **Fix `ART-029` before publication**: Either supply `iBOT-replay.py` & `iBOT-timings.csv` or update line 242 to point to the published reproduction artifacts.
5. **Optional accuracy polish**: Mention dual version (`1.0.10072.1125` string / `1.1.0.0` fixed) and note `ibotstuf`'s 5 missing receipts / 2 synthetic test failures / 4-page Unicorn bug if referencing those docs/scripts.

---

## 5. Key Reports & Verification Artifacts
- Extraction: [`INVENTORY.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/extracted/INVENTORY.md), [`manifest.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/extracted/manifest.json)
- Repo audit: [`validation_matrix.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/audit/validation_matrix.md), [`validation_matrix.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/audit/validation_matrix.json), [`repo_file_inventory.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/audit/repo_file_inventory.json)
- Static RE: [`static_validation_report.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/static_validation_report.md), [`static_validation_results.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/static_validation_results.json)
- Runtime & Core 0 Benchmarks: [`runtime_and_bench_report.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/runtime_and_bench_report.md), [`runtime_validation_results.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/runtime_validation_results.json), [`system_topology.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/system_topology.json), [`core0_benchmarks.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_benchmarks.csv), [`core0_zlib_benchmarks.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_zlib_benchmarks.csv), [`core0_real_intel_zlib.csv`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/runtime_bench/core0_real_intel_zlib.csv)
- Verifier independent scripts & log: [`check_log.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/check_log.md), [`verify_static_independent.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/verify_static_independent.py), [`verify_runtime_independent.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/verify_runtime_independent.py), [`verify_diffs_and_csv.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/verify/verify_diffs_and_csv.py)
