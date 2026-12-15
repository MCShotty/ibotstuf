# Intel Binary Optimization Tool (iBOT) & `ibtpgo64.dll`: Complete Reverse-Engineering Reference

This document consolidates the complete binary-verified reverse-engineering findings for Intel's Binary Optimization Tool (iBOT), covering both the outer [Intel Platform Performance Package](https://www.intel.com/content/www/us/en/download/869519/intel-platform-performance-package.html) (`PlatformPerformancePackageInstaller.exe`, `v26.08.100.3`) and 100% of the core profile-guided binary translator `ibtpgo64.dll` (`v1.0.10072.1125`), alongside clean-room compiler and SEH unwind parity verification in [MCShotty/ibotstuf](https://github.com/MCShotty/ibotstuf) (`256/256` unit tests passing through Reconstruction 806).

## 1. Executive Summary & Core Mechanism

Intel's Binary Optimization Tool (iBOT) is an in-process and offline profile-guided binary optimizer for Windows x64 executables and DLLs. Rather than recompiling applications from source, iBOT:

1. Synchronizes pre-recorded hardware Last Branch Record (LBR) execution profiles (`BTF0` FlatBuffers) via `trace-agent.exe` over `\\.\pipe\bt_ipc`.
2. Decodes target PE code sections in memory using Intel XED (`v2025.06.08`), reconciles `.pdata` AMD64 unwind records and jump tables, and selects functions whose hottest basic block exceeds `20` samples (`TargetExeFuncFreq`).
3. Lifts selected functions into an embedded fork of LLVM `19.1.7` BOLT using an internal `x86_64-pc-linux-gnu` ELF `BinaryContext` container and runs a 23-site optimization pass pipeline (`13` passes enabled by default, plus `9` default-off `AngelFire*` / `IBT*` microarchitectural passes and `1` debug pass).
4. Emits cache-aligned hot code, cold split fragments, switch tables, and rewritten AMD64 `UNWIND_INFO` tables via its whole-module writer (`0x14f410`) and runtime relocator (`0xe1ba0`), persists compressed `AGLF\x04\0\0\0` v4.0 caches under `%LOCALAPPDATA%\ibt`, and redirects live function entries using 5-byte `E9 <rel32>` relative jumps (or appends `.static` and merged `.pdata` sections in `StaticBT` mode).

Independent benchmark investigations—including [Tom's Hardware's gaming evaluation of iBOT](https://www.tomshardware.com/pc-components/cpus/intels-binary-optimization-tool-tested-and-explained-how-the-ibot-translation-delivers-up-to-18-percent-faster-gaming-performance-8-percent-on-average) (up to 18% higher gaming frame rates and 8% on average) and Primate Labs' [Geekbench 6 analysis under Intel's BOT](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/) alongside [Geekbench's iBOT policy post](https://www.geekbench.com/blog/2026/03/geekbench-6-and-intels-binary-optimization-tool/)—demonstrated substantial front-end instruction-cache and branch-prediction gains from this binary translation pipeline.

## 2. Platform Performance Package (`v26.08.100.3`) Inventory & Silicon Gating

### 2.1 Extracted Installer & Component Digests

Unpacking the WiX Burn cabinets (`ux.cab` and `attached.cab`) inside `PlatformPerformancePackageInstaller.exe` (`103,793,648` bytes, SHA-256 `33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786`) yields the full runtime stack:

| Component | Version / Build | Size (Bytes) | SHA-256 Digest | Verified Role |
| :--- | :--- | ---: | :--- | :--- |
| `ibtpgo64.dll` | `v1.0.10072.1125` | `36,988,664` | `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` | Core XED + LLVM 19.1.7 BOLT translator, `AGLF` v4.0 cache engine, `StaticBT` rewriter, and 5s P-core pinner |
| `kpe_apo.sys` | IPPP `26.08.100.3` | `133,880` | `c9dd2db9c3d776b77b95bbd1ac4fc74c98c8c9abb47c8fcbe6e0d8c56bd02ac6` | Kernel process-notification driver publishing `\BaseNamedObjects\APOParameters` (`0x268`-byte app records) and queuing startup APCs |
| `APO_PROCS64.dll` | IPPP `26.08.100.3` | `59,640` | `97fef0e3ad94fc8c7497a1905c32936a93ffd308549932e60de804c76cf43aff` | User-mode APC bootstrapper applying `HookMask` topology filters and injecting `ibtpgo64.dll` before `main` |
| `apo.config` | `9.1.10011.2963` | `25,735` | `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757` | ESIF container storing 21 `LZMA_ALONE` JSON segments for SKU gating, thread masks, RDT L3 CAT, and prefetcher tuning |
| `DptfPolicyApplicationOptimizer.dll` | IPPP `26.08.100.3` | `2,087,160` | `b023241f699e86fac1e006b05da911932578aeae7e9f050f2ac9249a2b6b19df` | Dynamic Tuning Technology (DTT) plugin programming RDT L3 Cache Allocation and 16 hardware prefetcher registers |
| `trace-agent.exe` | `v1.9.78.5` | `4,155,480` | `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441` | Local catalog service syncing `BTF0` profiles from `https://traces.optimize.intel.com/v1` and serving `\\.\pipe\bt_ipc` |
| `IbtWer.dll` | `v1.0.10072.1125` | `1,168,120` | `9c78746f197949e6af184fe0fe2617234a944f1a72699663fa8a944d92f59477` | Out-of-process WER exception module (`OutOfProcessExceptionEventCallback` at `0x67e40`) marking faulting `.bt` caches `::crashed` |

### 2.2 Outer Driver/Policy Gating vs. Translator-Internal CPU Check

While [Intel's supported processor documentation](https://www.intel.com/content/www/us/en/support/articles/000102685/processors.html), [Intel Application Optimization overview](https://www.intel.com/content/www/us/en/support/articles/000095419/processors.html), [APO troubleshooting guide](https://www.intel.com/content/www/us/en/support/articles/000102604/processors.html), and [iBOT game expansion announcement](https://game.intel.com/stories/intel-binary-optimization-tool-expands-game-support/) limit retail iBOT support to Arrow Lake Refresh ("Plus") and Panther Lake-H SKUs, binary inspection proves this gating lives entirely outside `ibtpgo64.dll`:

- **PnP PCI Device Binding (`kpe_apo_ext.inf`)**: Binds `SWC\VID8086_DTTTECH_1.0` exclusively to Dynamic Tuning PCI device IDs `PCI\VEN_8086&DEV_AD03` (Arrow Lake) and `PCI\VEN_8086&DEV_B01D` (Panther Lake).
- **`apo.config` 21-Segment Brand-String Policy**: Decompressing all 21 `LZMA_ALONE` JSON segments via `ipf_cmp.dll!IpfDecompress` (`0x11e0`) shows that non-Plus Arrow Lake processors (`Core Ultra 9 285K`, `265K/KF`, `245K/KF`, `285HX..235HX`) share the exact same silicon CPUIDs (`0xC066` / `0xC06A`) and DTT PCI device (`0xAD03`) as Arrow Lake Refresh, yet their JSON segments hardcode `"IBTSupported": false`. Only 4 segments set `"IBTSupported": true` (all opt-in via `"IBTDefaultEnabled": false`):
  - **Segments 03–05**: Arrow Lake Refresh (`Core Ultra 5 250K/KF Plus`, `Core Ultra 7 270K/KF Plus`, `Core Ultra 7 270HX Plus`, `Core Ultra 9 290HX Plus`, plus a surviving Segment 05 brand-string `"IBTSupported": true` entry for the canceled desktop `Core Ultra 9 290K Plus`—retained in `apo.config` even though Intel officially canceled the desktop `290K Plus` in March 2026 [[VideoCardz](https://videocardz.com/newz/intel-officially-confirms-core-ultra-9-290k-plus-will-not-be-released); [Tom's Hardware](https://www.tomshardware.com/pc-components/cpus/intel-confirms-rumored-core-ultra-9-290k-plus-has-been-scrapped-potential-core-ultra-9-285ks-special-edition-also-off-the-table-as-arrow-lake-refresh-rolls-out)], explaining why leaked `290K Plus` prototypes ran iBOT out of the box [[Tom's Hardware prototype analysis](https://www.tomshardware.com/pc-components/cpus/the-core-ultra-7-270k-was-too-good-so-intel-scrapped-the-flagship-core-ultra-9-290k-plus-benchmarks-of-the-290k-prototype-find-slim-2-percent-faster-performance-in-gaming-and-applications)], whereas `ibtpgo64.dll` itself contains zero CPU SKU or `290K Plus` strings) across `19` unique games.
  - **Segment 09**: Panther Lake-H (`Core Ultra 9 386H` and `Core Ultra 7 356H`, CPUIDs `0xC06C` / `0xC06D`) across `5` games.
- **Co-Orchestrated Hardware Prefetcher & L3 CAT Tuning**: `DptfPolicyApplicationOptimizer.dll` applies silicon-level tuning concurrently with `ibtpgo64.dll`, programming `16` hardware prefetcher registers (`RegisterIndex 0..15`) and Intel Resource Director Technology (RDT) L3 Cache Allocation (`RdtCatTuningParameters`, which in Segments 04–05 grants `SOTTR.exe`'s 2 critical threads exclusive access to `75%` of L3 cache while restricting non-critical threads to `25%`).
- **Translator-Internal Gate (`0x1fd8ae`–`0x1fd8dd`)**: Inside `ibtpgo64.dll`, the singleton initializer checks zero CPU family, model, stepping, or brand-string fields. It executes `CPUID(EAX=0)` and checks only `"GenuineIntel"` (`EBX = 0x756e6547`, `EDX = 0x49656e69`, `ECX = 0x6c65746e`, failing to `0x1fd9c5` otherwise) before matching the host executable stem against its internal 57-stem preset hash table (`0x1fd9d7`).

## 3. Complete Binary Anatomy of `ibtpgo64.dll` (`100%` Mapped)

### 3.1 PE Header, Sections & IAT Imports

`ibtpgo64.dll` (`36,988,664` bytes, built `2026-07-13 04:05:48`, `ImageBase = 0x180000000`) comprises `14` PE sections and `270` IAT imports (`KERNEL32.dll`: `228`, `ADVAPI32.dll`: `21`, `dbghelp.dll`: `13`, `Cabinet.dll`: `7` ordinals, `VERSION.dll`: `1`):

| Section | VirtualAddress (RVA) | Virtual / Raw Size (Bytes) | Architectural Purpose |
| :--- | :--- | ---: | :--- |
| `.text` | `0x0001000` | `24,450,326` | All 13 linked code zones (`clang-cl` Intel host wrapper + MSVC PGO BOLT/LLVM 19/UCRT) |
| `.rdata` | `0x1753000` | `10,516,108` | Read-only constants, 207 RTTI vtables, `CompleteObjectLocator`s, FlatBuffers reflection tables, jump tables |
| `.data` | `0x215b000` | `1,024,976` | Mutable globals, `TypeDescriptor` instances, 103 `ConfigOption<T>` singletons, pass registries |
| `.pdata` | `0x2256000` | `1,097,568` | `91,464` 12-byte `RUNTIME_FUNCTION` records (`62,781` roots + `28,683` `UNW_FLAG_CHAININFO` fragments) |
| `.detourc` | — | `8,752` | Embedded Microsoft Detours trampoline code pool |
| `.detourd` | — | `24` | Embedded Microsoft Detours metadata block |
| `.fptable` | — | `256` | Fast-path dispatch pointer table |
| `.retplne` | — | `200` | Retpoline indirect branch mitigation stubs |
| `.tls` | — | `81` | Thread-local storage template |
| `_RDATA` | — | `5,120` | `574` absolute jump-table pointers for CRT AVX/ERMS `memset`/`memcpy` (`0x172aaa0`–`0x172c53a`) |
| `data` | — | `240` | Auxiliary static data segment |
| `text` | — | `233` | Auxiliary code stub segment |
| `.rsrc` | — | `1,192` | Version resource (`v1.0.10072.1125`) |
| `.reloc` | — | `217,872` | High-entropy 64-bit base relocation directory |

### 3.2 All 13 Contiguous `.text` Link-Order Zones (`91,464` `.pdata` Records)

Every 12-byte `RUNTIME_FUNCTION` entry in `.pdata` partitions cleanly across 13 contiguous static-link-order `.text` zones:

| Zone # | Zone Identifier | `.text` RVA Range | Root Functions | Chained Fragments | Covered Code Bytes (Root + Chained) | Primary Subsystems & Classes |
| ---: | :--- | :--- | ---: | ---: | ---: | :--- |
| 1 | `skr_ipc_and_bt_messages` | `0x0001000..0x00537f0` | `1,128` | `0` | `279,840` | `skr::ipc::IpcClientChannel`, `BtMessageHeader` (`0x34000`), FlatBuffers codecs (`0x20a20`–`0x21780`), SID check (`0x33a44`), WIL |
| 2 | `ibtpgo_core_config_and_cache` | `0x00537f0..0x009fd40` | `2,105` | `0` | `296,308` | `WinCompressor` (`0x53800`), `DllMain` (`0x569d0`), 103 `ConfigOption<T>`, `register_compiled_numeric_ids` (`0x69426`), `AglfFileHeader` |
| 3 | `ibtpgo_translator_sdk_staticbt` | `0x009fd40..0x00e8230` | `2,005` | `0` | `279,749` | `Translator` (`0xa3e91`), `PersistentStorage` (`0xb9018`), `StaticBT` (`0xdad40`), `TranslationImageMetadata` (`0xd98d0`), Relocator (`0xe1ba0`), `LdrLoadDll` hook (`0xe3240`) |
| 4 | `ibtpgo_eh_engine_and_writers` | `0x00e8230..0x01730c0` | `3,357` | `0` | `541,943` | `EH::TableSEH`/`CXXFH3`/`CXXFH4`/`GSHandlerCheck`, `SEHWriter`..`GSWriter` (`0x11f180`), PCI `VEN_10DE` scan (`0x10a3ce`), `PerformanceController` (`0x10b823`), Whole-Module Writer (`0x14f410`) |
| 5 | `ibtpgo_dispatch_fd_xed_exports` | `0x01730c0..0x02089f0` | `3,114` | `0` | `588,389` | 23-site Pass Dispatcher (`0x175ef0`–`0x18ac01`), Thunk Overlap Filter (`0x183ee7`), Intel XED `v2025.06.08`, `IbtInit` (`0x1f6610`), CPUID gate (`0x1fd8ae`), `SetIbtConfig` (`0x202ac0`) |
| 6 | `crt_xcu_static_initializers` | `0x02089f0..0x026a130` | `1,279` | `96` | `367,165` + `20,016` | `1,348+` `.CRT$XCU` static C++ `llvm::cl::opt`, BOLT, and `AngelFire*` option constructors |
| 7 | `apc_detours_and_dbghelp` | `0x026a130..0x0275000` | `157` | `32` | `36,534` + `2,573` | Export Ordinal 1 (`0x26a260`), embedded Microsoft Detours (`0x26f210`), `DbgHelp` dynamic loader (`0x273681`) |
| 8 | `llvm_bolt_and_angelfire_passes` | `0x0275000..0x03b4000` | `2,584` | `2,436` | `777,035` + `437,575` | Upstream BOLT core + 21 `BinaryFunctionPass` drivers (`vt=0x1ec7898`–`0x1ec84a8`), including 13 custom `AngelFire*`/`IBT*` passes |
| 9 | `msvc_cxx_eh_and_rtti_runtime` | `0x03b4000..0x03be000` | `150` | `16` | `21,982` + `1,576` | Static `msvcprt`/`vcruntime` C++ exception dispatch, `type_info`, `operator new`/`delete` (`0x3ba2ac` / `0x3ba304`) |
| 10 | `llvm19_mc_and_target_core` | `0x03be000..0x0820000` | `8,917` | `7,122` | `2,814,729` + `1,484,564` | LLVM 19.1.7 `MCInst`, `MCStreamer`, internal `x86_64-pc-linux-gnu` ELF container, X86 target tables |
| 11 | `angelfire_ir_vect_misp_helpers` | `0x0820000..0x0879000` | `498` | `641` | `227,628` + `123,224` | DOT graph dumper (`0x820095`), `AngelFireVect` IR lifter (`0x826000`–`0x855000`), `IBTMispredictOpt` `PRED` builder (`0x855806`), frame legalizer (`0x860670`) |
| 12 | `llvm19_codegen_and_analysis` | `0x0879000..0x16ecc00` | `35,329` | `18,232` | `9,288,780` + `5,174,428` | LLVM 19.1.7 `SelectionDAG`, `PassManager`, loop/scalar/vector analyses, ELF/COFF object emission |
| 13 | `ucrt_vcruntime_and_iat_thunks` | `0x16ecc00..0x1753000` | `2,158` | `108` | `363,415` + `16,253` | `_DllMainCRTStartup` (`0x16ecda0`), static `libucrt`, 9-table AVX/ERMS `memset`/`memcpy` (`0x172aaa0`), `270` IAT thunks |

*(Note on raw RVA spans vs. `.pdata`-summed extents: each zone's raw RVA span `end_rva - start_rva` includes inter-function `INT3`/`NOP` 16-byte alignment padding and tiny leaf thunks without `.pdata` unwind entries—for example, Zone 11 spans `364,544` B / `356.0 KiB` raw [`0x0820000..0x0879000`] with `350,852` B / `342.6 KiB` of `.pdata`-summed functions [`227,628` + `123,224`], Zone 12 spans `15,154,176` B / `14.45 MiB` raw [`0x0879000..0x16ecc00`] with `14,463,208` B / `13.79 MiB` [`14.46 MB` decimal] of `.pdata`-summed functions [`9,288,780` + `5,174,428`], and the combined `AngelFireVect` IR lifter + LLVM 19.1.7 CodeGen span `0x0826000..0x16ecc00` covers `15,494,144` B / `14.78 MiB`.)*

#### Dual-Toolchain Build-Split Invariant (`0x02089f0`)

- **Below `0x02089f0` (Zones 1–5, `clang-cl` Host & Runtime Prefix)**: `11,709` root functions and **`0`** `UNW_FLAG_CHAININFO` chained fragments (`C:\skr\build\ninja-clang-release\...`), built without PGO cold splitting.
- **At/Above `0x02089f0` (Zones 6–13, MSVC PGO Compiler & CRT Suffix)**: `51,072` root functions and all **`28,683`** `UNW_FLAG_CHAININFO` chained cold fragments.

### 3.3 MSVC x64 RTTI Catalog, Exports & `SetIbtConfig` Retail Lockout

- **RTTI Inventory**: Scanning `.rdata` and `.data` recovers `592` `TypeDescriptor` records (canonical list SHA-256 `83ba8ab4a7492b1152f2936474909e78274404bdf322b48d8d82ddb020371835`), `207` `CompleteObjectLocator` records, and `207` RTTI-backed vtables totaling `791` virtual method slots (canonical vtable SHA-256 `e3e90fb21a7fa4a38b0799100b1deae61e2c613e92254b44bc330383589b5bf4`).
- **Entry & 5 Exported Symbols**:
  - `AddressOfEntryPoint` (`0x16ecda0`, `_DllMainCRTStartup`) runs static constructors and calls `DllMain` (`0x569d0`: `mov eax, 1; ret`), leaving an unstarted window for `APO_PROCS64.dll` configuration before translation begins.
  - **Ordinal 1 (`0x26a260`)**: APC/bootstrapper helper entry.
  - **Ordinal 2 `?findme@@YAXPEBX@Z` (`0x202aa0`)**: 16-byte SSE tag comparator matching `4776c1f7003cf64f94aa606ed010ded2`.
  - **Ordinal 3 `IbtInit` (`0x1f6610`–`0x1f8806`)**: Registers `IbtWer.dll` (`0x1f67a9`), detours `kernel32!SetUnhandledExceptionFilter` (`0x1f69b6`), `ntdll!LdrLoadDll` (`0xe3240`), and `ntdll!LdrUnloadDll` (`0xe3f1c`), enumerates `SYSTEM\CurrentControlSet\Enum\PCI` for `VEN_10DE` (`0x10a3ce`) to auto-include NVIDIA's `nvwgf2umx.dll` user-mode DirectX driver, and launches `RuntimeEngine`.
  - **Ordinal 4 `SetIbtConfig` (`0x202ac0`) & Ordinal 5 `SetIbtConfigProxy` (`0x203a00`)**: Although `SetIbtConfig` compiles a 103-case switch jump table (`0x1ecea2c`) covering internal flags such as `ProfileFile` (`0x0d`), `DoVect` (`0x21`), and `StaticBT` (`0x5b`), `register_compiled_numeric_ids` (`0x69426`–`0x69987`) exposes **only two external numeric IDs** in retail builds:
    - `0xFFFFFD89` (`-631`): `Settings::PinnedThreadAffinity` (parser `0x83850`)
    - `0xFFFFFD8A` (`-630`): `Settings::TargetImageList` (parser `0x85690`)
  - None of the 15 preset callbacks in the 57-stem executable whitelist (`0x87870`–`0x8e570`) enable `DoVect`, `DoDeVector`, or `DoReVectorizer` (which remain `0`). Following earlier press coverage of experimental vectorization ([Tom's Hardware](https://www.tomshardware.com/pc-components/cpus/geekbench-investigates-up-to-30-percent-jump-with-intels-ibot-performance-gain-attributed-to-newly-vectorized-instructions), [TweakTown](https://www.tweaktown.com/news/110784/intels-ibot-does-more-than-code-rearrangement-geekbench-notes-14-6x-more-vector-instructions-in-new-tests/index.html)), `geekbench_avx2.exe` is absent from `v1.0.10072.1125`'s 57-stem whitelist and appears only in four diagnostic log-filename literals.

## 4. Wire (`skr-ipc`), Compression (`WinCompressor`), Cache (`AGLF` v4.0) & `StaticBT` Schemas

### 4.1 `\\.\pipe\bt_ipc` Security & 16-Byte `BtMessageHeader`

`skr::ipc::IpcClientChannel` (`vt=0x1bf7048`) queries pipe ownership via `GetSecurityInfo` (`0x23ffd`) and `sid_utils.cpp` (`0x33a44`), rejecting the named pipe unless owned by `SECURITY_LOCAL_SYSTEM_RID` (`0x33c0b`) or `DOMAIN_ALIAS_RID_ADMINS` (`0x33efe`).

Every packet starts with a 16-byte little-endian `<BBHIQ` `BtMessageHeader` (packed at `0x31dfb`, parsed at `0x3326f`, validated at `0x34000`, verified across `57` Unicorn test vectors with `48` accepted and `9` rejected):

| Offset | Type | Field | Validation Rule (`0x34000` & `0x319fc`) |
| :--- | :--- | :--- | :--- |
| `+0x00` | `uint8_t` | `major_version` | Wire value `1` (`0x34008` accepts `0` or `1`, rejects `>= 2`; `0x319fc` checks exact channel major match) |
| `+0x01` | `uint8_t` | `minor_version` | Wire value `0` |
| `+0x02` | `uint16_t` | `message_type` | Must be in `1..8` (9-entry name table at `0x1bf6fa8`: `0=Invalid`, `1=GetTrace`, `2=GetTraceResponse`, `3=UploadCrashData`, `4=UploadCrashDataResponse`, `5=GetSetConsent`, `6=GetSetConsentResponse`, `7=GetVersionedBinary`, `8=GetVersionedBinaryResponse`) |
| `+0x04` | `uint32_t` | `total_size` | `16 + len(payload)` (`0x341b7` rejects `< 16`) |
| `+0x08` | `uint64_t` | `correlation_id` | Request/response correlation tag |

### 4.2 All 5 FlatBuffers IPC Codecs (`0x1ed75fa`–`0x1ed7612`)

Clean-room serializers in `binary_anatomy.py` match `ibtpgo64.dll`'s native builders byte for byte in Unicorn:

| Identifier | `BtMessageType` | Builder / Verifier RVA | Root Table Layout | Canonical Unicorn-Verified Test Payload Digest (SHA-256) |
| :--- | :--- | :--- | :--- | :--- |
| `GTQ0` | `GetTrace` (`1`) | `0x20a20` / `0x21ab0` | `[voff 4] vector<Offset<BtImage>>`, `[voff 6] uint8 flag`; `BtImage = (module_name, process_name, app_version, pdb_rsds[16B GUID + u32 age], hash_info[bytes, u8 alg, u8 kind])`. Rejects empty module list (`0x29ff`) or dual RSDS+hash (`0x2ae5`). | `0ea917ba6116fe9d048b93b6bbf05d6c92722f6a25e798fc01fe72fd270430ae` (`32` B) |
| `GTR0` | `GetTraceResponse` (`2`) | `0x210b0` / `0x5c00 -> 0x5ef0 -> 0x6340` | `[voff 4] uint8 status`, `[voff 6] Offset<BTF0Profile>` (16-byte aligned nested `BTF0`), `[voff 8] Offset<String> trace_name`. Across 32 MSI-bundled profiles, `BTF0` holds `3,689,417` 40-byte branch rows and `3,271,049` 32-byte LBR range intervals. | `e193ac9c9cb109906476d29f07aaa83d1b9fecfc62b706c2c7de4e60230405d4` (`344` B) |
| `UCQ0` | `UploadCrashData` (`3`) | `0x21510` | `[voff 4] Offset<String> application_name`, `[voff 6] vector<uint8> crash_data` | `49bbed9981dd1042a16089f2c7a9c836852d4aa2e9c0ea8a9782088f324aad42` (`52` B) |
| `UCR0` | `UploadCrashDataResponse` (`4`) | `0x21650` | `[voff 4] uint8 status` (schema default `= 3`, omitted from table when equal to `3`) | `60917a547f6a59c63613178449dab19e5dce6653303bdf3959e2636a42a80736` (default `3`) |
| `GBQ0` | `GetVersionedBinary` (`7`) | `0x21780` | `[voff 4] vector<Offset<VersionedBinaryEntry(name, version)>>`, `[voff 6] uint8 flag` | `9d33d58c1c14256f7e3a449f2cc14e9beeabd48d06d52841f92af674b0985279` (`96` B) |

### 4.3 `WinCompressor` (`Cabinet.dll` Ordinals) & `AGLF` v4.0 Persistent Cache

`PersistentStorage` (`0xb9018`–`0xbd260`) stores per-module files under `%LOCALAPPDATA%\ibt` (appending `_admin` to the stem when elevated at `0xbce1e`):

- `.fd` (`0xbcfb1`, `FuncDiscoveryFileHeader`, `vt=0x1ec3548`): Cached XED function-discovery extents `(rva, size, is_function)` and module-relative RVA pairs.
- `.bt` (`0xbcea4`, `ImageBTedFileHeader`, `vt=0x1ec3698`): Cached linked code, unwind bytes, three `<3B3IQ` `Relocation` vectors (`remaining`, `trampolines`, `layout`), and `uint32_t[]` static exception word offsets (reducing ~40s cold translation to ~2s warm load).
- `.btmc` (`0xbd0bd`): Module crash tracking record.
- `.omc` (`0xbd1c9`): Optimized module metadata cache.

`WinCompressor` (`vt=0x1ec2a28`, virtual slots `0x53800`, `0x53870`, `0x539e0`, `0x53ae0`) imports `Cabinet.dll` by ordinals `(30, 31, 33, 35, 40, 43, 45)` to invoke Windows `<compressapi.h>` (`CreateCompressor`, `Compress`, `CloseCompressor`, `CreateDecompressor`, `Decompress`, `CloseDecompressor`, `SetCompressorInformation`) and prepends an 8-byte `<2I` `[compressed_size, uncompressed_size]` frame.

The `AGLF\x04\0\0\0` (**A**n**G**e**LF**ire v4.0) file envelope layout is:

1. `0x00..0x0F`: `"AGLF\x04\x00\x00\x00"` + 8 zero bytes.
2. `0x10..0x4F`: `<3Q8s16sQH6x` (`uncompressed_size`, `framed_size`, `compression_algorithm`, `build[8]`, `build_id[16]`, `extension_size`, `header_flags` in `1..0xff`). If an unhandled exception occurs inside a translated region, `IbtWer.dll` (`0x67e40`) tags the `.bt` cache `::crashed` so future runs bypass it.
3. `0x50..(72 + extension_size)`: Three 8-byte-aligned `[uint64_t len, bytes...]` extension blobs (`ImageIdentity` FlatBuffer, serialized compiler settings string, and module identifier string) terminated by `uint64_t(0)`.
4. `(72 + extension_size)..EOF`: `WinCompressor`'s `<2I` frame + compressed FlatBuffer payload.

### 4.4 Live 5-Byte `E9` Thunking vs. `StaticBT` Offline PE Rewriting (`0xdad40`–`0xde23f`)

- **Live Mode**: After `0xe1ba0` (`apply_runtime_relocations`) succeeds, the **thunk overlap filter** (`0x183ee7`) rejects functions shorter than `5` bytes or functions whose interior prologue bytes `[entry+1..entry+4]` are targeted by profile branches. Qualifying functions receive dynamic unwind registration (`RtlAddFunctionTable`) and an atomic 5-byte `E9 <rel32>` entry patch.
- **`StaticBT` Mode**: Runs 14 passes (auto-enabling `AngelFireSerialize` at `0x397930` to replace `MFENCE` with `SERIALIZE`), rewrites external `FF 25` indirect trampolines in-place to `E9 <rel32>; 90`, rebases static exception RVAs, appends `.static` and a merged sorted `.pdata` section, updates `SizeOfImage` and `DATA_DIRECTORY[3]`, and writes `<stem>.modified.exe` (`0xdd989`) or `<stem>.modified.dll` (`0xdd974`).

## 5. The 23-Site BOLT + AngelFire Pipeline & `PerformanceController`

### 5.1 Pass Invocation Order (`0x175ef0`–`0x18ac01`)

| Default State | Pass Name | Driver RVA | Key Transformation |
| :--- | :--- | :--- | :--- |
| **On (1/13)** | `RemoveNops` | `0x331560` | Strips architectural NOP padding from lifted basic blocks |
| **On (2/13)** | `NormalizeCFG` (early) | `0x330050` | Canonicalizes basic-block edges and fallthroughs after XED lifting |
| *Debug* | `IBTDebugDumpPass` | `0x3333e0` | Optional CFG / DOT diagnostic emitter (`0x820095`) |
| *Off* | `AngelFireRemovePrefetch` | `0x336cb0` | Strips redundant software prefetch instructions |
| *Off* | `AngelFireNtStoreOptimizer` | `0x3378b0` | Optimizes non-temporal streaming store sequences |
| *Off* | `AngelFireVect` | `0x346f40` | Binary loop auto-vectorizer backed by custom IR lifter (`0x826000`–`0x855000`) |
| *Off* | `IBTPeekCmpxchg` | `0x34d0b0` | Lowers hot `LOCK CMPXCHG` loops into optimistic read-before-CAS retries |
| **On (3/13)** | `IndirectCallPromotion` | `0x359b60` | Promotes hot indirect calls and jump-table switch cases using frequency or LBR misprediction selectors |
| **On (4/13)** | `AngelFireInliner` | `0x3657c0` | Profile-guided binary-level small-callee inlining |
| **On (5/13)** | `IBTMispredictOpt` | `0x369720` | Converts high-misprediction short conditional diamonds into branchless `CMOVcc`/`SETcc` (`PRED` builder `0x855806`) |
| **On (6/13)** | `ReorderBasicBlocks` | `0x3307c0` | ExtTSP basic-block layout optimization and hot/cold block partitioning |
| **On (7/13)** | `AngelFireFalseDepBreaker` | `0x36a890` | Inserts `XORPS` / register-clearing idioms to break false partial-register and XMM loop-carried dependencies |
| **On (8/13)** | `SplitFunctions` | `0x37b730` | Splits cold basic blocks into separate cold fragments with `UNW_FLAG_CHAININFO` unwind metadata |
| **On (9/13)** | `ReorderFunctions` | `0x3824b0` | HFSort call-graph function clustering to minimize I-cache and iTLB misses |
| *Off* | `AngelFireMAPAdder` | `0x388b80` | Microarchitectural alignment/padding pass |
| *Off* | `ReorderData` | `0x38c130` | Profile-guided hot read-only data clustering |
| *Off* | `AngelFireDeVector` | `0x3929b0` | Scalarizes suboptimal narrow SIMD sequences |
| *Off* | `AngelFireReVectorizer` | `0x395400` | Re-packs scalar/narrow vector ops into wider SIMD widths |
| **On (10/13)** | `FixupBranches` | `0x331480` | Finalizes inter-block/inter-fragment branch opcodes after layout and splitting |
| **On (11/13)** | `NormalizeCFG` (late) | `0x330050` | Late CFG cleanup post-branch fixup |
| **On (12/13)** | `AngelFireTPause` | `0x3975c0` | Optimizes spin-wait `PAUSE` loops with user-level `TPAUSE` |
| *StaticBT On* | `AngelFireSerialize` | `0x397930` | Replaces `MFENCE` serialization barriers with `SERIALIZE` (enabled automatically in `StaticBT`) |
| **On (13/13)** | `AlignerPass` | `0x398790` | Aligns hot function and loop entries to cache-line boundaries |

### 5.2 5-Second `PerformanceController` Thread Pinner (`0x10b823`)

When `PinHotThreads=1`, `PerformanceController` (`vt=0x1ec2b20`) samples per-thread CPU share every `5` seconds (requiring `>= 1%` system idle time and pausing after `5` inactive windows) and pins up to `4` hot software threads (`>= 6%` process CPU share by default, or `>= 12%` under the `FarCry6` preset) onto physical P-cores via `mt19937(5489)` selection, identity mapping, or exclusive core eviction.

## 6. Clean-Room Compiler & Unwind Parity Verification ([MCShotty/ibotstuf](https://github.com/MCShotty/ibotstuf))

The clean-room Python reconstruction achieves `100%` Linux-verifiable compiler, wire, and SEH unwind parity (`256/256` unit tests passing in `0.058s`):

### 6.1 Baseline Linked Code Parity (Reconstructions 801–802)

- **Unity `mono-2.0-bdwgc.dll` (Default 13-Pass Pipeline)**: `601` selected functions (`9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed`, `BTF0` `2f1a30e6-35d5-4b5e-bdd4-e3be119db54a` SHA-256 `9b9ef6268c46bdf51565d52904abae3e1464d35723ac4173d4225851859589a8`) emit `1,504,272` byte-identical output bytes (`322,132` B hot code `[21.4%]`, `1,146,668` B cold code `[76.2%]`, `11,392` B switch tables, `24,080` B hot + chained-cold unwind tables).
- **Windows `zlib` & `xxHash`**: Byte-exact linked output across `zlib` (`23` functions -> `43,788` B, including 22-site combined pass parity) and five `xxHash` workloads.

### 6.2 Full Binary Anatomy & Unicorn Wire Parity (Reconstruction 803)

- **Module**: `binary_anatomy.py` | **Evidence Receipt**: `ibtpgo-full-binary-anatomy.json` (SHA-256 `89f974c23e54234e34061e377562167e8aa02c2f7259896a3ca9700b4eba1402`).
- Verified all `91,464` `.pdata` entries, all `592` RTTI `TypeDescriptor`s and `207` vtables, `DllMain` (`0x569d0` returning `1`), `"GenuineIntel"` CPUID check (`0x1fd8ae`–`0x1fd8dd`), all `57` Unicorn test cases of `validate_message_header` (`0x34000`), and byte-exact `GTQ0`, `GTR0`, `UCQ0`, `UCR0`, and `GBQ0` FlatBuffers payloads.

### 6.3 Co-Translated SEH Handler Dispatch & Wine 10 `RtlVirtualUnwind` Parity (Reconstruction 804)

- **Module**: `check_translated_handler_unwind.py` | **Evidence Receipt**: `wine-translated-handler-unwind.json` (SHA-256 `9e5fc1d1334887a32921e85f25b8ed01b174ea1c6e8ac23a7ea20128afd9a893`; Wine 10 `ntdll.dll` SHA-256 `5e3846b0c3cdcb4009a5837719cbc02f2635892ed788bc2e592e344cced6b0c2`).
- Revealed a two-path `GSWriter` optimization (`0x11f180` / `0x11d7e0`) on a MinGW-w64 x64 DLL pairing a protected caller (`bridge -> invoke`) with a custom AMD64 SEH language handler (`custom_handler`):
  - **Untranslated Handler**: `GSWriter` emits a trailing `FF 25 [rip+disp]` + 8-byte pointer stub (`E9 <rel32>; 90` in `StaticBT`).
  - **Co-Translated Handler**: `GSWriter` elides the stub and binds `bridge`'s translated `UNWIND_INFO` handler RVA directly to `custom_handler`'s translated hot entry while `0xdc456` patches a 5-byte `E9` entry thunk onto source `custom_handler`.
- Across `3` profiles (`mixed`, `even`, `odd` with hot + `0x21` chained-cold split fragments), live and `StaticBT` modes, and `2` load bases (`0x1800000`, `0x2800000`), all **`96` end-to-end SEH dispatches** and all **`2,124` `RtlVirtualUnwind` instruction-boundary checks** (`2,076` hot/cold boundaries + `48` entry-thunk checks) completed with **`0` differences across all 20 Win64 registers** (`RSP`, `RIP`, `RBX`–`R15`, `XMM6`–`XMM15`).

### 6.4 Miss-Selected Mono Whole-Module Native Writer Parity (Reconstruction 805)

- **Module**: `audit_package_mono_miss_writer.py` | **Evidence Receipt**: `package-mono-miss-promotion.json` (SHA-256 `af1391d62f05ae8376a105170764845b47aba1b8536da407f2b90feedd1b8558`).
- Executing `mono-2.0-bdwgc.dll` (`601` functions, `47,353` blocks, `331,067` `MCInst`s) under LBR misprediction switch promotion (`use_mispredicts = True`, `minimum_miss_percent = 1`, rewriting `18` switch sites with `43` comparisons) through `ibtpgo64.dll`'s native 13-pass pipeline (`0x175ef0..0x18ac01`), whole-module writer (`0x14f410`), and relocator (`0xe1ba0`) verified all `1,503,640` bytes, `46,082` layout relocations (`2632bc571561af55b0f98cf8334ed2ea31122cee326984b3aa76fb41849d1231`), and `11,976` source relocations (`b0d6d2da68122841fc469a5fecfe7a004d7cb7c68b32dcaa4c46b76775d9c6b1`):

| Artifact / Placement | Byte Size | Verified SHA-256 Digest (Native `ibtpgo64.dll` == Clean-Room Python) |
| :--- | ---: | :--- |
| Unlinked Module Image | `1,503,640` | `7be3dc9d984afb17051f314ff4dd4beca8f3b625a9b1cfbb5e1fca16bbfe2c41` |
| Linked at `0x140000000` | `1,503,640` | `453c1e1f148c08345030bca96b4af53f34a4ff68057fa4bf2610354675aaa023` |
| Linked at `0x7f0000000000` | `1,503,640` | `e16ef3f86246f3f22b59199916478594d32cba9678b03296345ef91fb8c6d31c` |

### 6.5 Production Switch-Table Relocation Gate & `.pdata` `UNWIND_INFO` Indexer (Reconstruction 806)

- **Modules**: `pdata_unwind_index.py` & `test_mono_miss_writer_and_pdata_index.py`.
- **Switch-Table Relocation Proof**: `Translator` (`0xa3e91 -> 0xd98d0`) initializes `TranslationImageMetadata` with `meta + 0x58 == 0`, and no pass through `DISPATCH_RETURN` (`0x18ac01`) alters it. Relative 32-bit PIC switch tables emit `kind = 6` rows into `meta + 0xf0` and pass `0xe1ba0` (`apply_runtime_relocations`, which accepts layout kinds `{1, 3, 4, 5, 6}`) in both live (`0xc3947 -> 0xc3966`) and `StaticBT` (`0xc370a -> 0xd87a0`) drivers. Any surviving 64-bit absolute switch table (`jmp qword ptr [reg*8 + disp32]`) emits `kind = 0` rows into `meta + 0xf0`, causing `0xe1ba0` to return `0`—aborting live thunk installation (`0xc394e -> 0xc3ed9`) and leaving `StaticBT`'s `.static` section unpopulated (`fixups_rejected`).
- **`.pdata` `UNWIND_INFO` Symbol Indexer**: Decodes AMD64 `UNWIND_INFO` (versions `1` and `2`, `UWOP_PUSH_NONVOL` through `UWOP_PUSH_MACHFRAME`) frame allocations, non-volatile GPR/XMM save counts, chained parent RVAs, PE exports, and RTTI vtable slot bindings across all `91,464` `.pdata` entries.
- **Remaining Hardware Boundary**: All static binary reverse engineering, schemas, and Linux/Unicorn/Wine compiler-parity targets are 100% complete; the only external runtime check outside Linux emulation is bare-metal Windows 11 Ring-0 validation of `kpe_apo.sys` Thread Director scheduling and `trace-agent.exe` Intel PT/LBR PMU capture on physical Arrow Lake or Raptor Lake silicon.

## 7. Sources & Companion Artifacts

### Companion Google Docs & Drive Modules
- [Primary Technical Article (Google Doc)](https://docs.google.com/document/d/1mrCPX2rjcjTitnb4G54m5igLiF8Nobww3t9YlYIFX7g/edit?usp=drivesdk&ouid=115584151586833531146)
- [Reconstructions 803–806 Clean-Room Bundle (Google Doc)](https://docs.google.com/document/d/1mu8TkyUuIeZmFZSzHw3lwE6YBgjKXPjRw_OU5CeZECI/edit?usp=drivesdk&ouid=115584151586833531146)
- [binary_anatomy.py (Google Drive)](https://drive.google.com/file/d/1DyuUnMQpXEr2XxnynwRa_uLt9MUyUoI0/view?usp=drivesdk)
- [audit_package_mono_miss_writer.py (Google Drive)](https://drive.google.com/file/d/1UOshM7OKTagv6Kt_-on2GmaypsLZ4o0_/view?usp=drivesdk)
- [pdata_unwind_index.py (Google Drive)](https://drive.google.com/file/d/1GrGD-zpqPDbr1AqrAuTtJLJ_CT_Qeht5/view?usp=drivesdk)
- [test_mono_miss_writer_and_pdata_index.py (Google Drive)](https://drive.google.com/file/d/1mr3wU6U3aH9sbLt8mD0lBfwLbEcLd-6q/view?usp=drivesdk)

### External References
- [MCShotty/ibotstuf Clean-Room iBOT Reconstruction Repository](https://github.com/MCShotty/ibotstuf)
- [Intel Platform Performance Package Official Download (v26.08.100.3)](https://www.intel.com/content/www/us/en/download/869519/intel-platform-performance-package.html)
- [Intel Binary Optimization Tool Supported Processors & Overview (Article 000102685)](https://www.intel.com/content/www/us/en/support/articles/000102685/processors.html)
- [Intel Application Optimization Overview (Article 000095419)](https://www.intel.com/content/www/us/en/support/articles/000095419/processors.html)
- [Intel Application Optimization Troubleshooting & Configuration (Article 000102604)](https://www.intel.com/content/www/us/en/support/articles/000102604/processors.html)
- [Intel Gaming: Intel Binary Optimization Tool Expands Game Support](https://game.intel.com/stories/intel-binary-optimization-tool-expands-game-support/)
- [Tom's Hardware: Intel's Binary Optimization Tool Tested and Explained](https://www.tomshardware.com/pc-components/cpus/intels-binary-optimization-tool-tested-and-explained-how-the-ibot-translation-delivers-up-to-18-percent-faster-gaming-performance-8-percent-on-average)
- [Geekbench Blog: Analyzing Geekbench 6 Under Intel's BOT](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/)
- [Geekbench Blog: Geekbench 6 and Intel's Binary Optimization Tool](https://www.geekbench.com/blog/2026/03/geekbench-6-and-intels-binary-optimization-tool/)
- [Tom's Hardware: Geekbench Investigates Up to 30% Jump With Intel's iBOT](https://www.tomshardware.com/pc-components/cpus/geekbench-investigates-up-to-30-percent-jump-with-intels-ibot-performance-gain-attributed-to-newly-vectorized-instructions)
- [TweakTown: Intel's iBOT Does More Than Code Rearrangement](https://www.tweaktown.com/news/110784/intels-ibot-does-more-than-code-rearrangement-geekbench-notes-14-6x-more-vector-instructions-in-new-tests/index.html)
