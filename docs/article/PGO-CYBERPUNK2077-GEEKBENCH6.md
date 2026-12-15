# Intel Binary Optimization Tool (iBOT): Core Profile-Guided Optimizer Architecture, *Cyberpunk 2077* Injection Pipeline, and *Geekbench 6* Deep Dive

This technical reference documents the complete binary-verified functionality of Intel's Binary Optimization Tool (iBOT) shipped inside the [Intel Platform Performance Package](https://www.intel.com/content/www/us/en/download/869519/intel-platform-performance-package.html) (`PlatformPerformancePackageInstaller.exe`, `v26.08.100.3`, `103,793,648` bytes, SHA-256 `33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786`), centered on 100% static and dynamic reverse engineering of `ibtpgo64.dll` (`v1.0.10072.1125`, `36,988,664` bytes, SHA-256 `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`) and clean-room compiler parity verification in [MCShotty/ibotstuf](https://github.com/MCShotty/ibotstuf) (`256/256` unit tests passing through Reconstruction 806).

> **Methodology & Scope**
> - **Verification stack**: Every binary landmark, `.pdata` zone bound, RTTI vtable, `skr-ipc` FlatBuffers schema, and SEH/switch-table behavior in this article was verified via static PE/XED/UNWIND inspection, Unicorn x86-64 emulation of `ibtpgo64.dll` native routines (`0x34000`, `0x569d0`, `0x1fd8ae`, `0x175ef0`–`0x18ac01`, `0x14f410`, `0xe1ba0`), and Wine 10 `ntdll.dll` `RtlVirtualUnwind` testing (`96` dispatches, `2,124` boundary checks, `0` register differences). Bare-metal Windows 11 Ring-0 Thread Director / PMU LBR hardware capture on Arrow Lake / Panther Lake silicon sits outside this Linux verification environment.
> - **Retail build vs. reviewer build**: All RVAs, digests, and lockout proofs correspond to the July 2026 retail `ibtpgo64.dll` (`v1.0.10072.1125`, built `2026-07-13`, shipped inside IPPP `v26.08.100.3`). The March 2026 Geekbench 6 `+1,366%` (`~14.6x`) vectorization findings analyzed by Primate Labs came from an earlier pre-lockout reviewer build; in `v1.0.10072.1125`, `geekbench_avx2.exe` is removed from the 57-stem preset whitelist and `DoVect` remains `0` across all retail presets.
> - **Zone 12 LLVM backend scope**: Zones 1–11 (Intel host runtime, `skr-ipc`, `AGLF` cache, XED discovery, 23-site pass dispatcher, BOLT/AngelFire passes, and `AngelFireVect` IR lifting helpers) are mapped to function and pass level; Zone 12 (`0x0879000..0x16ecc00`, `15,154,176` B raw / `14,463,208` B `.pdata`-summed) is standard upstream LLVM `19.1.7` `SelectionDAG`/CodeGen/analysis infrastructure linked for the `AngelFireVect` IR backend and is indexed at the `.pdata` symbol/zone level rather than re-implemented pass-by-pass.

# Chapter 1: Core Functionality of the Profile-Guided Optimizer (`ibtpgo64.dll`)

## 1.1 Architectural Overview: Post-Link Profile-Guided Binary Translation

Traditional Profile-Guided Optimization (PGO) requires full access to an application's C/C++ source code, an instrumented training build, and a developer recompile. Intel's Binary Optimization Tool (`ibtpgo64.dll`) eliminates source-code access entirely by performing **in-process (and offline `StaticBT`) post-link binary translation** directly on stripped, commercial Windows x64 Portable Executable (PE) binaries at runtime.

Rather than sampling hardware performance counters on the end user's PC during gameplay, retail iBOT operates as a **deterministic profile-guided binary compiler**:

1. **Pre-Recorded Hardware Telemetry (`BTF0`)**: Intel records hardware Last Branch Record (LBR) execution traces in its validation labs on target games and applications, packaging taken-branch counts, misprediction counts, and basic-block execution intervals into `BTF0` FlatBuffers profiles served from `https://traces.optimize.intel.com/v1` via `trace-agent.exe` (`v1.9.78.5`).
2. **In-Memory XED Disassembly & CFG Recovery (`FuncDiscovery`)**: Inside the target process, `ibtpgo64.dll` scans executable PE sections using Intel XED (`v2025.06.08`), reconciles `.pdata` AMD64 `RUNTIME_FUNCTION` unwind extents and indirect switch jump tables, filters out tiny or unprofiled routines (`TargetExeFuncFreq <= 20`), and lifts qualifying hot functions into `MCInst` control-flow graphs.
3. **Embedded LLVM 19.1.7 BOLT + AngelFire Pipeline**: `ibtpgo64.dll` wraps lifted functions inside an internal `x86_64-pc-linux-gnu` ELF `BinaryContext` container and executes a 23-site binary optimization pipeline (`0x175ef0`–`0x18ac01`, with `13` passes enabled by default and `10` optional microarchitectural/vectorization/debug passes).
4. **Whole-Module Code Emission, SEH Synthesis & Atomic `E9` Redirection**: The whole-module writer (`0x14f410`) and runtime relocator (`0xe1ba0`) emit cache-line-aligned hot code blocks, split cold fragments, PIC jump tables, and synthesized Windows x64 `UNWIND_INFO` exception metadata into an executable memory region, persist a compressed `AGLF\x04\0\0\0` (`.bt`) cache under `%LOCALAPPDATA%\ibt`, register dynamic unwind tables via `RtlAddFunctionTable`, and redirect original function entry points via atomic 5-byte `E9 <rel32>` relative jumps.

```mermaid
flowchart TD
    A["Target PE Image in Memory (.text + .pdata)"] --> B["skr-ipc (\\\\.\\pipe\\bt_ipc): GTQ0 Query -> GTR0 + BTF0 LBR Profile"]
    B --> C["FuncDiscovery: Intel XED v2025.06.08 Decode & Unwind Intake (Freq > 20)"]
    C --> D["Internal x86_64-pc-linux-gnu ELF BinaryContext Lifting"]
    D --> E["23-Site LLVM 19.1.7 BOLT + AngelFire Pass Dispatcher (0x175ef0)"]
    E --> F["Whole-Module Writer (0x14f410) & EH Writers (SEH / FH3 / FH4 / GS)"]
    F --> G["AGLF v4.0 Persistent Cache (%LOCALAPPDATA%\\ibt\\<stem>.bt via WinCompressor)"]
    G --> H["Runtime Relocator (0xe1ba0) & Thunk Overlap Filter (0x183ee7)"]
    H --> I["RtlAddFunctionTable + 5-Byte E9 <rel32> Live Entry Patching"]
```

## 1.2 Complete Binary Anatomy of `ibtpgo64.dll` (`v1.0.10072.1125`)

Compiled on `2026-07-13 04:05:48` with `ImageBase = 0x180000000` (`36,988,664` bytes, `35.28 MiB`), `ibtpgo64.dll` contains `14` PE sections and `270` Import Address Table (IAT) entries (`KERNEL32.dll`: `228`, `ADVAPI32.dll`: `21`, `dbghelp.dll`: `13`, `Cabinet.dll`: `7` ordinals, `VERSION.dll`: `1`).

| PE Section | VirtualAddress (RVA) | Size (Bytes) | Verified Architectural Role |
| :--- | :--- | ---: | :--- |
| `.text` | `0x0001000` | `24,450,326` | All 13 linked executable code zones (`23.32 MiB`: Intel host runtime + BOLT/AngelFire + LLVM 19.1.7 + UCRT) |
| `.rdata` | `0x1753000` | `10,516,108` | Read-only constants (`10.03 MiB`), `207` RTTI vtables, `207` `CompleteObjectLocator`s, FlatBuffers reflection tables |
| `.data` | `0x215b000` | `1,024,976` | Mutable state (`1,000.95 KiB`), `TypeDescriptor` records, `103` `ConfigOption<T>` singletons, pass registries |
| `.pdata` | `0x2256000` | `1,097,568` | `91,464` 12-byte `RUNTIME_FUNCTION` records (`62,781` root functions + `28,683` `UNW_FLAG_CHAININFO` fragments) |
| `.detourc` | Auxiliary | `8,752` | Embedded Microsoft Detours trampoline code pool |
| `.detourd` | Auxiliary | `24` | Embedded Microsoft Detours state block |
| `.fptable` | Auxiliary | `256` | Internal fast-path dispatch pointer table |
| `.retplne` | Auxiliary | `200` | Retpoline indirect-branch mitigation stubs |
| `.tls` | Auxiliary | `81` | Thread-Local Storage template |
| `_RDATA` | Auxiliary | `5,120` | `574` absolute jump-table pointers for CRT AVX/ERMS `memset`/`memcpy` (`0x172aaa0`–`0x172c53a`) |
| `data` / `text` | Auxiliary | `240` / `233` | Linker auxiliary data and code stub segments |
| `.rsrc` / `.reloc` | Directory | `1,192` / `217,872` | Version metadata (`v1.0.10072.1125`) and 64-bit high-entropy `DIR64` base relocations |

### The 13 `.text` Link-Order Zones & Dual-Toolchain Build Invariant (`0x02089f0`)

Indexing 100% of `.pdata` (`91,464` records) partitions `.text` with zero unmapped gaps into 13 static-link-order subsystems and exposes an exact toolchain boundary at RVA **`0x02089f0`** (`FIRST_COMPILER_CTOR`):

- **Zones 1–5 (`0x0001000..0x02089f0`, `clang-cl` Host & Runtime Prefix)**: `2,128,368` B (`2.03 MiB`) raw RVA span (`1,986,229` B `.pdata`-summed function extents across `11,709` root functions and **`0`** `UNW_FLAG_CHAININFO` chained fragments, `C:\skr\build\ninja-clang-release\...`), compiled with `clang-cl` without PGO cold function splitting.
- **Zones 6–13 (`0x02089f0..0x1753000`, MSVC PGO Compiler & CRT Suffix)**: `22,324,752` B (`21.29 MiB`) raw RVA span (`21,161,447` B `.pdata`-summed extents across `51,072` root functions and all **`28,683`** `UNW_FLAG_CHAININFO` chained cold fragments), compiled with MSVC PGO hot/cold splitting.

| Zone | Subsystem Name | `.text` RVA Span (Raw Span Bytes) | Roots | Chained | `.pdata`-Summed Extents (Bytes) |
| ---: | :--- | :--- | ---: | ---: | ---: |
| 1 | `skr_ipc_and_bt_messages` | `0x0001000..0x00537f0` (`337,904`) | `1,128` | `0` | `279,840` |
| 2 | `ibtpgo_core_config_and_cache` | `0x00537f0..0x009fd40` (`312,656`) | `2,105` | `0` | `296,308` |
| 3 | `ibtpgo_translator_sdk_staticbt` | `0x009fd40..0x00e8230` (`296,176`) | `2,005` | `0` | `279,749` |
| 4 | `ibtpgo_eh_engine_and_writers` | `0x00e8230..0x01730c0` (`568,976`) | `3,357` | `0` | `541,943` |
| 5 | `ibtpgo_dispatch_fd_xed_exports` | `0x01730c0..0x02089f0` (`612,656`) | `3,114` | `0` | `588,389` |
| 6 | `crt_xcu_static_initializers` | `0x02089f0..0x026a130` (`399,168`) | `1,279` | `96` | `387,181` (`367,165` + `20,016`) |
| 7 | `apc_detours_and_dbghelp` | `0x026a130..0x0275000` (`44,752`) | `157` | `32` | `39,107` (`36,534` + `2,573`) |
| 8 | `llvm_bolt_and_angelfire_passes` | `0x0275000..0x03b4000` (`1,306,624`) | `2,584` | `2,436` | `1,214,610` (`777,035` + `437,575`) |
| 9 | `msvc_cxx_eh_and_rtti_runtime` | `0x03b4000..0x03be000` (`40,960`) | `150` | `16` | `23,558` (`21,982` + `1,576`) |
| 10 | `llvm19_mc_and_target_core` | `0x03be000..0x0820000` (`4,595,712`) | `8,917` | `7,122` | `4,299,293` (`2,814,729` + `1,484,564`) |
| 11 | `angelfire_ir_vect_misp_helpers` | `0x0820000..0x0879000` (`364,544`) | `498` | `641` | `350,852` (`227,628` + `123,224`) |
| 12 | `llvm19_codegen_and_analysis` | `0x0879000..0x16ecc00` (`15,154,176`) | `35,329` | `18,232` | `14,463,208` (`9,288,780` + `5,174,428`) |
| 13 | `ucrt_vcruntime_and_iat_thunks` | `0x16ecc00..0x1753000` (`418,816`) | `2,158` | `108` | `379,668` (`363,415` + `16,253`) |

*(Note on raw RVA spans vs. `.pdata`-summed extents: each zone's raw RVA span `end_rva - start_rva` includes inter-function `INT3`/`NOP` 16-byte alignment padding and tiny leaf thunks without `.pdata` unwind entries—for example, Zone 11 spans `364,544` B / `356.0 KiB` with `350,852` B / `342.6 KiB` of `.pdata`-covered functions, and Zone 12 spans `15,154,176` B / `14.45 MiB` with `14,463,208` B / `13.79 MiB` [`14.46 MB` decimal] of `.pdata`-covered functions.)*

Scanning `.rdata` and `.data` recovers all **`592` MSVC x64 `TypeDescriptor`s** (SHA-256 `83ba8ab4a7492b1152f2936474909e78274404bdf322b48d8d82ddb020371835`), **`207` `CompleteObjectLocator`s**, and **`207` RTTI-backed vtables** (`791` virtual method slots, SHA-256 `e3e90fb21a7fa4a38b0799100b1deae61e2c613e92254b44bc330383589b5bf4`).

## 1.3 Profile Ingestion (`skr-ipc` & `BTF0`), XED Function Discovery & ELF Lifting

### `\\.\pipe\bt_ipc` Wire Protocol & `BTF0` LBR Profiles

`skr::ipc::IpcClientChannel` (`vt=0x1bf7048`) authenticates the local `trace-agent.exe` named pipe server (`\\.\pipe\bt_ipc`) via `GetSecurityInfo` (`0x23ffd`) and `sid_utils.cpp` (`0x33a44`), requiring the pipe owner SID to match `SECURITY_LOCAL_SYSTEM_RID` (`0x33c0b`) or `DOMAIN_ALIAS_RID_ADMINS` (`0x33efe`). Every frame carries a 16-byte little-endian `<BBHIQ` `BtMessageHeader` (`major_version = 1`, `minor_version = 0`, `message_type` in `1..8` from table `0x1bf6fa8`, `total_size >= 16`, `correlation_id`, validated at `0x34000`) wrapping five FlatBuffers schemas:

- **`GTQ0` (`GetTrace = 1`, `0x20a20`)**: Queries `trace-agent.exe` for one or more loaded PE modules using **mutually exclusive** binary identifiers (`0x2ae5` rejects entries supplying both): either the PE Debug Directory `RSDS` PDB identity (`16`-byte GUID + `uint32` age) or a cryptographic file hash (`BtHashIdentity`: SHA-512 digest bytes, `algorithm`, `kind`).
- **`GTR0` (`GetTraceResponse = 2`, `0x210b0`, verified through `0x5c00 -> 0x5ef0 -> 0x6340`)**: Returns `uint8 status`, `trace_name`, and a 16-byte-aligned nested **`BTF0` FlatBuffers profile**. Each `BTF0` profile contains module descriptors alongside two dense telemetry vectors:
  - **40-byte `BRANCH` records**: `(from_rva, to_rva, taken_count, mispredict_count, flags)` encoding exact LBR edge frequencies and hardware branch-misprediction rates.
  - **32-byte `RANGE` records**: `(start_rva, end_rva, execution_count)` encoding basic-block fallthrough execution intervals. (Across the 32 `BTF0` profiles bundled offline inside `KPEInstallerPackage.msi`, `BTF0` carries `3,689,417` branch rows and `3,271,049` LBR range intervals.)
- **`UCQ0` (`UploadCrashData = 3`, `0x21510`) & `UCR0` (`UploadCrashDataResponse = 4`, `0x21650`, default status `= 3`)**: Telemetry channel used when `IbtWer.dll` captures an exception inside a translated region.
- **`GBQ0` (`GetVersionedBinary = 7`, `0x21780`) & `GetVersionedBinaryResponse = 8`**: Versioned binary query table (`vector<VersionedBinaryEntry(name, version)>`, `uint8 flag`).

### XED `v2025.06.08` Discovery, Jump-Table Recovery & Admission Filtering

`FuncDiscovery` applies `DIR64` base relocations to a working snapshot of the module's executable section, scans instruction boundaries with Intel XED (`v2025.06.08`), reconciles `.pdata` root and chained unwind spans (`0x1a1689`–`0x1818bd`), and classifies switch jump tables (tracking scratch registers and separating 32-bit image-relative PIC tables from 64-bit absolute pointer tables). Functions are admitted into optimization only if:

1. Their hottest basic block exceeds `20` LBR profile samples (`Settings::TargetExeFuncFreq`, default `20`).
2. Their instruction stream contains no unsupported privileged/system opcodes or unresolved interior decoding ambiguities (`audit_intel_filtered_function_removal`).
3. Their exception-handling personality (`EH::TableSEH`, `EH::CXXFH3`, `EH::CXXFH4`, `EH::GSHandlerCheck`, or `NOEH`) parses cleanly (`0xe74a0`).

Admitted PE functions are wrapped inside an in-memory **`x86_64-pc-linux-gnu` ELF `BinaryContext`**—allowing Intel to reuse LLVM 19.1.7 BOLT's ELF-centric `BinaryFunction` and `MCStreamer` infrastructure inside a Windows DLL before lowering the optimized `MCInst` layout back into Windows PE code and AMD64 `.pdata`/`.xdata` structures.

## 1.4 The 23-Site BOLT + AngelFire Optimization Pipeline (`0x175ef0`–`0x18ac01`)

`Translator` (`0xa3e91`) invokes the pass dispatcher (`0x175ef0`), executing up to 23 `llvm::bolt::BinaryFunctionPass` sites (`vt=0x1ec7898`–`0x1ec84a8`). In standard retail game profiles, **13 passes run by default**:

| Site | Pass Name | Driver RVA | Default | Transformation & Microarchitectural Purpose |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `RemoveNops` | `0x331560` | **On** | Strips multi-byte alignment NOPs from lifted basic blocks to maximize decode density |
| 2 | `NormalizeCFG` (early) | `0x330050` | **On** | Canonicalizes block successors, fallthrough edges, and landing pads post-XED lift |
| 3 | `IBTDebugDumpPass` | `0x3333e0` | *Debug* | Emits CFG / DOT diagnostic graphs (`0x820095`) when internal debug flags are active |
| 4 | `AngelFireRemovePrefetch` | `0x336cb0` | *Off* | Strips compiler-emitted software `PREFETCH*` hints that conflict with hardware prefetchers |
| 5 | `AngelFireNtStoreOptimizer` | `0x3378b0` | *Off* | Tunes non-temporal streaming vector store sequences (`MOVNT*`) |
| 6 | `AngelFireVect` | `0x346f40` | *Off* | Loop auto-vectorizer lifting scalar loops via `0x826000`–`0x855000` into AVX2 SIMD (`DoVect`) |
| 7 | `IBTPeekCmpxchg` | `0x34d0b0` | *Off* | Rewrites contended `LOCK CMPXCHG` loops into optimistic non-atomic read-before-CAS retries |
| 8 | `IndirectCallPromotion` | `0x359b60` | **On** | Specializes hot virtual/indirect calls and switch jump-table targets using frequency or LBR miss rates |
| 9 | `AngelFireInliner` | `0x3657c0` | **On** | Inlines hot small leaf/helper functions directly at the binary `MCInst` level |
| 10 | `IBTMispredictOpt` | `0x369720` | **On** | Converts high-misprediction short conditional diamonds into branchless `CMOVcc`/`SETcc` (`0x855806`) |
| 11 | `ReorderBasicBlocks` | `0x3307c0` | **On** | ExtTSP (Extended Pettis-Hansen) block layout maximizing fallthroughs and dense 64B I-cache lines |
| 12 | `AngelFireFalseDepBreaker` | `0x36a890` | **On** | Inserts `XORPS` / register-zeroing idioms to break false partial-register and XMM loop dependencies |
| 13 | `SplitFunctions` | `0x37b730` | **On** | Segregates zero-count cold/error basic blocks into separate `.cold` fragments (`UNW_FLAG_CHAININFO`) |
| 14 | `ReorderFunctions` | `0x3824b0` | **On** | HFSort call-graph clustering placing mutually hot callers and callees on adjacent 4 KB / 2 MB pages |
| 15 | `AngelFireMAPAdder` | `0x388b80` | *Off* | Microarchitectural alignment/padding pass to avoid DSB (Decoded Stream Buffer) way thrashing |
| 16 | `ReorderData` | `0x38c130` | *Off* | Clusters hot `.rdata` constants onto contiguous data-cache lines |
| 17 | `AngelFireDeVector` | `0x3929b0` | *Off* | Scalarizes unprofitable narrow vector idioms |
| 18 | `AngelFireReVectorizer` | `0x395400` | *Off* | Re-packs narrow SIMD operations into wider vector widths |
| 19 | `FixupBranches` | `0x331480` | **On** | Reconciles `Jcc` / `JMP` short vs. near displacements across split hot and cold fragments |
| 20 | `NormalizeCFG` (late) | `0x330050` | **On** | Final CFG verification and dead-edge cleanup after branch relaxation |
| 21 | `AngelFireTPause` | `0x3975c0` | **On** | Upgrades spin-wait `PAUSE` loops into power- and pipeline-friendly user-mode `TPAUSE` |
| 22 | `AngelFireSerialize` | `0x397930` | *StaticBT* | Converts heavy `MFENCE` barriers into `SERIALIZE` (enabled automatically in `StaticBT` mode) |
| 23 | `AlignerPass` | `0x398790` | **On** | Aligns hot function prologues and tight loop headers to cache-line boundaries |

On Unity's `mono-2.0-bdwgc.dll` (`7,829,360` B, SHA-256 `9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed`), running the 13 default passes across `601` hot functions packs all active hot paths into just **`322,132` bytes (`21.4%`)** while quarantining **`1,146,668` bytes (`76.2%`)** of cold error/fallback blocks into separate split memory, eliminating instruction-cache pollution.

## 1.5 Whole-Module Emission (`0x14f410`), Relocations (`0xe1ba0`), SEH Synthesis & `AGLF` Caching

### Emission, Switch-Table Gate & Windows x64 SEH Synthesis

Once `AlignerPass` finishes (`DISPATCH_RETURN` at `0x18ac01`), the **whole-module writer (`0x14f410`)** lowers all hot fragments, cold fragments, switch tables, and exception tables into a single contiguous module buffer alongside three `<3B3IQ` relocation vectors (`remaining`, `trampolines`, and `layout` at `meta + 0xf0`):

- **PIC vs. Absolute Switch-Table Relocation Gate (`0xd98d0 -> 0x14f410 -> 0xe1ba0`)**: In production, `TranslationImageMetadata` (`0xd98d0`, constructed at `0xa3e91`) leaves `meta + 0x58 == 0`. Standard 32-bit image-relative PIC switch tables emit relocation `kind = 6` into `meta + 0xf0` and are relocated cleanly by `apply_runtime_relocations` (`0xe1ba0`, which accepts layout kinds `{1, 3, 4, 5, 6}`). Any surviving 64-bit absolute jump table (`jmp qword ptr [reg*8 + disp32]`) emits `kind = 0` rows into `meta + 0xf0`, causing `0xe1ba0` to return `0` and safely abort thunk installation (`0xc394e -> 0xc3ed9`, or `fixups_rejected` at `0xc370a` in `StaticBT`) rather than risking corrupt absolute pointers.
- **Exception-Handling Synthesis & Co-Translated `GSWriter` Elision (`0x11f180` / `0x11d7e0`)**: Five dedicated writers (`SEHWriter`, `FH3Writer`, `FH4Writer`, `GSWriter`, `NOEHWriter`) rebuild Windows x64 `RUNTIME_FUNCTION` and `UNWIND_INFO` records (emitting version `1` root unwind descriptors and `0x21` `UNW_FLAG_CHAININFO` descriptors pointing cold split fragments back to their parent prologues). When a function uses a language handler (`__C_specific_handler`, `__CxxFrameHandler3`, `__CxxFrameHandler4`, or `__GSHandlerCheck`) that is *not* in the translated set, `GSWriter` emits a trailing `FF 25 [rip+disp32]` + 8-byte pointer trampoline (`E9 <rel32>; 90` in `StaticBT`). When the custom SEH handler is *co-translated* in the same module, `GSWriter` elides the stub and binds `UNWIND_INFO`'s handler RVA directly to the handler's translated hot entry while `0xdc456` patches a 5-byte `E9` thunk onto the original handler (verified across `2,124` `RtlVirtualUnwind` instruction-boundary checks under Wine 10's `ntdll.dll` with zero discrepancies across all 20 Win64 registers).

### `WinCompressor`, `AGLF` v4.0 Persistent Cache, `IbtWer.dll` & `PerformanceController`

- **`WinCompressor` & `AGLF\x04\0\0\0` Cache (`%LOCALAPPDATA%\ibt`)**: `WinCompressor` (`vt=0x1ec2a28`, slots `0x53800`–`0x53ae0`) imports `Cabinet.dll` ordinals `(30, 31, 33, 35, 40, 43, 45)` (`<compressapi.h>`) and frames compressed FlatBuffers with an 8-byte `<2I` `[compressed_size, uncompressed_size]` header inside an `AGLF\x04\0\0\0` envelope (`0x10..0x4F` `<3Q8s16sQH6x` metadata + three 8-byte-aligned `[uint64 len, bytes]` identity/settings extensions). `PersistentStorage` writes `<stem>.fd` (XED discovery cache), `<stem>.bt` (linked translation cache, cutting ~40s cold compilation down to ~2s warm load), `<stem>.btmc`, and `<stem>.omc` (appending `_admin` when elevated at `0xbce1e`).
- **Crash Self-Healing (`IbtWer.dll` at `0x67e40`)**: `IbtInit` registers `IbtWer.dll` (`1,168,120` B) via `OutOfProcessExceptionEventCallback`. If an unhandled crash faults inside `<bt_region>`, `IbtWer.dll` marks the `.bt` file's `header_flags` as `::crashed` and uploads diagnostic metadata via `UCQ0`, automatically disabling the stale translation on the next launch.
- **5-Second `PerformanceController` P-Core Thread Pinner (`0x10b823`)**: Running alongside translated code when `PinHotThreads=1`, `PerformanceController` (`vt=0x1ec2b20`) polls per-thread CPU utilization every `5` seconds (requiring `>= 1%` system idle time and pausing after `5` idle intervals) and pins up to `4` hot threads (`>= 6%` process CPU share by default, or `>= 12%` under `FarCry6`) onto physical P-cores using `mt19937(5489)`, identity mapping, or exclusive core eviction.

# Chapter 2: How iBOT Injects Into and Optimizes a Game (*Cyberpunk 2077*)

*Cyberpunk 2077* (`Cyberpunk2077.exe`, CD Projekt RED's REDengine 4 DirectX 12 title) is one of Intel's launch-supported iBOT titles ([Intel Support Article 000102604](https://www.intel.com/content/www/us/en/support/articles/000102604/processors.html)). Tracing its launch from Windows process creation to rendered DirectX 12 frames exposes how the five kernel- and user-mode components of the Intel Platform Performance Package (`v26.08.100.3`) cooperate.

## 2.1 Step 1 — Outer Silicon & Policy Gating (`kpe_apo_ext.inf`, `apo.config` & Canceled `290K Plus` Fossil Entry)

Before *Cyberpunk 2077* is even launched, two outer driver gates determine whether iBOT is permitted to arm on the machine ([Intel Supported Processors Article 000102685](https://www.intel.com/content/www/us/en/support/articles/000102685/processors.html); [Intel APO Overview Article 000095419](https://www.intel.com/content/www/us/en/support/articles/000095419/processors.html)):

1. **PnP Dynamic Tuning PCI Binding**: `kpe_apo_ext.inf` binds `SWC\VID8086_DTTTECH_1.0` exclusively to Intel Dynamic Tuning Technology (DTT) PCI device IDs `PCI\VEN_8086&DEV_AD03` (Arrow Lake) and `PCI\VEN_8086&DEV_B01D` (Panther Lake), requiring DTT/IPF to be enabled in BIOS.
2. **`apo.config` (`Build 9.1.10011.2963`) Brand-String Gate & the Canceled `Core Ultra 9 290K Plus`**: Decompressing all 21 `LZMA_ALONE` JSON segments inside `apo.config` (`25,735` B, SHA-256 `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757`) via `ipf_cmp.dll!IpfDecompress` (`0x11e0`) reveals that standard Arrow Lake desktop/mobile CPUs (`Core Ultra 9 285K`, `265K/KF`, `245K/KF`, `285HX..235HX`) share identical silicon CPUIDs (`0xC066` / `0xC06A`) with Arrow Lake Refresh, yet their segments hardcode `"IBTSupported": false`. *Cyberpunk 2077* receives `"IBTSupported": true` only in four unlocked segments:
   - **Segments 03–05 (Arrow Lake Refresh)**: Shipping desktop `Core Ultra 5 250K/KF Plus` and `Core Ultra 7 270K/KF Plus`, mobile `Core Ultra 7 270HX Plus` and `Core Ultra 9 290HX Plus`, **plus a surviving Segment 05 brand-string unlock for the canceled desktop `Core Ultra 9 290K Plus`**. Even though Intel officially confirmed in March 2026 that the desktop `Core Ultra 9 290K Plus` will not be released ([VideoCardz](https://videocardz.com/newz/intel-officially-confirms-core-ultra-9-290k-plus-will-not-be-released); [Tom's Hardware](https://www.tomshardware.com/pc-components/cpus/intel-confirms-rumored-core-ultra-9-290k-plus-has-been-scrapped-potential-core-ultra-9-285ks-special-edition-also-off-the-table-as-arrow-lake-refresh-rolls-out)), Intel never purged its brand-string entry from `apo.config`—which is why leaked `290K Plus` engineering prototypes ran iBOT out of the box ([Tom's Hardware prototype analysis](https://www.tomshardware.com/pc-components/cpus/the-core-ultra-7-270k-was-too-good-so-intel-scrapped-the-flagship-core-ultra-9-290k-plus-benchmarks-of-the-290k-prototype-find-slim-2-percent-faster-performance-in-gaming-and-applications)). By contrast, `ibtpgo64.dll` itself contains **zero** CPU SKU names or `290K Plus` strings.
   - **Segment 09 (Panther Lake-H)**: `Core Ultra 9 386H` and `Core Ultra 7 356H` (CPUIDs `0xC06C`/`0xC06D`) across `5` games.
   - Because `"IBTDefaultEnabled": false` across all segments, the user must explicitly toggle iBOT on in the Intel Application Optimization UI, which updates the kernel-shared policy table and arms `DptfPolicyApplicationOptimizer.dll` (`2,087,160` B) to apply per-game thread affinity masks and hardware prefetcher register profiles (`RegisterIndex 0..15`).

## 2.2 Step 2 — Ring-0 Process Interception & Early APC Bootstrap (`kpe_apo.sys` -> `APO_PROCS64.dll`)

```mermaid
flowchart TD
    A["Steam / GOG / REDlauncher spawns Cyberpunk2077.exe"] --> B["kpe_apo.sys Ring-0 Process Callback matches 0x268-byte record in \\BaseNamedObjects\\APOParameters"]
    B --> C["kpe_apo.sys queues Startup Kernel->User APC on Main Thread before EntryPoint"]
    C --> D["APO_PROCS64.dll checks HookMask topology & loads ibtpgo64.dll (DllMain 0x569d0 returns 1)"]
    D --> E["APO_PROCS64.dll calls SetIbtConfig (0x202ac0: IDs -631 & -630) then IbtInit (0x1f6610)"]
    E --> F["IbtInit checks CPUID == GenuineIntel (0x1fd8ae), matches 57-stem table (0x1fd9d7), hooks LdrLoadDll (0xe3240)"]
    F --> G["PCI VEN_10DE scan (0x10a3ce) auto-adds NVIDIA nvwgf2umx.dll alongside Cyberpunk2077.exe"]
```

1. **Kernel Shared Section Lookup (`kpe_apo.sys`)**: When Windows creates the `Cyberpunk2077.exe` process object (`PsSetCreateProcessNotifyRoutineEx`), the kernel driver `kpe_apo.sys` (`133,880` B, SHA-256 `c9dd2db9c3d776b77b95bbd1ac4fc74c98c8c9abb47c8fcbe6e0d8c56bd02ac6`) matches the image filename against the `0x268`-byte per-application policy records published in `\BaseNamedObjects\APOParameters`.
2. **Pre-Entry APC Injection (`APO_PROCS64.dll`)**: Before `Cyberpunk2077.exe`'s main thread executes its PE entry point, `kpe_apo.sys` queues a user-mode startup Asynchronous Procedure Call (APC) that maps `APO_PROCS64.dll` (`59,640` B, SHA-256 `97fef0e3ad94fc8c7497a1905c32936a93ffd308549932e60de804c76cf43aff`) into `Cyberpunk2077.exe`.
3. **Two-Phase `DllMain` / `SetIbtConfig` / `IbtInit` Handshake**:
   - `APO_PROCS64.dll` verifies the processor's hybrid P-core/E-core `HookMask` and calls `LoadLibraryW` on `ibtpgo64.dll`.
   - `_DllMainCRTStartup` (`0x16ecda0`) runs `1,348+` static option constructors (`.CRT$XCU`) and calls `DllMain` at **`0x569d0`**, which deliberately executes `mov eax, 1; ret`—doing no hooking or translation inside the loader lock.
   - Outside `DllMain`, `APO_PROCS64.dll` resolves `SetIbtConfig` (Ordinal 4, `0x202ac0`) and pushes the two retail-exposed numeric configuration IDs registered by `register_compiled_numeric_ids` (`0x69426`–`0x69987`): **`0xFFFFFD89` (`-631`, `Settings::PinnedThreadAffinity`, parser `0x83850`)** and **`0xFFFFFD8A` (`-630`, `Settings::TargetImageList`, parser `0x85690`)**.
   - Finally, `APO_PROCS64.dll` invokes **`IbtInit` (Ordinal 3, `0x1f6610`–`0x1f8806`)** to arm the optimizer.

## 2.3 Step 3 — In-Process Hooking, NVIDIA DX12 Co-Translation & Live Patching

Inside `Cyberpunk2077.exe`, `IbtInit` performs six sequential actions before REDengine 4 enters its game loop:

1. **Internal Vendor & Preset Verification (`0x1fd8ae`–`0x1fd9d7`)**: `ibtpgo64.dll` executes `CPUID(EAX=0)` and checks only `"GenuineIntel"` (`EBX=0x756e6547`, `EDX=0x49656e69`, `ECX=0x6c65746e`), then hashes `"cyberpunk2077"` against its internal 57-stem executable preset table (`0x1fd9d7`). Its preset callback leaves experimental vectorization (`DoVect = 0`) disabled, selecting the 13 default layout, inlining, ICP, branchless-CMOV, false-dependency, splitting, and `TPAUSE` passes.
2. **WER & Exception Filter Detours**: `IbtInit` registers `IbtWer.dll` (`0x1f67a9`) and detours `kernel32!SetUnhandledExceptionFilter` (`0x1f69b6`) using its embedded Microsoft Detours engine (`0x26f210`, `.detourc` trampoline pool) so REDengine 4's own crash handler cannot overwrite iBOT's `.bt` crash-invalidation hook.
3. **`ntdll!LdrLoadDll` (`0xe3240`) & `LdrUnloadDll` (`0xe3f1c`) Detours**: Hooking `ntdll!LdrLoadDll` lets `ibtpgo64.dll` intercept both the primary `Cyberpunk2077.exe` image and dynamically loaded engine/renderer DLLs before their exports are called.
4. **Automatic NVIDIA DirectX 12 Driver Inclusion (`0x10a3ce`)**: `IbtInit` scans `HKLM\SYSTEM\CurrentControlSet\Enum\PCI` for PCI vendor `VEN_10DE`. When *Cyberpunk 2077* runs on an NVIDIA GeForce RTX GPU, `ibtpgo64.dll` automatically appends **`nvwgf2umx.dll`** (NVIDIA's 64-bit user-mode DirectX 12 driver) to its target module list—meaning iBOT optimizes hot D3D12 command-list recording and driver submission paths alongside `Cyberpunk2077.exe` itself when matching `BTF0` profiles exist.
5. **Cold Compilation (~40s) vs. Warm `.bt` Cache Load (~2s)**:
   - **First Launch (Cold Cache)**: `PersistentStorage` checks `%LOCALAPPDATA%\ibt\Cyberpunk2077.bt`. On a cache miss, `IpcClientChannel` sends a `GTQ0` request (`Cyberpunk2077.exe`'s PDB `RSDS` GUID+age or SHA-512 file hash) over `\\.\pipe\bt_ipc` to `trace-agent.exe`. If `Cyberpunk2077.exe`'s exact patch build matches a catalog `BTF0` profile (`GTR0`), `RuntimeEngine` runs XED `FuncDiscovery` (caching `Cyberpunk2077.fd`), lifts hot functions (`TargetExeFuncFreq > 20`), runs the 13 default BOLT + AngelFire passes, emits the contiguous translated image via `0x14f410`, compresses and saves `Cyberpunk2077.bt` (`AGLF\x04\0\0\0` via `WinCompressor`), relocates via `0xe1ba0`, registers dynamic `.pdata` unwind tables via `RtlAddFunctionTable`, verifies each entry against the 5-byte prologue-overlap filter (`0x183ee7`), and writes 5-byte `E9 <rel32>` entry jumps into `Cyberpunk2077.exe`'s `.text` section.
   - **Subsequent Launches (Warm Cache)**: `ibtpgo64.dll` validates `Cyberpunk2077.bt`'s `ImageIdentity` FlatBuffer and `header_flags` (ensuring `IbtWer.dll` has not marked it `::crashed`), decompresses the linked code/unwind payload via `Cabinet.dll!Decompress` (`WinCompressor` slot `0x539e0`), applies `0xe1ba0` load-base fixups for ASLR, registers `RtlAddFunctionTable`, and patches the 5-byte `E9 <rel32>` thunks in ~`2` seconds.
6. **Runtime P-Core Pinning (`0x10b823`)**: Throughout gameplay, `PerformanceController` wakes every `5` seconds and pins *Cyberpunk 2077*'s top `<= 4` hottest simulation/render worker threads (`>= 6%` process CPU share) onto physical Lion Cove / Cougar Cove P-cores.

## 2.4 Why *Cyberpunk 2077* Gains `+1.8%` to `+2%` vs. `+18%` to `+22%` in *Shadow of the Tomb Raider*

Independent gaming benchmarks consistently place *Cyberpunk 2077* at the lower end of iBOT's uplift curve:

- **[Tom's Hardware](https://www.tomshardware.com/pc-components/cpus/intels-binary-optimization-tool-tested-and-explained-how-the-ibot-translation-delivers-up-to-18-percent-faster-gaming-performance-8-percent-on-average)** (1080p High/Ultra without upscaling on the Core Ultra 7 270K Plus and Core Ultra 5 250K Plus, keeping baseline APO enabled in both runs to isolate `ibtpgo64.dll`): *Cyberpunk 2077* improved by **`+1.8%`**, weighing down the multi-game average from `>9%` to `~8%` (`8.3%` on the 250K Plus, `7.5%` on the 270K Plus), whereas *Shadow of the Tomb Raider* surged **`+18%`** and *Remnant 2* gained **`+10.9%`**.
- **[PC Gamer](https://www.pcgamer.com/hardware/processors/ive-tested-intels-new-binary-optimization-tool-to-see-what-all-the-fuss-is-about-and-while-its-almost-everything-the-chip-giant-claims-it-to-be-few-pc-gamers-will-ever-see-the-benefits/)** (Core Ultra 7 270K Plus + GeForce RTX 4070 + DDR5-6000 CL32): At **1080p High**, APO + iBOT moved *Cyberpunk 2077* from **`146` FPS average (`118` FPS 1% low) to `149` FPS average (`119` FPS 1% low)**—a **`+2%` average and `+1%` 1% low** gain. (PC Gamer observed similarly modest `0%`–`3%` full-game gains on an RTX 4070 in *Hitman 3* [`144 -> 144` FPS avg], *Borderlands 3* [`206 -> 211` FPS avg, `+2%`], and *Assassin's Creed Mirage* [`165 -> 166` FPS at 1080p High, or `242 -> 250` FPS avg / `196 -> 202` FPS 1% low, `+3%` / `+3%`, when dropping *Assassin's Creed Mirage* to 1080p Low + DLSS Ultra Performance], whereas *Marvel's Spider-Man Remastered* rose `+8%` / `+7%` [`201 -> 218` FPS] and *Shadow of the Tomb Raider*'s isolated `'CPU game'` pass jumped `+35%` avg / `+41%` 1% low [`293 -> 392` FPS]; see also [TechPowerUp](https://www.techpowerup.com/347698/intels-binary-optimization-tool-results-marked-as-potentially-invalid-by-geekbench) noting up to `22%` in *Shadow of the Tomb Raider* vs. smaller uplifts in *Cyberpunk 2077*.)

Binary inspection of `ibtpgo64.dll` and `apo.config` explains this delta mechanistically:

1. **Front-End I-Cache vs. Back-End GPU/DRAM Bottlenecks**: `ibtpgo64.dll`'s 13 default game passes (`ReorderBasicBlocks` ExtTSP, `SplitFunctions`, `ReorderFunctions` HFSort, `IndirectCallPromotion`, `IBTMispredictOpt`) primarily eliminate **CPU front-end stalls** (L1I cache misses, iTLB misses, Decoded Stream Buffer thrashing, and BTB/indirect branch mispredictions). Older sprawling OOP/vtable-heavy DX12 engines like *Shadow of the Tomb Raider* (`SOTTR.exe`) suffer severe front-end instruction-cache and virtual-call stalls, whereas *Cyberpunk 2077*'s modern REDengine 4 job-fiber system is heavily bound by **GPU raster/shader load and back-end L3/DRAM data-streaming latency** (BVH traversal, crowd/entity ECS arrays, and asset decompression), which instruction rearrangement alone cannot eliminate.
2. **`DoVect = 0` on Retail Game Presets**: `AngelFireVect` (`0x346f40`) is disabled across all retail game presets (`0x87870`–`0x8e570`), and REDengine 4's hot math/physics kernels are already compiled with explicit SSE/AVX2 intrinsics.
3. **Asymmetric L3 Cache Allocation (`RdtCatTuningParameters`) in `apo.config`**: In `apo.config` Segments 04–05, `SOTTR.exe` receives a dedicated Intel RDT L3 Cache Allocation policy giving its 2 critical threads exclusive ownership of **75% of L3 cache** (restricting background worker threads to 25%), compounding `ibtpgo64.dll`'s I-cache layout gains with massive L3 data-cache protection that *Cyberpunk 2077*'s wide many-core fiber pool cannot exploit in the same 2-thread split.

# Chapter 3: How iBOT Works on *Geekbench 6* — Binary Vectorization, Checksum Gating & Retail Lockout

Unlike every other application in Intel's catalog, *Geekbench 6* (`Geekbench* 6.3+ (Proof of Concept)` in [Intel Support Article 000102604](https://www.intel.com/content/www/us/en/support/articles/000102604/processors.html)) is a cross-platform synthetic CPU benchmark suite (`geekbench_avx2.exe` on Windows x86-64). When Intel shipped a pre-built iBOT profile for Geekbench 6 alongside the Core Ultra 200S Plus and Core Ultra 300 (Panther Lake) launch in March 2026, it triggered a landmark benchmark-integrity investigation by Primate Labs ([Geekbench 6 and Intel's Binary Optimization Tool](https://www.geekbench.com/blog/2026/03/geekbench-6-and-intels-binary-optimization-tool/); [Analyzing Geekbench 6 under Intel's BOT](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/)). Reverse engineering `ibtpgo64.dll` (`v1.0.10072.1125`) uncovers the exact compiler machinery behind every anomaly Primate Labs measured—as well as Intel's quiet code-level retreat afterward.

## 3.1 Binary Checksum Matching (`GTQ0`) & Startup Delay Mechanics (`6.3` vs. `6.7`)

Testing *Geekbench 6.3* and *Geekbench 6.7* on an MSI Prestige 16 AI+ laptop powered by an **Intel Core Ultra 9 386H** (Panther Lake-H, matching **`apo.config` Segment 09**, CPUIDs `0xC06C`/`0xC06D`, PCI `DEV_B01D`), Primate Labs founder John Poole documented three distinct runtime behaviors ([Analyzing Geekbench 6 under Intel's BOT](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/)):

| Benchmark Binary | 1st Run Startup Delay | 2nd+ Run Startup Delay | Single-Core Score (OFF -> ON) | Multi-Core Score (OFF -> ON) | Underlying `ibtpgo64.dll` Execution Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Geekbench 6.3** (`geekbench_avx2.exe`) | **`~40` seconds** | **`~2` seconds** | `2,955 -> 3,119` (**`+5.5%`**) | `16,786 -> 17,705` (**`+5.5%`**) | `GTQ0` hash hit -> `GTR0` (`BTF0`) returned -> full XED + BOLT + `AngelFireVect` compilation -> `.bt` cache written (1st run) / warm `.bt` relocated & `E9`-patched (2nd+ run) |
| **Geekbench 6.7** (`geekbench_avx2.exe`) | **`~2` seconds** | **`~2` seconds** | `2,938 -> 2,937` (**`+0.0%`**) | `16,892 -> 17,045` (**`+0.9%`**) | `kpe_apo.sys` injects by filename stem (`geekbench_avx2`), `ibtpgo64.dll` computes SHA-512 `BtHashIdentity` & sends `GTQ0`, `trace-agent.exe` returns `GTR0` profile miss -> zero functions patched |

(On desktop Arrow Lake Refresh SKUs, [TechPowerUp](https://www.techpowerup.com/347698/intels-binary-optimization-tool-results-marked-as-potentially-invalid-by-geekbench) measured **`+8.2%` single-core** and **`+7.8%` multi-core** overall Geekbench 6 uplifts.)

Our `skr-ipc` schema recovery explains why *Geekbench 6.7* still incurred the `2`-second delay without receiving any optimization:

1. **Filename-Based Injection (`kpe_apo.sys`) vs. Cryptographic Profile Matching (`GTQ0`)**: `kpe_apo.sys` and `APO_PROCS64.dll` inject `ibtpgo64.dll` based on the **process executable name** (`geekbench_avx2.exe`), which is identical between Geekbench 6.3 and 6.7.
2. **Strict Binary Digest Binding**: Once inside the process, `ibtpgo64.dll` hashes the on-disk PE binary (`BtHashIdentity` SHA-512 / `BtPdbIdentity` RSDS GUID+age)—accounting for the ~`2`-second startup pause—and sends a `GTQ0` (`0x20a20`) query over `\\.\pipe\bt_ipc`. Because `BTF0` LBR branch records encode **hardcoded instruction RVAs** (`from_rva`, `to_rva`), applying a Geekbench 6.3 profile to a recompiled Geekbench 6.7 binary would corrupt instruction boundaries. When `trace-agent.exe` finds no matching SHA-512/RSDS entry in its catalog for Geekbench 6.7, it returns an empty `GTR0` miss status and `ibtpgo64.dll` exits cleanly without patching `.text`.

## 3.2 Inside the `+1,366%` (`~14.6x`) Vector Explosion: `AngelFireVect` (`0x346f40`) & the Zone 11–12 IR Backend

While Geekbench 6.3's aggregate score rose `+5.5%` to `+8.2%`, two specific subtests spiked massively: **Object Remover (`+24.6%`)** and **HDR (`+28.5%`, rounding to `"up to 30%"` in Primate Labs' analysis)** ([Tom's Hardware](https://www.tomshardware.com/pc-components/cpus/geekbench-investigates-up-to-30-percent-jump-with-intels-ibot-performance-gain-attributed-to-newly-vectorized-instructions)). Running 100 iterations of Geekbench 6.3's **HDR** workload under Intel's Software Development Emulator (SDE), Primate Labs captured the exact dynamic instruction mix ([Analyzing Geekbench 6 under Intel's BOT](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/); [TweakTown](https://www.tweaktown.com/news/110784/intels-ibot-does-more-than-code-rearrangement-geekbench-notes-14-6x-more-vector-instructions-in-new-tests/index.html)):

| Geekbench 6.3 HDR (100 Iterations under Intel SDE) | BOT Disabled | BOT Enabled | Difference |
| :--- | ---: | ---: | ---: |
| **Total Instructions** (all integer, memory, control-flow, scalar & vector ops) | `1.26 trillion` | `1.08 trillion` | **`-14%`** (`-180` billion ops) |
| **Scalar Instructions** (SDE scalar SIMD/FP arithmetic category) | `220 billion` | `84.6 billion` | **`-62%`** (`-135.4` billion ops) |
| **Vector Instructions** (SDE packed SIMD SSE/AVX2 category) | `1.25 billion` | `18.3 billion` | **`+1,366%`** (`~14.6x`) |

Intel's public marketing materials only described BOLT-style code layout, cache locality, and branch alignment—none of which can replace `135.4` billion scalar arithmetic instructions with `17.05` billion packed SIMD vector instructions while cutting total dynamic execution by `180` billion instructions (`-14%`). Disassembling `ibtpgo64.dll` reveals the exact undocumented subsystems capable of producing this transformation:

1. **`AngelFireVect` (`0x346f40`, Pass Site 6 of 23) & the `14.78 MiB` IR Lifter + LLVM 19 CodeGen Span (`0x0826000..0x16ecc00`)**:
   - Embedded inside `ibtpgo64.dll` is a complete **binary loop auto-vectorizer** (`AngelFireVect`, `llvm::bolt::BinaryFunctionPass` subclass at `0x346f40`, controlled by `Settings::DoVect` at `SetIbtConfig` jump-table case `0x21`), paired with `AngelFireDeVector` (`0x3929b0`) and `AngelFireReVectorizer` (`0x395400`).
   - Unlike standard BOLT passes that operate purely on flat x86 `MCInst` lists, `AngelFireVect` calls into **Zone 11 (`0x0820000..0x0879000`: `364,544` B / `356.0 KiB` raw RVA span; `350,852` B `.pdata`-summed across `498` roots + `641` chained fragments)**—specifically the `0x0826000`–`0x0855000` AngelFire IR lifter and `0x0860670` frame legalizer—and **Zone 12 (`0x0879000..0x16ecc00`: `15,154,176` B / `14.45 MiB` raw RVA span; `14,463,208` B / `13.79 MiB` [`14.46 MB` decimal] `.pdata`-summed across `35,329` roots + `18,232` chained fragments of full LLVM 19.1.7 `SelectionDAG`, Loop/Scalar/Vector Analyses, and CodeGen)**. Across `0x0826000..0x16ecc00`, `ibtpgo64.dll` statically links **`15,494,144` bytes (`14.78 MiB`)** of IR lifting, vectorization, and backend code-generation machinery that upstream LLVM BOLT never links: `AngelFireVect` lifts hot scalar `MCInst` inner loops (such as Geekbench 6.3's scalar C++ pixel-blending and tone-mapping loops in HDR and Object Remover) back into LLVM IR, runs LLVM's Loop Vectorizer with runtime pointer-aliasing checks, lowers the vectorized loop back to packed AVX2 `MCInst` sequences, and splices the SIMD loop into the translated `.bt` buffer.
2. **`skr-ipc` Versioned Binary Replacement Channel (`GBQ0`, `BtMessageType::GetVersionedBinary = 7` at `0x21780`)**:
   - In addition to `AngelFireVect`, `skr-ipc` implements dedicated message types `7` (`GetVersionedBinary`, `GBQ0` builder at `0x21780`) and `8` (`GetVersionedBinaryResponse` in table `0x1bf6fa8`), allowing `ibtpgo64.dll` to request pre-compiled versioned binary payloads directly from `trace-agent.exe` alongside `BTF0` trace profiles.

## 3.3 Why Geekbench Flagged iBOT & How Intel Quietly Locked It Out in `v1.0.10072.1125`

### Benchmark Comparability & Geekbench 6.7 Active BOT Detection

In synthetic cross-platform benchmarks like Geekbench 6, many subtests intentionally compile portable scalar C++ loops to measure scalar integer/floating-point core IPC, branch prediction, and memory latency across x86 (Intel and AMD) and ARMv8/v9 SoCs on equal footing. Dynamically rewriting Geekbench 6.3's scalar C++ loops into wide AVX2 SIMD loops at runtime on two desktop/mobile CPU families meant Intel processors executed 8-wide/16-wide vector math while every other CPU executed scalar instructions.

Primate Labs responded in two stages:

1. **March 24, 2026 ([Geekbench 6 and Intel's Binary Optimization Tool](https://www.geekbench.com/blog/2026/03/geekbench-6-and-intels-binary-optimization-tool/))**: Applied a blanket warning across all Geekbench Browser submissions from iBOT-capable CPUs: *"This benchmark result may be invalid due to binary modification tools that can run on this system."*
2. **April 7, 2026 ([Geekbench 6.7 Release](https://www.geekbench.com/blog/2026/04/geekbench-67/); [Tom's Hardware coverage](https://www.tomshardware.com/pc-components/cpus/geekbench-6-7-adds-intel-bot-detection-to-spoof-out-unrealistic-cpu-scores-benchmark-runs-with-bot-enabled-will-be-marked-as-invalid))**: Shipped active runtime **Intel BOT Detection** inside Geekbench 6.7—inspecting the process environment for iBOT's runtime footprint (loaded `ibtpgo64.dll` / `APO_PROCS64.dll` modules, `ntdll!LdrLoadDll` and `kernel32!SetUnhandledExceptionFilter` 5-byte `E9` Detours prologues, `\BaseNamedObjects\APOParameters`, and `\\.\pipe\bt_ipc` / `trace-agent.exe` presence)—to mark results invalid when iBOT is active while clearing warnings on clean runs.

### Forensic Proof of Intel's Post-Controversy Lockout in `ibtpgo64.dll` (`v1.0.10072.1125`)

Comparing the March 2026 launch behavior against the July 13, 2026 retail binary `ibtpgo64.dll` (`v1.0.10072.1125` inside IPPP `v26.08.100.3`) reveals three forensic artifacts proving Intel quietly decommissioned Geekbench optimization and locked down `AngelFireVect` in retail builds:

1. **Removal of `geekbench_avx2.exe` From the 57-Stem Preset Whitelist (`0x1fd9d7`)**: Exhaustively dumping all 57 executable stems in `ibtpgo64.dll`'s internal preset hash table (`0x1fd9d7`) confirms `geekbench_avx2.exe` is **no longer present** in the active whitelist. However, scanning `.rdata` recovers **four orphaned diagnostic log-filename string literals** still referencing `geekbench_avx2.exe`—forensic remnants of the removed proof-of-concept preset.
2. **All 15 Remaining Preset Callbacks Leave `DoVect = 0` (`0x87870`–`0x8e570`)**: Disassembling every one of the 15 configuration callback routines bound to the 57 game stems confirms that `DoVect`, `DoDeVector`, and `DoReVectorizer` remain `0` for every supported game.
3. **Retail `SetIbtConfig` Numeric-ID Lockout (`0x69426`–`0x69987`)**: Although `SetIbtConfig` (`0x202ac0`) still compiles all `103` option cases into its jump table at `0x1ecea2c` (including `DoVect` at case `0x21`, `ProfileFile` at `0x0d`, and `StaticBT` at `0x5b`), `register_compiled_numeric_ids` (`0x69426`–`0x69987`) registers **only two external IDs** (`0xFFFFFD89` / `-631` `PinnedThreadAffinity` and `0xFFFFFD8A` / `-630` `TargetImageList`). As a result, neither `APO_PROCS64.dll` nor any external user-mode caller can turn `AngelFireVect` back on via `SetIbtConfig` in the retail `v1.0.10072.1125` binary, even though the entire `AngelFireVect` pass (`0x346f40`) and its `14.78 MiB` (`15,494,144`-byte) LLVM 19.1.7 IR lifter/CodeGen span (`0x0826000`–`0x16ecc00`) remain statically linked inside `.text`.

# Verified References & Primary Sources

- [MCShotty/ibotstuf Clean-Room iBOT Compiler & Schema Reconstruction](https://github.com/MCShotty/ibotstuf)
- [Intel Platform Performance Package Official Download (`v26.08.100.3`)](https://www.intel.com/content/www/us/en/download/869519/intel-platform-performance-package.html)
- [Intel Binary Optimization Tool: Enhanced Performance for Gaming & Supported Titles (Article 000102604)](https://www.intel.com/content/www/us/en/support/articles/000102604/processors.html)
- [Intel Binary Optimization Tool Supported Processors Overview (Article 000102685)](https://www.intel.com/content/www/us/en/support/articles/000102685/processors.html)
- [Intel Application Optimization Overview & Requirements (Article 000095419)](https://www.intel.com/content/www/us/en/support/articles/000095419/processors.html)
- [Intel Gaming: Intel Binary Optimization Tool Expands Game Support](https://game.intel.com/stories/intel-binary-optimization-tool-expands-game-support/)
- [VideoCardz: Intel Officially Confirms Core Ultra 9 290K Plus Will Not Be Released (March 26, 2026)](https://videocardz.com/newz/intel-officially-confirms-core-ultra-9-290k-plus-will-not-be-released)
- [Tom's Hardware: Intel Confirms Rumored Core Ultra 9 290K Plus Has Been Scrapped (March 26, 2026)](https://www.tomshardware.com/pc-components/cpus/intel-confirms-rumored-core-ultra-9-290k-plus-has-been-scrapped-potential-core-ultra-9-285ks-special-edition-also-off-the-table-as-arrow-lake-refresh-rolls-out)
- [Tom's Hardware: Prototype Benchmarks of Canceled Core Ultra 9 290K Plus With iBOT Support (May 16, 2026)](https://www.tomshardware.com/pc-components/cpus/the-core-ultra-7-270k-was-too-good-so-intel-scrapped-the-flagship-core-ultra-9-290k-plus-benchmarks-of-the-290k-prototype-find-slim-2-percent-faster-performance-in-gaming-and-applications)
- [Tom's Hardware: Intel's Binary Optimization Tool Tested and Explained (Up to 18% Faster Gaming, Cyberpunk 2077 +1.8%)](https://www.tomshardware.com/pc-components/cpus/intels-binary-optimization-tool-tested-and-explained-how-the-ibot-translation-delivers-up-to-18-percent-faster-gaming-performance-8-percent-on-average)
- [PC Gamer: Testing Intel's Binary Optimization Tool (Cyberpunk 2077 1080p High +2%, Assassin's Creed Mirage +3%)](https://www.pcgamer.com/hardware/processors/ive-tested-intels-new-binary-optimization-tool-to-see-what-all-the-fuss-is-about-and-while-its-almost-everything-the-chip-giant-claims-it-to-be-few-pc-gamers-will-ever-see-the-benefits/)
- [Geekbench Blog: Geekbench 6 and Intel's Binary Optimization Tool (March 24, 2026)](https://www.geekbench.com/blog/2026/03/geekbench-6-and-intels-binary-optimization-tool/)
- [Geekbench Blog: Analyzing Geekbench 6 Under Intel's BOT (March 31, 2026)](https://www.geekbench.com/blog/2026/03/analyzing-geekbench-6-under-intels-bot/)
- [Geekbench Blog: Geekbench 6.7 Release Notes — Intel BOT Detection (April 7, 2026)](https://www.geekbench.com/blog/2026/04/geekbench-67/)
- [Tom's Hardware: Geekbench Investigates Up to 30% Jump With Intel's iBOT (+1,366% Vector Instructions)](https://www.tomshardware.com/pc-components/cpus/geekbench-investigates-up-to-30-percent-jump-with-intels-ibot-performance-gain-attributed-to-newly-vectorized-instructions)
- [Tom's Hardware: Geekbench 6.7 Adds Intel BOT Detection to Flag Invalid Scores](https://www.tomshardware.com/pc-components/cpus/geekbench-6-7-adds-intel-bot-detection-to-spoof-out-unrealistic-cpu-scores-benchmark-runs-with-bot-enabled-will-be-marked-as-invalid)
- [TweakTown: Intel's iBOT Does More Than Code Rearrangement — 14.6x More Vector Instructions](https://www.tweaktown.com/news/110784/intels-ibot-does-more-than-code-rearrangement-geekbench-notes-14-6x-more-vector-instructions-in-new-tests/index.html)
- [TechPowerUp: Intel's Binary Optimization Tool Results Marked as Potentially Invalid by Geekbench](https://www.techpowerup.com/347698/intels-binary-optimization-tool-results-marked-as-potentially-invalid-by-geekbench)
