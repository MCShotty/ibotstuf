# Intel iBOT Architecture (`IPPP v26.08.100.3` & `ibtpgo64.dll v1.0.10072.1125`)

This architectural reference maps the full Intel Binary Optimization Tool (iBOT) stack extracted from `PlatformPerformancePackageInstaller.exe` (`v26.08.100.3`, `103,793,648` bytes, SHA-256 `33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786`) down to the individual link-order zones, wire schemas, pass dispatch sites, and relocation/SEH safety gates inside `ibtpgo64.dll`.

## 1. The 7 IPPP Runtime Binaries & Configuration Components

| Component | Version / Build | Size (Bytes) | SHA-256 Digest | Architectural Role |
| :--- | :--- | ---: | :--- | :--- |
| `ibtpgo64.dll` | `v1.0.10072.1125` | `36,988,664` | `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` | Core XED + LLVM `19.1.7` BOLT/AngelFire translator, `AGLF` v4.0 cache, `StaticBT` rewriter, 5s P-core pinner |
| `kpe_apo.sys` | IPPP `26.08.100.3` | `133,880` | `c9dd2db9c3d776b77b95bbd1ac4fc74c98c8c9abb47c8fcbe6e0d8c56bd02ac6` | Kernel process-notification driver publishing `\BaseNamedObjects\APOParameters` (`0x268`-byte app records) and queuing early APCs |
| `APO_PROCS64.dll` | IPPP `26.08.100.3` | `59,640` | `97fef0e3ad94fc8c7497a1905c32936a93ffd308549932e60de804c76cf43aff` | User-mode APC bootstrapper applying `HookMask` topology filters and loading `ibtpgo64.dll` before `main` |
| `apo.config` | `9.1.10011.2963` | `25,735` | `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757` | ESIF container storing `21` `LZMA_ALONE` JSON policy segments (SKU gating, thread masks, RDT L3 CAT, prefetcher registers) |
| `DptfPolicyApplicationOptimizer.dll` | IPPP `26.08.100.3` | `2,087,160` | `b023241f699e86fac1e006b05da911932578aeae7e9f050f2ac9249a2b6b19df` | Dynamic Tuning Technology (DTT) plugin programming RDT L3 Cache Allocation and `16` hardware prefetcher registers |
| `trace-agent.exe` | `v1.9.78.5` | `4,155,480` | `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441` | Local catalog service syncing `BTF0` profiles from `https://traces.optimize.intel.com/v1` and serving `\\.\pipe\bt_ipc` |
| `IbtWer.dll` | `v1.0.10072.1125` | `1,168,120` | `9c78746f197949e6af184fe0fe2617234a944f1a72699663fa8a944d92f59477` | Out-of-process WER exception module (`OutOfProcessExceptionEventCallback` at `0x67e40`) marking faulting `.bt` caches `::crashed` |

## 2. The 13 Contiguous `.text` Zones of `ibtpgo64.dll`

`ibtpgo64.dll` (`ImageBase = 0x180000000`, `14` PE sections, `270` IAT imports) contains **`91,464`** `.pdata` `RUNTIME_FUNCTION` records (`62,781` root functions + `28,683` `UNW_FLAG_CHAININFO` chained cold fragments) partitioning `.text` (`0x0001000..0x1753000`, `24,450,326` bytes) into `13` static-link-order zones with an exact dual-toolchain split at RVA **`0x02089f0`**:

- **Zones 1–5 (`0x0001000..0x02089f0`, `clang-cl` Host & Runtime Prefix)**: `11,709` roots, **`0`** chained fragments.
- **Zones 6–13 (`0x02089f0..0x1753000`, MSVC PGO Compiler & CRT Suffix)**: `51,072` roots, all **`28,683`** chained cold fragments.

| Zone | Identifier | `.text` RVA Range | Roots | Chained | `.pdata`-Summed Bytes | Key Subsystems |
| ---: | :--- | :--- | ---: | ---: | ---: | :--- |
| 1 | `skr_ipc_and_bt_messages` | `0x0001000..0x00537f0` | `1,128` | `0` | `279,840` | `skr::ipc::IpcClientChannel`, `0x34000` header validator, FlatBuffers codecs (`0x20a20`–`0x21780`), SID check (`0x33a44`) |
| 2 | `ibtpgo_core_config_and_cache` | `0x00537f0..0x009fd40` | `2,105` | `0` | `296,308` | `WinCompressor` (`0x53800`), `DllMain` (`0x569d0`), `103` `ConfigOption<T>`, `register_compiled_numeric_ids` (`0x69426`), `AglfFileHeader` |
| 3 | `ibtpgo_translator_sdk_staticbt` | `0x009fd40..0x00e8230` | `2,005` | `0` | `279,749` | `Translator` (`0xa3e91`), `PersistentStorage` (`0xb9018`), `StaticBT` (`0xdad40`), `TranslationImageMetadata` (`0xd98d0`), Relocator (`0xe1ba0`), `LdrLoadDll` hook (`0xe3240`) |
| 4 | `ibtpgo_eh_engine_and_writers` | `0x00e8230..0x01730c0` | `3,357` | `0` | `541,943` | `EH::TableSEH`/`CXXFH3`/`CXXFH4`/`GSHandlerCheck`, `SEHWriter`..`GSWriter` (`0x11f180`), PCI `VEN_10DE` scan (`0x10a3ce`), `PerformanceController` (`0x10b823`), Whole-Module Writer (`0x14f410`) |
| 5 | `ibtpgo_dispatch_fd_xed_exports` | `0x01730c0..0x02089f0` | `3,114` | `0` | `588,389` | 23-site Pass Dispatcher (`0x175ef0`–`0x18ac01`), Thunk Overlap Filter (`0x183ee7`), Intel XED `v2025.06.08`, `IbtInit` (`0x1f6610`), CPUID gate (`0x1fd8ae`), `SetIbtConfig` (`0x202ac0`) |
| 6 | `crt_xcu_static_initializers` | `0x02089f0..0x026a130` | `1,279` | `96` | `387,181` | `1,348+` `.CRT$XCU` static C++ `llvm::cl::opt`, BOLT, and `AngelFire*` option constructors |
| 7 | `apc_detours_and_dbghelp` | `0x026a130..0x0275000` | `157` | `32` | `39,107` | Export Ordinal 1 (`0x26a260`), embedded Microsoft Detours (`0x26f210`), `DbgHelp` dynamic loader (`0x273681`) |
| 8 | `llvm_bolt_and_angelfire_passes` | `0x0275000..0x03b4000` | `2,584` | `2,436` | `1,214,610` | Upstream BOLT core + `21` `BinaryFunctionPass` drivers (`vt = 0x1ec7898`–`0x1ec84a8`), including `13` custom `AngelFire*`/`IBT*` passes |
| 9 | `msvc_cxx_eh_and_rtti_runtime` | `0x03b4000..0x03be000` | `150` | `16` | `23,558` | Static `msvcprt`/`vcruntime` C++ exception dispatch, `type_info`, `operator new`/`delete` |
| 10 | `llvm19_mc_and_target_core` | `0x03be000..0x0820000` | `8,917` | `7,122` | `4,299,293` | LLVM `19.1.7` `MCInst`, `MCStreamer`, internal `x86_64-pc-linux-gnu` ELF container, X86 target tables |
| 11 | `angelfire_ir_vect_misp_helpers` | `0x0820000..0x0879000` | `498` | `641` | `350,852` | DOT graph dumper (`0x820095`), `AngelFireVect` IR lifter (`0x826000`–`0x855000`), `IBTMispredictOpt` `PRED` builder (`0x855806`), frame legalizer (`0x860670`) |
| 12 | `llvm19_codegen_and_analysis` | `0x0879000..0x16ecc00` | `35,329` | `18,232` | `14,463,208` | LLVM `19.1.7` `SelectionDAG`, `PassManager`, loop/scalar/vector analyses, ELF/COFF object emission |
| 13 | `ucrt_vcruntime_and_iat_thunks` | `0x16ecc00..0x1753000` | `2,158` | `108` | `379,668` | `_DllMainCRTStartup` (`0x16ecda0`), static `libucrt`, AVX/ERMS `memset`/`memcpy` (`0x172aaa0`), `270` IAT thunks |

## 3. Outer Silicon Policy (`apo.config` 21 `LZMA_ALONE` Segments)

Outer platform gating lives entirely in `kpe_apo_ext.inf` (binding `PCI\VEN_8086&DEV_AD03` Arrow Lake and `DEV_B01D` Panther Lake) and `apo.config` (`25,735` bytes, `21` `LZMA_ALONE` JSON segments decompressed by `ipf_cmp.dll!IpfDecompress` and parsed cleanly by `tools/decode_apo_config.py`):

- **Non-Plus Arrow Lake** (`Core Ultra 9 285K`, `265K/KF`, `245K/KF`, `285HX..235HX`): shares CPUIDs `0xC066`/`0xC06A` but hardcodes `"IBTSupported": false`.
- **Arrow Lake Refresh ("Plus", Segments 03–05)**: sets `"IBTSupported": true` (`"IBTDefaultEnabled": false`) for `250K/KF Plus`, `270K/KF Plus`, `270HX Plus`, `290HX Plus`—and retains a fossil Segment 05 entry for the canceled desktop `Core Ultra 9 290K Plus` across `19` games.
- **Panther Lake-H (Segment 09)**: sets `"IBTSupported": true` (`CPUIDs 0xC06C / 0xC06D`, `Core Ultra 9 386H` / `Core Ultra 7 356H`) across `5` games.
- **Co-Orchestrated Hardware Tuning**: `DptfPolicyApplicationOptimizer.dll` concurrently programs `16` hardware prefetcher registers (`RegisterIndex 0..15`) and Intel RDT L3 CAT (`RdtCatTuningParameters`, e.g., `75%` L3 for critical threads vs. `25%` background on `SOTTR.exe`).
- **Translator-Internal Gate (`0x1fd8ae`–`0x1fd8dd`)**: `ibtpgo64.dll` itself checks zero SKU brand strings—only `CPUID(EAX=0) == "GenuineIntel"` (`EBX=0x756e6547`, `EDX=0x49656e69`, `ECX=0x6c65746e`).

## 4. Wire (`skr-ipc`) & Persistent Cache (`AGLF` v4.0 + `Cabinet.dll`) Protocols

### `\\.\pipe\bt_ipc` (`skr-ipc`)
- **Pipe Auth**: `skr::ipc::IpcClientChannel` (`vt = 0x1bf7048`) validates server pipe ownership via `GetSecurityInfo` (`0x23ffd`) and `sid_utils.cpp` (`0x33a44`), requiring `SECURITY_LOCAL_SYSTEM_RID` or `DOMAIN_ALIAS_RID_ADMINS`.
- **16-Byte `BtMessageHeader` (`<BBHIQ`)**: `(major_version=1, minor_version=0, message_type in 1..8, total_size >= 16, correlation_id)`, validated at `0x34000` (57/57 Unicorn parity).
- **5 FlatBuffers Codecs** (`src/ibotstuf/binary_anatomy.py`):
  - `GTQ0` (`1`, `0x20a20`): Module query by mutually exclusive `RSDS` PDB identity (`16`-byte GUID + `u32` age) or SHA-512 `BtHashIdentity`.
  - `GTR0` (`2`, `0x210b0`): Response containing `status`, `trace_name`, and a 16-byte-aligned nested **`BTF0`** profile (`40`-byte `BRANCH` records + `32`-byte `RANGE` intervals).
  - `UCQ0` (`3`, `0x21510`) & `UCR0` (`4`, `0x21650`, schema default `status = 3`): Crash upload channel paired with `IbtWer.dll`.
  - `GBQ0` (`7`, `0x21780`): Versioned binary query table.

### `AGLF` v4.0 Cache & `WinCompressor` (`Cabinet.dll`)
- **Cache Directory**: `%LOCALAPPDATA%\ibt\<stem>[_admin].{fd,bt,btmc,omc}`.
- **Envelope**: `0x00..0x0F` magic `AGLF\x04\0\0\0` + 8 zero bytes; `0x10..0x4F` `<3Q8s16sQH6x` header; `0x50..(72 + extension_size)` three 8-byte-aligned `[u64 len, bytes]` extension blobs (`ImageIdentity`, serialized settings, module ID) terminated by `0`; followed by `WinCompressor`'s `<2I` `[compressed_size, uncompressed_size]` frame.
- **`WinCompressor`** (`vt = 0x1ec2a28`, slots `0x53800`, `0x53870`, `0x539e0`, `0x53ae0`): calls Windows `<compressapi.h>` via `Cabinet.dll` ordinals `(30, 31, 33, 35, 40, 43, 45)`.

## 5. The 23-Site Optimization Pipeline (`0x175ef0`–`0x18ac01`)

| State | Pass | Driver RVA | Role |
| :--- | :--- | :--- | :--- |
| **On (1/13)** | `RemoveNops` | `0x331560` | Strips architectural NOP padding |
| **On (2/13)** | `NormalizeCFG` (early) | `0x330050` | Canonicalizes CFG edges after XED lifting |
| *Debug* | `IBTDebugDumpPass` | `0x3333e0` | Optional CFG/DOT diagnostic emitter (`0x820095`) |
| *Off* | `AngelFireRemovePrefetch` | `0x336cb0` | Strips redundant software prefetches |
| *Off* | `AngelFireNtStoreOptimizer` | `0x3378b0` | Optimizes non-temporal store sequences |
| *Off* | `AngelFireVect` | `0x346f40` | Binary loop auto-vectorizer (`0x826000`–`0x855000` IR lifter + Zone 12 LLVM backend; locked off in retail `v1.0.10072.1125`) |
| *Off* | `IBTPeekCmpxchg` | `0x34d0b0` | Optimistic read-before-`LOCK CMPXCHG` retry lowering |
| **On (3/13)** | `IndirectCallPromotion` | `0x359b60` | Frequency- or LBR-misprediction-guided ICP & switch-case promotion |
| **On (4/13)** | `AngelFireInliner` | `0x3657c0` | Profile-guided binary small-callee inlining |
| **On (5/13)** | `IBTMispredictOpt` | `0x369720` | If-conversion of high-mispredict diamonds to `CMOVcc`/`SETcc` (`0x855806`) |
| **On (6/13)** | `ReorderBasicBlocks` | `0x3307c0` | ExtTSP basic-block layout & hot/cold partitioning |
| **On (7/13)** | `AngelFireFalseDepBreaker` | `0x36a890` | Inserts `XORPS`/register-clearing idioms to break false dependencies |
| **On (8/13)** | `SplitFunctions` | `0x37b730` | Splits cold blocks into `UNW_FLAG_CHAININFO` (`0x21`) cold fragments |
| **On (9/13)** | `ReorderFunctions` | `0x3824b0` | HFSort call-graph function clustering |
| *Off* | `AngelFireMAPAdder` | `0x388b80` | Microarchitectural alignment/padding pass |
| *Off* | `ReorderData` | `0x38c130` | Profile-guided hot read-only data clustering |
| *Off* | `AngelFireDeVector` | `0x3929b0` | Scalarizes suboptimal narrow SIMD |
| *Off* | `AngelFireReVectorizer` | `0x395400` | Re-packs narrow SIMD into wider vectors |
| **On (10/13)** | `FixupBranches` | `0x331480` | Finalizes inter-block/inter-fragment branches |
| **On (11/13)** | `NormalizeCFG` (late) | `0x330050` | Post-fixup CFG normalization |
| **On (12/13)** | `AngelFireTPause` | `0x3975c0` | Lowers spin-wait `PAUSE` loops to user-level `TPAUSE` |
| *StaticBT On* | `AngelFireSerialize` | `0x397930` | Replaces `MFENCE` with `SERIALIZE` (auto-enabled in `StaticBT`) |
| **On (13/13)** | `AlignerPass` | `0x398790` | Cache-line aligns hot functions and loop headers |

## 6. `PerformanceController`, SEH Synthesis & Switch-Table Safety Gates

- **`PerformanceController` (`0x10b823`, `vt = 0x1ec2b20`)**: When `PinHotThreads=1`, samples per-thread CPU share every `5` seconds (`>= 1%` system idle, pausing after `5` inactive windows) and pins up to `4` hot threads (`>= 6%` process CPU share default, `>= 12%` in `FarCry6`) onto physical P-cores via `mt19937(5489)`.
- **Co-Translated SEH Handler Binding (`GSWriter` `0x11f180` / `0x11d7e0`)**: For untranslated SEH language handlers, `GSWriter` emits a trailing `FF 25 [rip+disp]` + 8-byte pointer stub (`E9 <rel32>; 90` in `StaticBT`). When the handler is co-translated in the same module, `GSWriter` elides the stub, binds the caller's translated `UNWIND_INFO` handler RVA directly to the handler's translated hot entry, and `0xdc456` emits a 5-byte `E9 <rel32>` entry thunk at the source handler.
- **Production Switch-Table Relocation Gate (`0xd98d0` -> `0x14f410` -> `0xe1ba0`)**: `TranslationImageMetadata` (`0xd98d0`) initializes `meta + 0x58 == 0`. Relative 32-bit PIC switch tables emit `kind = 6` layout rows into `meta + 0xf0` and pass `0xe1ba0` (`apply_runtime_relocations`, accepting kinds `{1, 3, 4, 5, 6}`). Any surviving 64-bit absolute switch table emits `kind = 0` layout rows, causing `0xe1ba0` to return `0` and aborting both live thunk installation (`0xc394e -> 0xc3ed9`) and `StaticBT` emission (`fixups_rejected`).
- **Thunk Overlap Filter (`0x183ee7`)**: Rejects functions `< 5` bytes or functions whose prologue bytes `[entry+1..entry+4]` are targeted by profile branches before installing atomic 5-byte `E9 <rel32>` entry patches.
