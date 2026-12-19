# Static Reverse-Engineering Validation Report (Lane A: `A-001`–`A-019`)

- **Worker**: `@static-re`
- **Target installer**: `PlatformPerformancePackageInstaller (1).exe` (`26.08.100.3`, `103,793,648` B, SHA-256 `33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786`)
- **Primary extracted binaries** (all `Valid` Intel Authenticode, Sectigo timestamped):
  - `ibtpgo64.dll`: `36,988,664` B | string `FileVersion` **`1.0.10072.1125`** / `VS_FIXEDFILEINFO` **`1.1.0.0`** | SHA-256 `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` (**exact match** with `ibotstuf` `intel-1.0.10072.1125`)
  - `trace-agent.exe`: `4,155,480` B | `1.9.78.5` | SHA-256 `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441`
  - `IbtWer.dll`: `1,168,120` B | string `1.0.10072.1125` / fixed `1.1.0.0` | SHA-256 `9c78746f197949e6af184fe0fe2617234a944f1a72699663fa8a944d92f59477`
  - `kpe_apo.sys`: `133,880` B | `9.1.10011.2963` | SHA-256 `c9dd2db9c3d776b77b95bbd1ac4fc74c98c8c9abb47c8fcbe6e0d8c56bd02ac6`
  - `APO_PROCS64.dll`: `59,640` B | `9.1.10011.2963` | SHA-256 `97fef0e3ad94fc8c7497a1905c32936a93ffd308549932e60de804c76cf43aff`
  - `DptfPolicyApplicationOptimizer.dll`: `2,087,160` B | `9.1.10011.2963` | SHA-256 `b023241f699e86fac1e006b05da911932578aeae7e9f050f2ac9249a2b6b19df`
  - `apo.config`: `25,735` B | SHA-256 `5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757`
- **Repository audited**: `https://github.com/MCShotty/ibotstuf` @ `3325857e3912612acb6aaf807daf47a974d94ada`
- **Machine-readable results**: [`static_validation_results.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/static_validation_results.json)
- **Summary verdicts**: **14 `VERIFIED`**, **5 `PARTIAL/DIFF`**, **0 `MISMATCH`**, **0 `UNVERIFIABLE`** (every core binary claim regarding Intel's iBOT implementation holds; discrepancies are minor doc/timestamp/matrix-typo/repo-packaging items).

---

## Executive Summary & Key Findings

1. **Same exact Intel binary (`1.0.10072.1125`)**: `PlatformPerformancePackageInstaller (1).exe` contains the exact same `ibtpgo64.dll` (`a76bf4c8...`), `trace-agent.exe` (`c810ff30...`), `kpe_apo.sys`, `APO_PROCS64.dll`, `IbtWer.dll`, `apo.config`, and all 32 `SKR/*.bin` BTF0 traces documented in `ibotstuf`.
2. **Smoking-gun proof of the 43-byte conditional shift (`add byte ptr [rsp+9], 0; sete byte ptr [rsp+8]`)**: Disassembly of `ibtpgo64.dll` at **`0x1161890`** (`lower_predicate_formula`, reached from `0x1161390`) using `X86MCPlusBuilder` vtable **`0x1ba4d90`** shows why Intel emits that redundant instruction pair instead of flipping `setb` to `setae`:
   - `0x11618bb`: Checks predicate node `kind == 2` (`NOT`) and `is_and == 0` (`0x11618cc`) with child `kind == 0` (`jcc` flag-capture slot, `0x11618e2`).
   - `0x1161932`: Calls vtable `+0x538` -> `0x3a1050` (`mov eax, 0x3d; ret`, i.e., `X86::RSP`).
   - `0x1161966`–`0x1161983`: Sets `size = 1` (`[rsp+0x20] = 1`) and `imm = 0` (`xor r9d, r9d`), calling vtable `+0x898` -> `0x3ab1d0`, which maps width `1` to LLVM opcode **`0x27f` (`X86::ADD8mi`)** — literally emitting `add byte ptr [rsp+9], 0` solely to materialize `ZF = (slot == 0)`.
   - `0x11619fa`–`0x1161a24`: Calls vtable `+0x938` -> `0x39d4d0` (`mov eax, 4; ret`, i.e., `X86::COND_E` = `SETE`) and passes it to vtable `+0x8c0` -> `0x3ab910` (LLVM opcode **`0x103e`**, `X86::SETCCm`) — emitting `sete byte ptr [rsp+8]`.
   - The pass captures the taken branch condition first via `SETCCm`, then lowers unary `NOT(captured_flag)` through a generic memory `ADD8mi 0` + `SETCCm(COND_E)` template rather than inverting the original `jcc` predicate.
3. **Exact `IBTMispredictOpt` eligibility gate (`0x85c5e6..0x85c972`)**: Verified instruction-for-instruction against `ibot/reference/mispredict.py#L132-L141`:
   - `0x85c633`: `BB->ExecCount >= [0x222a208]` (`1000`, `0x3e8`).
   - `0x85c64e`–`0x85c656`: `miss != UINT64_MAX`.
   - `0x85c683`–`0x85c68a`: `mov eax, [r8+0x10]; add eax, [r8]` — **32-bit wrap** on `edge0 + edge1`, zero-extended into `rax`.
   - `0x85c68d`–`0x85c6aa`: `double(min_known_rate) / 100.0` (constant `100.0` at `0x1753f88`, `min_known_rate` `5` at `0x2229f68`) compared against `double(miss) / double(total)` via `comisd xmm1, xmm2; ja reject`. When `total == 0`, IEEE-754 `Inf` or `NaN` leaves `ja` untaken, so `total == 0` **passes**.
   - `0x85c6b0`–`0x85c6b9`: `miss >= [0x222a128]` (`10000`, `0x2710`).
4. **All 32 `BTF0` profiles verified byte-for-byte**: Direct FlatBuffers parsing of all 32 `*.bin` files in `SKR/` matches `package-trace-response.json` **32/32** (0 mismatches): `25` unique filenames, `3,689,417` 40B branch rows, `3,271,049` 32B range rows, `252,255,656` `.bin` bytes + `32 * 72` B GTR0 wrapper = **`252,257,960`** reply bytes.
5. **Minor discrepancies caught**:
   - **`A-003` (`REVERSE-ENGINEERING.md`)**: Cites `ibtpgo64.dll` build time `2026-07-13 04:05:48`; actual PE `TimeDateStamp` and CodeView Debug Directory (`type 2`) are both `0x6a54c69b` = **`2026-07-13T11:06:03Z`** (`04:06:03` PDT — 15s later than doc, timezone omitted).
   - **`A-008` (`validation_matrix.json` typo)**: Lists `FarCry6` callback as `0x89be0 / 564224`. Decimal `564224` equals **`0x89c00`**, not `0x89be0` (`0x89be0` is the preceding function's epilogue; `0x89c00` is the real entry point setting `FC_m64d3d12.dll` and `HotThreadThreshold = 12`).
   - **`A-017` (`UPSTREAM-BUNDLE-MANIFEST.md` paths)**: The 2 binary doc assets exist with exact SHA-256 matches under `docs/article/` rather than `docs/`; the other repo discrepancies (`DISC-01`–`DISC-10`, including 5 missing evidence receipts, `package-mono-miss-promotion.json` SHA mismatch, `OPTIMIZATION-PARITY.md` missing `801`/`802`, stale `src/ibotstuf/binary_anatomy.py` line 55, and `256` vs `266` tests) are all independently confirmed.
   - **`A-014` (`HookMask`)**: `HookMask` was not found as a literal ASCII/UTF-16 string inside `APO_PROCS64.dll` or `kpe_apo_win.inf`, and literal MSR hex strings (`0x1a4`/`0xc90`) were not found in `DptfPolicyApplicationOptimizer.dll` (though `Prefetch`, `CAT`, `RDT`, `L3`, `Clos` symbols are present).
   - **`A-016` (`.pyc` count)**: `ibot/reference/` has 115 `.py` files plus 111 `.pyc` files (bytecode cache generated during imports/test runs).

---

## Item-by-Item Verdict Table (`A-001`–`A-019`)

| ID | Category | Verdict | Key Verified Evidence / Discrepancy |
| --- | --- | --- | --- |
| `A-001` | `installer_and_package` | **VERIFIED** | Installer `103,793,648` B (`33a77d76...`), `ux.cab` (`0x1a0c00`, `215,282` B, `10212b7f...`), `attached.cab` (`0x1d8378`, `101,847,544` B, `1e10f2d3...` / SHA-512 `13f331ef...`), `KPEInstallerPackage.msi` (`55,812,096` B, `5a51948d...` / SHA-512 `f178b0fd...`), OLE stream `artifacts.cab` (`54,977,193` B, `571eddeb...` — exact match via CFBF reader; raw carve at `0xa5000` gave `62b64fd2...` due to FAT fragmentation). |
| `A-002` | `ippp_7_components` | **VERIFIED** | All 7 components match sizes, versions, SHA-256s, and Valid Intel Authenticode signatures. Dual version confirmed on `ibtpgo64.dll` and `IbtWer.dll`: string `1.0.10072.1125` vs fixed `1.1.0.0`. |
| `A-003` | `pe_header_sections_imports` | **PARTIAL/DIFF** | `ImageBase=0x180000000`, 14 sections, 270 imports (`KERNEL32:228`, `ADVAPI32:21`, `dbghelp:13`, `Cabinet:7` ordinals `[30,31,33,35,40,43,45]`, `VERSION:1`), EP `0x16ecda0`, `DllMain` `0x569d0` (`mov eax, 1; ret`). **DIFF**: PE & Debug Dir timestamp = `2026-07-13T11:06:03Z` (`04:06:03` PDT) vs doc `2026-07-13 04:05:48`. |
| `A-004` | `pdata_zones_and_dual_toolchain` | **VERIFIED** | `91,464` `.pdata` records (`62,781` roots + `28,683` chained, `0` unmapped). Zones 1–5: `11,709` roots / `0` chained. Zones 6–13: `51,072` roots / `28,683` chained (first chained RVA `0x208c13`). Embedded `C:\skr\build\ninja-clang-release`, `19.1.7`, `AngelFire`, `x86_64-pc-linux-gnu`, `XED`, `2025.06.08` confirmed. |
| `A-005` | `rtti_vtables_and_exports` | **VERIFIED** | `592` RTTI `TypeDescriptors` (incl. 19 lambdas > 256 B), `207` COLs, `207` vtables, `791` slots. All 5 exports verified (`#1` `0x26a260`, `?findme` `0x202aa0` tag @ `0x21f11a8`, `IbtInit` `0x1f6610..0x1f8806`, `SetIbtConfig` `0x202ac0`, `SetIbtConfigProxy` `0x203a00`). Key vtables verified (`WinCompressor` `0x1ec2a28`, `IpcClientChannel` `0x1bf7048`, `PerformanceController` `0x1ec2b20`, `AngelFireVect` `0x1ec7b18`, `IBTMispredictOpt` `0x1ec7de8`). |
| `A-006` | `silicon_gating_and_apo_config` | **VERIFIED** | `kpe_apo_ext.inf`: `PCI\VEN_8086&DEV_AD03`, `DEV_B01D`. `apo.config`: 21 LZMA_ALONE JSON segments (Seg 00–02 Arrow Lake `IBTSupported=false`; Seg 03 `270HX/290HX Plus` 19 games; Seg 04 `250K/250KF Plus` 19 games; Seg 05 `270K/270KF/290K Plus` fossil 19 games; Seg 09 Panther Lake-H `386H/356H` `0xC06C/0xC06D` 5 games; all `IBTDefaultEnabled=false`). `ibtpgo64.dll` has `GenuineIntel` only, 0 SKU/`290K` strings. |
| `A-007` | `set_ibt_config_and_retail_lockout` | **VERIFIED** | `SetIbtConfig` jump table `0x1ecea2c`: **103** table-relative cases (`0x0d` -> `0x2033b6`, `0x21` -> `0x2030ca`, `0x5b` -> `0x202e78`). Numeric IDs registered at `0x69434` (`0xfffffd89`) and `0x6944c` (`0xfffffd8a`). `geekbench_avx2.exe` (`0x1ed4feb`) has **4** `.text` xrefs (`0x13965b`, `0x13988f`, `0x18c7ac`, `0x18c9f1`) paired with `translation_log.txt`/`translation_log2.txt`. |
| `A-008` | `application_presets_57_stems` | **PARTIAL/DIFF** | All **57/57** stems, **22** callback rows, and **15** distinct callbacks verified (`Returnal` cb `0x8d9d0` @ `0x1fcf55`, `KingdomCome` str/cb @ `0x1fcf78`/`0x1fcf84`). `Cyberpunk2077` (`0x8c7e0`): `Settings::PinHotThreads` -> `0` (`0x8c98a`). `FarCry6` (**`0x89c00`**, dec `564224`): `FC_m64d3d12.dll`, `nvwgf2umx.dll`, `Settings::HotThreadThreshold` -> `0xc` (`12`) at `0x8a28e`. 0 callbacks reference `DoVect`/`DoDeVector`/`DoReVectorizer`/`DoMispredictOpt`. **DIFF**: Matrix wrote `0x89be0` instead of `0x89c00` (`564224`). |
| `A-009` | `trace_catalog_and_responses_32_profiles` | **VERIFIED** | **32/32** BTF0 files match `package-trace-response.json` (0 mismatches, SHA-256 + counts + sizes). `25` unique modules, `3,689,417` branches (40B), `3,271,049` ranges (32B), `252,255,656` `.bin` B + `32×72` GTR0 wrapper = **`252,257,960`** reply B. `SOTTR.exe` (`efa210c4`): `95,571` / `90,292` / `6,712,344` bin B / `6,712,416` reply B (`232` B total overhead). `4× ffxiv_dx11.exe`, `1× nvwgf2umx.dll`, `0× Cyberpunk2077.exe`, `1× mono-2.0-bdwgc.dll`. MSI OLE `!_StringData` (`10d80c5b...`) & `!_StringPool` (`60a27846...`) match. |
| `A-010` | `skr_ipc_and_bt_protocol_schemas` | **VERIFIED** | `\\.\pipe\bt_ipc` (UTF-16 `0x1753760`), `sid_utils.cpp` (`0x1ed3657`), `GetSecurityInfo` (`0x23ffd`), SYSTEM/Admins RID checks (`0x33c0b`, `0x33efe`), `BtMessageHeader` validator (`0x34000`), 9-entry `BtMessageType` table (`0x1bf6fa8`: `Invalid` + types 1–8), all 5 fourccs (`GTQ0`/`GTR0`/`UCQ0`/`UCR0`/`GBQ0`) in both binaries (+ `BTF0` in `trace-agent.exe`), `https://traces.optimize.intel.com/v1`, builders `0xa3e70`/`0xa4110`/`0xa71b0`. |
| `A-011` | `aglf_cache_and_wincompressor` | **VERIFIED** | 6 `AGLF` hits in `ibtpgo64.dll`; `LOCALAPPDATA`, `_admin`, `.btmc`, `.omc`, `::crashed`, `PersistentStorage`, `WinCompressor` (`0x1ec2a28`, slots `0x53800`/`0x53870`/`0x539e0`/`0x53ae0`), `Cabinet.dll` ordinals `[30,31,33,35,40,43,45]`. `IbtWer.dll` exports `OutOfProcessExceptionEventCallback` (`0x67e40`) with crashed-status logging strings. |
| `A-012` | `pass_dispatcher_23_sites` | **VERIFIED** | `0x175ef0..0x1773ea` SHA-256 `a24ccd80c5bc2b5873175ad0911377a531f058910c17595e4b3773af8b1fe7c0`, `1,309` instructions, all **23** pass sites & RTTI class names match `pass-sequence.json` in exact order (`AngelFireVect` `0x346f40` slot `400`/`0x190`; `IBTMispredictOpt` `0x369720` slot `384`/`0x180`; `AngelFireMAPAdder`/`ReorderData` share slot `608`/`0x260`; `AngelFireSerialize` 1-byte check slot `864`/`0x360`; `NormalizeCFG` twice). |
| `A-013` | `mispredict_algorithm_and_thresholds` | **VERIFIED** | All 9 listed CLI defaults + 2 bonus options (`debug-verbose=0`, `use-reg-liveness-for-temps=1`) verified directly at `0x212310..0x212759` and `0x232e70..0x233640`. Gate `0x85c5e6..0x85c972` verified line-for-line against `mispredict.py`. All 9 stage strings verified (`0x856070..0x862380`). `ADD8mi 0` + `SETCCm COND_E` proven at `0x1161890` + `0x1ba4d90` (`0x3a1050`, `0x3ab1d0`, `0x39d4d0`, `0x3ab910`). |
| `A-014` | `performance_controller_and_pci_scan` | **PARTIAL/DIFF** | Verified `VEN_10DE` / `SYSTEM\CurrentControlSet\Enum\PCI` / `nvwgf2umx.dll`, `mt19937` seed `5489` (`0x1571`) at `0x26f26a`, `kpe_apo.sys` `\BaseNamedObjects\APOParameters` (UTF-16 `0x126a0`) & `0x268` immediates & pinning ETW logs, and `DptfPolicy` `Prefetch`/`CAT`/`RDT`/`L3`/`Clos` symbols. **PARTIAL**: `HookMask` not found as literal ASCII/UTF-16 string in `APO_PROCS64.dll` or `kpe_apo_win.inf`, and literal `0x1a4`/`0xc90` strings absent from `DptfPolicy`. |
| `A-015` | `eh_gswriter_relocator_staticbt` | **PARTIAL/DIFF** | Confirmed `GSWriter` (`0x11f180`, `0x11d7e0`), `apply_runtime_relocations` (`0xe1ba0`) called at live `0xc3947` (-> `0xc3ed9`) and StaticBT `0xc370a` (-> `0xc3e45`), thunk overlap log string (`0x183ee7`), `.modified.exe` (`0x1ed4fdd`), `.modified.dll` (`0x1ed3f35`). **PARTIAL**: `fixups_rejected` is a model/evidence label, not an embedded DLL string; dynamic emission details covered by Lane B/model. |
| `A-016` | `reference_models_inventory` | **PARTIAL/DIFF** | 115 `.py` modules, 65 historical chapter `.md` + `index.json`, and `retained-checkpoints.json` verified. **DIFF**: `ibot/reference/` also contains 111 `.pyc` files generated by Python imports. |
| `A-017` | `doc_integrity_and_discrepancies` | **VERIFIED** | Independently reproduced all `DISC-01`–`DISC-10` items: 5 missing evidence receipts; `package-mono-miss-promotion.json` SHA mismatch (`0ea88bcd...` raw / `c31eb6b9...` LF vs doc `af1391d6...`); `UPSTREAM-BUNDLE-MANIFEST.md` (0 exact, 12 LF-only, 3 content mismatches, 1 missing `apply_to_ibotstuf.py`, 2 relocated to `docs/article/`); `OPTIMIZATION-PARITY.md` missing `801`/`802`; `docs/ARCHITECTURE.md` line 55 stale `src/ibotstuf/binary_anatomy.py`; `REVERSE-ENGINEERING.md` `256` vs `266` tests. |
| `A-018` | `zlib_43byte_and_46byte_codegen_static` | **VERIFIED** | Decoded via Capstone: 6 B `jae` (`0f831d000000`), 43 B 9-insn sequence (`488d6424f0...488d642410`), and 46 B 10-insn sequence (`0x121ad`). Exact math: `216,832 + 21,376 = 238,208`, `5% = 11,910.4`, `11,910` = `4.99983%`, `11,911` = `5.00025%`. |
| `A-019` | `patch_and_mono_intake` | **VERIFIED** | `patches/audit_package_mono_compiler_intake.patch` is already applied at lines 425–427 of `ibot/tools/audit_package_mono_compiler_intake.py`. |

---

## Reproducible Scripts & Outputs in `work\static_re\`

- [`verify_a001_a005.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/verify_a001_a005.py) -> `a001_a005.json`
- [`verify_a006_a008.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/verify_a006_a008.py) -> `a006_a008.json`
- [`verify_a009_a011.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/verify_a009_a011.py) -> `a009_a011.json`
- [`verify_a012_a013_a018.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/verify_a012_a013_a018.py) -> `a012_a013_a018.json`
- [`verify_a014_a017_a019.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/verify_a014_a017_a019.py) -> `a014_a017_a019.json`
- [`deep_dive_1.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/deep_dive_1.py) -> `deep_dive_1.json`
- [`deep_dive_misp.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/deep_dive_misp.py) -> `deep_dive_misp.json`
- [`final_spotchecks.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/final_spotchecks.py) -> `final_spotchecks.json`
- [`disasm_eflags_exact.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/disasm_eflags_exact.py) -> `eflags_exact.json`
- [`prove_add_zero_sete.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/prove_add_zero_sete.py) -> `prove_add_zero_sete.json`
- [`find_flag_emitter.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/find_flag_emitter.py) -> `flag_emitter_exact.json`
- [`prove_lowering_final.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/prove_lowering_final.py) -> `lowering_final.json`
- [`check_ole_and_remaining.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/check_ole_and_remaining.py)
- [`build_results.py`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/static_re/build_results.py) -> `static_validation_results.json`
