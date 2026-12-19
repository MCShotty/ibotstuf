# Verifier Check Log

## 1. Extraction Spot-Check (`@extractor`, board #7) — PASS
- Outer installer: `PlatformPerformancePackageInstaller (1).exe`
  - Size: 103,793,648 B
  - SHA-256: `33A77D76CDE1923E153098CBE56D85504741C5430EC6449AE7DBD41BE599B786`
- BurnManifest (`ux\0`): All 10 attached payloads (`a0`–`a9`) verified SHA-512 match and exact file size match.
  - Chain: `VCRedistv14x64`, `IPFFramework` (`2.3.20306.4`), `PPMDriver` (`1.0.0.264`), `IPFProviderDM` (`21.0.0005.0`), `IPFProviderGCL` (`16.1.0.257`), `IPFProviderSD` (`03.04.1007`), `DTTDriver` (`9.1.10011.2963`), `APOKPEDriver` (`9.1.10011.2963`), `APOUI` (`9.1.10011.2963`), `IPPPLicense` (`26.08.100.3`).
- All 9 MSIs: Windows Installer COM `File` table row counts match extracted `\files\` counts 1:1 (total 448):
  - `ApoGUIInstallerPackage`: 55/55
  - `DTTInstallerPackage`: 47/47
  - `Intel_IPF`: 33/33
  - `Intel_System_Data_IPF_Extension_Provider_Package`: 191/191
  - `IpfProviderGCL`: 8/8
  - `IPFProvidersDeviceManagement`: 17/17
  - `IPPPPostBundleTaskInstaller`: 3/3
  - `KPEInstallerPackage`: 75/75
  - `PPMPackageInstaller`: 19/19
- MSI `Binary` tables: 17 CustomAction DLLs extracted (`_msi_binaries`); checked `KPEInstallerPackage` and `ApoGUIInstallerPackage` confirming remaining rows are WiX UI bitmaps/icons (`WixUI_Bmp_*`, `WixUI_Ico_*`).
- Unextracted archives under `work\extracted\packages\`: 0 `.cab/.msi/.msp/.msu/.zip/.7z/.rar/.gz/.tgz/.tar/.xz/.bz2/.zst/.wim/.esd/.iso/.sfx/.jar/.nupkg/.appx/.msix` files; only 5 `.exe` binaries and 15 `.ppkg` MSWIM packages.
- No files outside `KPEInstallerPackage`/`DTTInstallerPackage`/`ApoGUIInstallerPackage` match `ibt|ibot|kpe|apo|trace|pgo|skr|btf|rsds|preset|profile|angelfire`.
- Key binary hashes/versions/sigs independently verified:
  - `ibtpgo64.dll`: 36,988,664 B, SHA-256 `A76BF4C8F8BDCE1CF114E2FCBE969CBAD22F8F61ABFD4EB13971BEA1B737D8D1`, FileVersion/ProductVersion `1.0.10072.1125`, FixedVersion `1.1.0.0`, Authenticode `Valid` (Intel Corporation).
  - `trace-agent.exe`: 4,155,480 B, SHA-256 `C810FF30323B00896B6693918006889C7B40BE9DC08CA98CFDEF8CA976E29441`, FileVersion/ProductVersion `1.9.78.5`.
  - `IbtWer.dll`: 1,168,120 B, SHA-256 `9C78746F197949E6AF184FE0FE2617234A944F1A72699663FA8A944D92F59477`.
  - `APO_PROCS64.dll`: 59,640 B, SHA-256 `97FEF0E3AD94FC8C7497A1905C32936A93FFD308549932E60DE804C76CF43AFF`.
  - `kpe_apo.sys`: 133,880 B, SHA-256 `C9DD2DB9C3D776B77B95BBD1AC4FC74C98C8C9ABB47C8FCBE6E0D8C56BD02AC6`.
- SKR directory: 66 files = 32 `.bin`, 32 `.json`, `IbtWer.dll`, `trace-agent.exe`.
- Minor note to keep in mind for later: `VC_redist.x64.exe` (`a0`) is standard VC++ redist, intentionally left unextracted. Also verify 1:1 `*.bin` <-> `*.json` mapping during static audit.

## 2. Repo Audit Spot-Check (`@repo-auditor`, board #8) — PASS
- `work\repo` HEAD: `3325857e3912612acb6aaf807daf47a974d94ada` (`main`, 809 commits, 0 tags) — matches draft article commit hash.
- `git ls-files` count = 2,021; `repo_file_inventory.json` covers 2,021/2,021 (0 missing, 0 extra).
- Top-level counts confirmed: `ibot/tools` 922, `ibot/evidence` 901, `ibot/reference` 115 (115 across 11 `reference_domains`), `ibot/tests` 65 files / 266 `test_*` functions (AST verified).
- Bundled executables/DLLs/MSIs/CABs/bins/archives: 0.
- Verified `DISC-02` (5 missing evidence receipts confirmed absent), `DISC-04` (`OPTIMIZATION-PARITY.md` has 804 `## Reconstruction N` headings, missing 801 & 802), `DISC-05` (`docs/ARCHITECTURE.md:55` cites stale `src/ibotstuf/binary_anatomy.py`), and `apply_to_ibotstuf.py` absent.
- Verified `Inside-Intel-iBOT.md`: 22/22 `ibotstuf` links point solely to commit `3325857e3912612acb6aaf807daf47a974d94ada`.
- Action items tracked for final audit: `DISC-01`..`DISC-10` and `ART-029` (missing `iBOT-replay.py` / `iBOT-timings.csv`).

## 3. Static RE Independent Audit (`@static-re`, board #9) — PASS
- Provenance: `ibtpgo64.dll` directly loaded from `work\extracted\packages\KPEInstallerPackage\...`: size 36,988,664 B, SHA-256 `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`, `ImageBase=0x180000000`, 14 sections, EP `0x16ecda0`, `DllMain` (`0x569d0`: `mov eax, 1; ret`).
- PE `TimeDateStamp` & CodeView Debug Directory (`type=2`): both `0x6a54c69b` = `2026-07-13T11:06:03Z` (`2026-07-13T04:06:03-07:00` PDT) — confirms 15s diff vs `REVERSE-ENGINEERING.md` (`04:05:48`, no TZ).
- All 5 exports verified (`#1` `0x26a260`, `?findme` `0x202aa0`, `IbtInit` `0x1f6610`, `SetIbtConfig` `0x202ac0`, `SetIbtConfigProxy` `0x203a00`).
- Pass dispatcher `0x175ef0..0x1773ea`: 5,370 B, SHA-256 `a24ccd80c5bc2b5873175ad0911377a531f058910c17595e4b3773af8b1fe7c0`, 1,309 instructions (`push rbp` .. `int3`).
- `IBTMispredictOpt` gate (`0x85c620..0x85c6be`) independently disassembled:
  - `min_exec_count` global `0x222a208` initialized to `0x3e8` (1,000) at `0x23316b`.
  - `miss != UINT64_MAX` at `0x85c652`.
  - 32-bit wrapped `add eax, dword ptr [r8]` at `0x85c68a`.
  - `min_known_rate` global `0x2229f68` initialized to `5` at `0x23328b`, divided by `100.0` (`[0x1753f88] = 100.0`), `comisd xmm1, xmm2; ja 0x85c935` at `0x85c6a6..0x85c6aa` (so `total == 0` -> Inf/NaN passes!).
  - `min_known_misp_count` global `0x222a128` initialized to `0x2710` (10,000) at `0x2334cb`.
- `lower_predicate_formula` (`0x1161890`) & `X86MCPlusBuilder` vtable `0x1ba4d90` independently verified:
  - `vt+0x538` -> `0x3a1050`: `mov eax, 0x3d; ret` (`RSP`).
  - `vt+0x898` -> `0x3ab1d0` (`0x3ab213`): width=1 -> `mov eax, 0x27f` (`X86::ADD8mi`), called with `r9d = 0`, `[rsp+0x20] = 1`.
  - `vt+0x938` -> `0x39d4d0`: `mov eax, 4; ret` (`COND_E`).
  - `vt+0x8c0` -> `0x3ab910`: `mov dword ptr [rdx], 0x103e` (`X86::SETCCm`).
- Presets & config:
  - `FarCry6`: `0x89be0` is indeed preceding function epilogue (`cli` mid-insn..`pop..ret; int3*12`); real entry point is `0x89c00` (`564224`), `HotThreadThreshold = 0xc` (12) at `0x8a28e`.
  - `Cyberpunk2077`: `PinHotThreads = 0` at `0x8c98a`.
  - `register_compiled_numeric_ids`: `0xfffffd89` at `0x69434`, `0xfffffd8a` at `0x6944c`.
  - `SetIbtConfig` jump table `0x1ecea2c`: 103/103 entries land inside `[0x202ac0, 0x203a00)`.
  - `[0x1ed4feb]` = `b'geekbench_avx2.exe'`.
- 32/32 `BTF0` traces directly parsed and matched to `package-trace-response.json`: 25 unique modules, 3,689,417 branches (40B), 3,271,049 ranges (32B), 252,255,656 `.bin` B, 252,257,960 reply B, overhead 7,712 B (`bin=5,408 + 32*72=2,304`). `SOTTR.exe` (`efa210c4`): 95,571 / 90,292 / 6,712,344 / 6,712,416 (overhead 232 B). 4x `ffxiv_dx11.exe`, 0x `Cyberpunk2077.exe`, 1x `nvwgf2umx.dll`.
- 6B `jae`, 43B Intel sequence (9 insns), and 46B sequence (`0x121ad`, 10 insns) verified via Capstone.
- Clarification noted on `A-016`: `git ls-files ibot/reference` shows 115 `.py` files and 0 tracked `.pyc` files (the 111 `.pyc` files on disk are untracked local Python caches).
- `static_validation_results.json`: 19 items (`14 VERIFIED`, `5 PARTIAL/DIFF`).
