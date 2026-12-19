# `ibotstuf` Validation Matrix (Lane A: Static RE · Lane B: Runtime & Bench)

## 1. Repository Snapshot & Commit Check

- **Remote**: `https://github.com/MCShotty/ibotstuf`
- **Local clone**: `C:\Users\23j20\Downloads\iBOT Article\work\repo` (full git history, 809 commits)
- **Branch / Tags**: `main` (0 tags)
- **HEAD commit**: `3325857e3912612acb6aaf807daf47a974d94ada` (`2026-12-19 11:16:53 +0530`) — *Unify repository: restore Reconstructions 1-802 ibot/ tree with Reconstructions 803-806, docs, and packaging*
- **Draft article reference**: `3325857e3912612acb6aaf807daf47a974d94ada` — **Exact match with HEAD (`0` commits behind/ahead)**
- **Complete per-file SHA-256 inventory**: [`repo_file_inventory.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/audit/repo_file_inventory.json) (`2,021` files, `42,104,728` bytes)
- **Machine-readable matrix**: [`validation_matrix.json`](file:///C:/Users/23j20/Downloads/iBOT%20Article/work/audit/validation_matrix.json)

### Recent Commits
| Commit | Date | Message |
| --- | --- | --- |
| `3325857` | 2026-12-19 | Unify repository: restore Reconstructions 1-802 ibot/ tree with Reconstructions 803-806, docs, and packaging |
| `2c60a68` | 2026-12-15 | Reorganize repository into src/ibotstuf layout with docs, tools, tests, and patches |
| `d6bdb7f` | 2026-12-09 | Add Reconstructions 803-806: ibtpgo64.dll anatomy, SEH unwind, apo.config decoder, Mono miss writer, tests & docs |
| `b1a23b0` | 2026-12-08 | Match Intel miss-selected switch decisions on the shipped Mono profile |
| `f557bbf` | 2026-12-05 | Reproduce miss-based promotion, shared switch guards and table reads |

## 2. Complete Repository Structure & Bundled Binaries Check

**Bundled Intel or test executables/DLLs**: **NONE (0)** — no `.exe`, `.dll`, `.sys`, `.msi`, `.cab`, `.lib`, `.obj`, `.pdb`, `.so`, `.bin`, `.zip`, or `.7z` files exist in the checkout.
Only two binary documentation assets are committed:
- `docs/article/figures/ibot_benchmarks_chart.png` (`313,111` B, SHA-256 `6d2b0158fa5f4705d343a4728996072d7defbee005770ea6384f8256613a4a63`)
- `docs/article/intel-ibot-pgo-cyberpunk2077-geekbench.pdf` (`609,508` B, SHA-256 `92e1adee55ae9e6f40ecc7dfc71dc8d806367d49d7c3725c3d0f8586581ece04`)

### File Counts by Top-Level Path
| Path | Files |
| --- | ---: |
| `ibot/tools` | 922 |
| `ibot/evidence` | 901 |
| `ibot/reference` | 115 |
| `ibot/tests` | 65 |
| `docs/reference` | 4 |
| `ibot/docs` | 4 |
| `<root>` | 3 |
| `docs/article` | 3 |
| `docs/ARCHITECTURE.md` | 1 |
| `ibot/README.md` | 1 |
| `patches/README.md` | 1 |
| `patches/audit_package_mono_compiler_intake.patch` | 1 |

### File Counts by Extension
| Extension | Files |
| --- | ---: |
| `.py` | 1039 |
| `.json` | 837 |
| `.md` | 78 |
| `.s` | 39 |
| `.c` | 19 |
| `.cpp` | 2 |
| `.h` | 2 |
| `<noext>` | 1 |
| `.png` | 1 |
| `.pdf` | 1 |
| `.patch` | 1 |
| `.toml` | 1 |

### External Binary Hashes Referenced Across `ibot/evidence/`
- `ibtpgo64.dll` (`v1.0.10072.1125`, `36,988,664` B): `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1` (**809** JSON files)
- `ibtpgo64.dll` (earlier checkpoint-380 build, `36,277,824` B): `450c09e3a7268dd6ccffdb0afed69c36af42ad650daee8777e8adfca9182a454` (`retained-checkpoints.json` only)
- `trace-agent.exe` (`v1.9.78.5`, `4,155,480` B): `c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441` (**11** JSON files)
- `zlib1.dll` (external Debian `libz-mingw-w64 1.3.1+dfsg-2`): `c17c73cb781ed3b14f7a9b5b28bf59a7ff45af2b8f3f869bd40ef219c2f57688` (**27** JSON files)
- `mono-2.0-bdwgc.dll` (external Unity runtime): `9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed` (**26** JSON files)
- Other fixture/module hashes: `7b3e1c00...` (`xxhash`, 2 files), `f441c5b4...` (`ntstore-side-exit`, 1 file), `8876442b...` (`prefetch-pe`, 1 file), `21ea1fec...` (`static-fences-pe`, 1 file)

### Duplicate Docs & Special Notes
- `docs/reference/REVERSE-ENGINEERING.md` == `ibot/docs/REVERSE-ENGINEERING.md` (byte-identical, SHA-256 `20a42812a275...`)
- `docs/article/PGO-CYBERPUNK2077-GEEKBENCH6.md` == `ibot/docs/PGO-CYBERPUNK2077-GEEKBENCH6.md` (byte-identical, SHA-256 `51195a3a8a85...`)
- `ibot/docs/OPTIMIZATION-PARITY.md`: `20,532` lines, `804` `## Reconstruction N` headings (`1..806`, **missing `801` and `802`**)
- `ibot/evidence/historical-chapters/`: `65` `.md` chapters + `index.json`

## 3. Audit Discrepancies Discovered Inside `ibotstuf` (`DISC-01`..`DISC-10`)

| ID | Severity | Area | Finding |
| --- | --- | --- | --- |
| `DISC-01` | medium | `docs/reference/UPSTREAM-BUNDLE-MANIFEST.md` | 12 files match manifest SHA-256 only after CRLF->LF normalization; 3 files have genuine content mismatches even after LF normalization; 1 file is missing; 2 binary assets match exactly. |
| `DISC-02` | high | `ibot/evidence/intel-1.0.10072.1125/` | 5 evidence JSON receipts referenced in README.md / docs/reference/* are NOT committed in the repository. Missing: `ibtpgo-full-binary-anatomy.json`, `wine-translated-handler-unwind.json`, `cleanroom-translated-handler-unwind.json`, `ibtpgo-pdata-symbol-index.json`, `apo-config-policy-summary.json` |
| `DISC-03` | medium | `package-mono-miss-promotion.json` | Docs cite receipt SHA-256 af1391d62f05ae8376a105170764845b47aba1b8536da407f2b90feedd1b8558, while committed file SHA-256 is 0ea88bcda13779b3fb549ad2a2f41cedf02b4f878f1d67512f2d0b1740dab13e (CRLF) / c31eb6b9acb3b450830e026a414b512fae69cfb55be60914e9e55a0bdea6d65a (LF). Internal linked/unlinked digests match. |
| `DISC-04` | medium | `ibot/docs/OPTIMIZATION-PARITY.md & README.md` | OPTIMIZATION-PARITY.md jumps from Reconstruction 800 -> 'Rebuild order' -> Reconstruction 803..806; Reconstructions 801 and 802 headings are absent. README.md also labels commit d6bdb7f as 'Reconstructions 1-802' even though d6bdb7f's commit message is 'Add Reconstructions 803-806'. |
| `DISC-05` | low | `docs/ARCHITECTURE.md line 55` | References stale path 'src/ibotstuf/binary_anatomy.py' from commit 2c60a68; unified HEAD 3325857 places it at 'ibot/reference/binary_anatomy.py'. |
| `DISC-06` | low | `docs/reference/REVERSE-ENGINEERING.md` | Claims '256/256 unit tests passing'; AST scan of ibot/tests/*.py at HEAD 3325857 finds 65 test files containing 266 test_* methods (with test_translated_handler_unwind.py conditionally skipping 1 test if pefile is absent). |
| `DISC-07` | low | `ibot/evidence/retained-checkpoints.json vs intel-1.0.10072.1125` | retained-checkpoints.json pins an earlier ibtpgo64.dll (36,277,824 B, SHA-256 450c09e3...) from checkpoint 380; intel-1.0.10072.1125 evidence pins 36,988,664 B, SHA-256 a76bf4c8... (acquisition.json explicitly sets matches_checkpoint_380_sha256: false). |
| `DISC-08` | medium | `External test binaries absent` | Repo bundles zero executables/DLLs. Re-running zlib audits requires external Debian libz-mingw-w64 1.3.1+dfsg-2 zlib1.dll (c17c73cb...); Mono audits require external Unity mono-2.0-bdwgc.dll (9fa3acd4...); xxHash/test PE audits require external or rebuilt fixtures; many audits also require LLVM 19.1.7 mc encoder build or Wine 10 ntdll.dll. |
| `DISC-09` | low | `ibot/evidence/intel-1.0.10072.1125/acquisition.json` | Reports ibtpgo64.dll FileVersion = '1.0.10072.1125' vs FixedFileVersion = '1.1.0.0'; Inside-Intel-iBOT.md only cites '1.0.10072.1125'. Static RE should verify VS_VERSIONINFO strings and VS_FIXEDFILEINFO. |
| `DISC-10` | low | `docs/reference/REVERSE-ENGINEERING.md vs Inside-Intel-iBOT.md` | REVERSE-ENGINEERING.md describes 'July 2026 retail' build dated 2026-07-13 04:05:48, while Inside-Intel-iBOT.md mentions 'March 2026' Geekbench test and 'later DLL'. Static RE must confirm actual PE TimeDateStamp and Authenticode signing timestamp in PlatformPerformancePackageInstaller (1).exe. |

#### `UPSTREAM-BUNDLE-MANIFEST.md` Hash Diffs (`DISC-01`)
| Manifest Path | Repo Path | Status | Expected B | Actual B | LF B |
| --- | --- | --- | ---: | ---: | ---: |
| `ibot/reference/binary_anatomy.py` | `ibot/reference/binary_anatomy.py` | **LF_MATCH_ONLY** | 35410 | 36376 | 35410 |
| `ibot/reference/pdata_unwind_index.py` | `ibot/reference/pdata_unwind_index.py` | **LF_MATCH_ONLY** | 12158 | 12477 | 12158 |
| `ibot/reference/seh_handler_unwind.py` | `ibot/reference/seh_handler_unwind.py` | **LF_MATCH_ONLY** | 24912 | 25480 | 24912 |
| `ibot/tools/audit_ibtpgo_binary_anatomy.py` | `ibot/tools/audit_ibtpgo_binary_anatomy.py` | **LF_MATCH_ONLY** | 12728 | 13041 | 12728 |
| `ibot/tools/audit_package_mono_miss_writer.py` | `ibot/tools/audit_package_mono_miss_writer.py` | **LF_MATCH_ONLY** | 14999 | 15339 | 14999 |
| `ibot/tools/check_translated_handler_unwind.py` | `ibot/tools/check_translated_handler_unwind.py` | **LF_MATCH_ONLY** | 4811 | 4928 | 4811 |
| `ibot/tools/decode_apo_config.py` | `ibot/tools/decode_apo_config.py` | **LF_MATCH_ONLY** | 11423 | 11735 | 11423 |
| `ibot/tests/test_binary_anatomy.py` | `ibot/tests/test_binary_anatomy.py` | **MISMATCH** | 18373 | 18977 | 18555 |
| `ibot/tests/test_decode_apo_config.py` | `ibot/tests/test_decode_apo_config.py` | **LF_MATCH_ONLY** | 6235 | 6390 | 6235 |
| `ibot/tests/test_mono_miss_writer_and_pdata_index.py` | `ibot/tests/test_mono_miss_writer_and_pdata_index.py` | **LF_MATCH_ONLY** | 6620 | 6754 | 6620 |
| `ibot/tests/test_translated_handler_unwind.py` | `ibot/tests/test_translated_handler_unwind.py` | **MISMATCH** | 9184 | 9710 | 9479 |
| `ibot/docs/REVERSE-ENGINEERING.md` | `ibot/docs/REVERSE-ENGINEERING.md` | **LF_MATCH_ONLY** | 36028 | 36280 | 36028 |
| `ibot/docs/PGO-CYBERPUNK2077-GEEKBENCH6.md` | `ibot/docs/PGO-CYBERPUNK2077-GEEKBENCH6.md` | **MISMATCH** | 49952 | 51928 | 51641 |
| `patches/audit_package_mono_compiler_intake.patch` | `patches/audit_package_mono_compiler_intake.patch` | **LF_MATCH_ONLY** | 669 | 677 | 669 |
| `patches/OPTIMIZATION-PARITY-reconstructions-803-806.md` | `docs/reference/OPTIMIZATION-PARITY-reconstructions-803-806.md` | **LF_MATCH_ONLY** | 6158 | 6257 | 6158 |
| `apply_to_ibotstuf.py` | `—` | **MISSING** | 6,884 | — | — |

## 4. Lane A — Static Reverse-Engineering Validation (`@static-re`, 19 items)

| ID | Priority | Category | Claim & Expected Values | Source Refs |
| --- | --- | --- | --- | --- |
| `A-001` | critical | `installer_and_package` | Installer binary is PlatformPerformancePackageInstaller.exe v26.08.100.3, 103,793,648 B, SHA-256 33a77d76cde1923e153098cbe56d85504741c5430ec6449ae7dbd41be599b786, WiX Burn with ux.cab (0x1a0c00, 215,282 B, sha256 10212b7f...), attached.cab (0x1d8378, 101,847,544 B, sha256 1e10f2d3..., sha512 13f331ef...), KPEInstallerPackage.msi (member a7, 55,812,096 B, sha256 5a51948d..., sha512 f178b0fd...), KPE artifacts cabinet sha256 571eddeb... | `ibot/evidence/intel-1.0.10072.1125/acquisition.json`, `docs/ARCHITECTURE.md`, `docs/reference/REVERSE-ENGINEERING.md` |
| `A-002` | critical | `ippp_7_components` | 7 extracted IPPP runtime components match exact byte sizes, versions, and SHA-256 digests: ibtpgo64.dll (v1.0.10072.1125, fixed 1.1.0.0, 36,988,664 B, a76bf4c8...), kpe_apo.sys (133,880 B, c9dd2db9...), APO_PROCS64.dll (59,640 B, 97fef0e3...), apo.config (9.1.10011.2963, 25,735 B, 5775fc9e...), DptfPolicyApplicationOptimizer.dll (2,087,160 B, b023241f...), trace-agent.exe (v1.9.78.5, 4,155,480 B, c810ff30...), IbtWer.dll (v1.0.10072.1125, 1,168,120 B, 9c78746f...). | `docs/ARCHITECTURE.md`, `docs/reference/REVERSE-ENGINEERING.md` |
| `A-003` | critical | `pe_header_sections_imports` | ibtpgo64.dll PE metadata: ImageBase=0x180000000, build timestamp 2026-07-13 04:05:48, 14 PE sections (.text RVA 0x0001000 size 24,450,326; .rdata 0x1753000 10,516,108; .data 0x215b000 1,024,976; .pdata 0x2256000 1,097,568; .detourc 8,752; .detourd 24; .fptable 256; .retplne 200; .tls 81; _RDATA 5,120; data 240; text 233; .rsrc 1,192; .reloc 217,872), 270 IAT imports (KERNEL32:228, ADVAPI32:21, dbghelp:13, Cabinet:7 ordinals 30,31,33,35,40,43,45, VERSION:1), AddressOfEntryPoint=0x16ecda0, DllMain=0x569d0 ('mov eax, 1; ret'). | `docs/reference/REVERSE-ENGINEERING.md`, `ibot/reference/binary_anatomy.py` |
| `A-004` | high | `pdata_zones_and_dual_toolchain` | 91,464 .pdata RUNTIME_FUNCTION records (62,781 roots + 28,683 UNW_FLAG_CHAININFO fragments) partition .text (0x0001000..0x1753000) into 13 link-order zones with dual-toolchain split at 0x02089f0: Zones 1-5 (clang-cl) have 11,709 roots & 0 chained fragments; Zones 6-13 (MSVC PGO) have 51,072 roots & all 28,683 chained fragments. Note embedded strings: C:\skr\build\ninja-clang-release\..., LLVM 19.1.7, AngelFire, x86_64-pc-linux-gnu, Intel XED v2025.06.08. | `ibot/reference/binary_anatomy.py`, `ibot/reference/pdata_unwind_index.py`, `docs/ARCHITECTURE.md` |
| `A-005` | high | `rtti_vtables_and_exports` | 592 MSVC x64 RTTI TypeDescriptors (SHA-256 83ba8ab4...), 207 CompleteObjectLocators, 207 vtables (791 virtual slots, SHA-256 e3e90fb2...), including WinCompressor (vt=0x1ec2a28, slots 0x53800, 0x53870, 0x539e0, 0x53ae0), IpcClientChannel (vt=0x1bf7048), PerformanceController (vt=0x1ec2b20). 5 exports: Ord 1 (0x26a260), Ord 2 ?findme@@YAXPEBX@Z (0x202aa0, tag 4776c1f7003cf64f94aa606ed010ded2), Ord 3 IbtInit (0x1f6610-0x1f8806), Ord 4 SetIbtConfig (0x202ac0), Ord 5 SetIbtConfigProxy (0x203a00). | `docs/reference/REVERSE-ENGINEERING.md`, `ibot/reference/binary_anatomy.py`, `ibot/evidence/intel-1.0.10072.1125/config-exports.json` |
| `A-006` | high | `silicon_gating_and_apo_config` | kpe_apo_ext.inf binds PCI\VEN_8086&DEV_AD03 (Arrow Lake) and DEV_B01D (Panther Lake). apo.config (25,735 B, 5775fc9e...) contains 21 LZMA_ALONE JSON segments (decompressed via ipf_cmp.dll!IpfDecompress 0x11e0): non-Plus Arrow Lake IBTSupported=false; Arrow Lake Refresh Plus (Segs 03-05, including canceled Core Ultra 9 290K Plus fossil in Seg 05) IBTSupported=true (19 games, IBTDefaultEnabled=false); Panther Lake-H (Seg 09: 386H/356H, CPUIDs 0xC06C/0xC06D) IBTSupported=true (5 games). ibtpgo64.dll itself checks only CPUID(0)==GenuineIntel at 0x1fd8ae..0x1fd8dd (fail -> 0x1fd9c5) with zero SKU/290K strings. | `docs/ARCHITECTURE.md`, `docs/reference/REVERSE-ENGINEERING.md`, `ibot/tools/decode_apo_config.py` |
| `A-007` | high | `set_ibt_config_and_retail_lockout` | SetIbtConfig (0x202ac0) has 103-case switch jump table (0x1ecea2c), including ProfileFile (0x0d), DoVect (0x21), StaticBT (0x5b). register_compiled_numeric_ids (0x69426..0x69987) exposes ONLY 2 external numeric IDs: 0xFFFFFD89 (-631) = Settings::PinnedThreadAffinity (setter 0x83850, idx 79) and 0xFFFFFD8A (-630) = Settings::TargetImageList (setter 0x85690, idx 26). Geekbench_avx2.exe absent from 57-stem preset whitelist (appears only in 4 diagnostic log strings). | `ibot/evidence/intel-1.0.10072.1125/config-exports.json`, `docs/reference/REVERSE-ENGINEERING.md` |
| `A-008` | critical | `application_presets_57_stems` | 57 executable stem presets initialized at 0x1fc4f0..0x1fcf52 (2082096..2084754), 22 rows with callback, 15 distinct callbacks (0x87870..0x8e570), 23 heap-backed names. Cyberpunk2077 (callback 0x8c7e0 / 575456) sets PinHotThreads 1->0. FarCry6 (0x89be0 / 564224) raises HotThreadThreshold 6->12, adds FC_m64d3d12.dll. TargetImageList defaults to ['nvwgf2umx.dll']. NONE of the 15 callbacks or 120 tested paths changes DoVect/DoDeVector/DoReVectorizer (DoVect starts at 0). Geekbench absent from 57 stems. | `ibot/evidence/intel-1.0.10072.1125/application-presets.json`, `ibot/evidence/intel-1.0.10072.1125/compiler-application-presets.json`, `ibot/reference/application_presets.py` |
| `A-009` | critical | `trace_catalog_and_responses_32_profiles` | KPEInstallerPackage.msi tables (!File ee720034..., !_StringPool 60a27846..., !_StringData 10d80c5b...) + trace-agent.exe contain 32 bundled BTF0 trace profiles across 25 unique filenames (3,689,417 40-byte branch rows + 3,271,049 32-byte range rows = 252,257,960 reply bytes). Includes 4x ffxiv_dx11.exe (2c38ac59, 38e88e5b, a995de62, ecbf7617), 1x SOTTR.exe (efa210c4, 95,571 branches, 90,292 ranges, 6,712,416 B; records=6,712,184 B, overhead=232 B), 1x nvwgf2umx.dll (14427261), 0x Cyberpunk2077.exe, 1x mono-2.0-bdwgc.dll (6ca524df). | `ibot/evidence/intel-1.0.10072.1125/package-trace-catalog.json`, `ibot/evidence/intel-1.0.10072.1125/package-trace-response.json`, `ibot/reference/profile_records.py` |
| `A-010` | high | `skr_ipc_and_bt_protocol_schemas` | \\.\pipe\bt_ipc security checks SECURITY_LOCAL_SYSTEM_RID (0x33c0b) or DOMAIN_ALIAS_RID_ADMINS (0x33efe) via GetSecurityInfo (0x23ffd) & sid_utils.cpp (0x33a44). 16-byte <BBHIQ BtMessageHeader validated at 0x34000 (major in {0,1}, type in 1..8 per table at 0x1bf6fa8). 5 FlatBuffers codecs: GTQ0 (0x20a20/0x21ab0), GTR0 (0x210b0 / 0x5c00->0x5ef0->0x6340), UCQ0 (0x21510), UCR0 (0x21650 default status=3), GBQ0 (0x21780). Nested BTF0 uses BRANCH=<2I4Q (40 B) and RANGE=<2I3Q (32 B). trace-agent.exe endpoints include https://traces.optimize.intel.com/v1 and response builder RVAs 0xa3e70/0xa4110/0xa71b0. | `ibot/reference/binary_anatomy.py`, `ibot/reference/profile_records.py`, `ibot/evidence/intel-1.0.10072.1125/package-trace-response.json` |
| `A-011` | high | `aglf_cache_and_wincompressor` | PersistentStorage (0xb9018..0xbd260) stores %LOCALAPPDATA%\ibt\<stem>[_admin].{fd,bt,btmc,omc}. AGLF v4.0 magic 'AGLF\x04\0\0\0' + 8 zero bytes, header <3Q8s16sQH6x, 3 aligned extension blobs terminated by u64(0), then WinCompressor <2I [compressed_size, uncompressed_size] via Cabinet.dll ordinals (30,31,33,35,40,43,45). Header eligibility requires version==(4,0), identity_type in (1,2), 0 < header_flags <= 0xff. IbtWer.dll OutOfProcessExceptionEventCallback (0x67e40) marks faulting .bt '::crashed'. | `ibot/reference/translation_cache.py`, `ibot/reference/translation_metadata.py`, `ibot/reference/binary_anatomy.py` |
| `A-012` | critical | `pass_dispatcher_23_sites` | 23-site optimization pass dispatcher (0x175ef0..0x1773ea / 1531632..1537002, 1,309 instructions, sha256 a24ccd80...) calls 13 default-enabled pass invocations (NormalizeCFG twice) + 9 default-off (AngelFireMAPAdder/ReorderData share DoReorderData; AngelFireSerialize auto-on for StaticBT) + 1 debug (IBTDebugDumpPass). AngelFireVect run_rva=0x346f40 (3436352), option_slot=400 (DoVect=0). IBTMispredictOpt run_rva=0x369720 (3577632), option_slot=384 (DoMispredictOpt=1). AngelFireMAPAdder & ReorderData share option_slot=608. | `ibot/evidence/intel-1.0.10072.1125/pass-sequence.json`, `ibot/reference/pass_dispatch.py`, `docs/ARCHITECTURE.md` |
| `A-013` | critical | `mispredict_algorithm_and_thresholds` | IBTMispredictOpt (.?AVIBTMispredictOpt@mispopt@bolt@llvm@@, vt=0x1ec7de8) CLI defaults (verified at 0x212310..0x212759 & 0x232e70..0x233640): min_exec_count=1000, min_known_rate=5%, min_known_misp_count=10000, max_instr_count=10, max_region_block_count=2, stack_inst_count_threshold=5, func_threshold=0, exec_regions_range_start=0, dry_run=0. Gate at 0x85c620 checks conditional, 2 successors, exec_count>=1000, miss!=U64_MAX && miss>=10000, total=(edge0+edge1)&0xFFFFFFFF, total==0 || float(miss)/float(total) >= 0.05 (rate scale 100.0 at 0x1753f88, comisd at 0x85c6a6). 9 conversion stages: LegalityCheck..MoveStackPointer. Flag inversion lowers 'not(jcc)' as ADD8mi [slot], 0 + SETCCm [dst], 4 (SETE) -> causes redundant setb; add 0; sete pattern! | `ibot/reference/mispredict.py`, `ibot/tools/audit_intel_mispredict_admission.py`, `ibot/tools/audit_intel_mispredict_stages.py` |
| `A-014` | medium | `performance_controller_and_pci_scan` | PerformanceController (0x10b823, vt=0x1ec2b20) samples every 5s (>=1% idle, pauses after 5 inactive windows), pins up to 4 hot threads (>=6% CPU default, >=12% FarCry6) via mt19937(5489). PCI enum (0x10a3ce) scans SYSTEM\CurrentControlSet\Enum\PCI for VEN_10DE to auto-include nvwgf2umx.dll. Also verify kpe_apo.sys (\BaseNamedObjects\APOParameters, 0x268-byte records), APO_PROCS64.dll (HookMask), DptfPolicyApplicationOptimizer.dll (16 prefetcher regs + RDT L3 CAT). | `docs/ARCHITECTURE.md`, `docs/reference/REVERSE-ENGINEERING.md`, `ibot/reference/hot_thread_affinity.py` |
| `A-015` | high | `eh_gswriter_relocator_staticbt` | GSWriter (0x11f180 / 0x11d7e0) emits FF 25 [rip+disp] + 8B ptr (live) or E9 <rel32> 90 (StaticBT) for untranslated SEH handlers, elides stub for co-translated handlers, and 0xdc456 emits 5B E9 thunk at source handler. Chained cold UNWIND_INFO header byte = 0x21. TranslationImageMetadata ctor (0xd98d0, called from 0xa3e91) initializes meta+0x58==0. Whole-module writer (0x14f410) -> apply_runtime_relocations (0xe1ba0) accepts layout relocation kinds {1,3,4,5,6} (rejects kind=0 absolute 64-bit switch tables in both live 0xc3947->0xc3ed9 and StaticBT 0xc370a->fixups_rejected). Thunk overlap filter at 0x183ee7 rejects <5B or interior branch targets [entry+1..entry+4]. StaticBT (0xdad40..0xde23f) writes .modified.exe/.modified.dll. | `ibot/reference/seh_handler_unwind.py`, `ibot/reference/pdata_unwind_index.py`, `docs/reference/OPTIMIZATION-PARITY-reconstructions-803-806.md` |
| `A-016` | medium | `reference_models_inventory` | 115 clean-room Python reference modules across 11 domains (115 total files) implementing binary anatomy, IPC/profiles/presets/cache, XED/LLVM decoding, CFG/relocation, inliner, ICP/switch promotion, mispredict opt, layout/split/order, SEH/unwind, microarch passes (prefetch/ntstore/cmpxchg/serialize/false-dep), and AngelFireVect (35 modules). Also check 65 historical chapters in ibot/evidence/historical-chapters/ (plus index.json) and retained-checkpoints.json (earlier 36,277,824 B ibtpgo64.dll). | `ibot/reference/`, `ibot/evidence/historical-chapters/`, `ibot/evidence/retained-checkpoints.json` |
| `A-017` | high | `doc_integrity_and_discrepancies` | Verify all 10 discovered repository discrepancies (DISC-01..DISC-10), especially: missing 5 receipts (ibtpgo-full-binary-anatomy.json, wine-translated-handler-unwind.json, cleanroom-translated-handler-unwind.json, ibtpgo-pdata-symbol-index.json, apo-config-policy-summary.json), package-mono-miss-promotion.json SHA mismatch (0ea88bcd vs af1391d6), UPSTREAM-BUNDLE-MANIFEST.md 3 content mismatches + 1 missing file, OPTIMIZATION-PARITY.md missing 801/802, ARCHITECTURE.md stale src/ibotstuf path, and FileVersion 1.0.10072.1125 vs FixedFileVersion 1.1.0.0. | `docs/reference/UPSTREAM-BUNDLE-MANIFEST.md`, `docs/ARCHITECTURE.md`, `docs/reference/REVERSE-ENGINEERING.md` |
| `A-018` | critical | `zlib_43byte_and_46byte_codegen_static` | In zlib-branch-rate.json (Debian libz-mingw-w64 1.3.1+dfsg-2 zlib1.dll sha256 c17c73cb..., branch RVA 0x2a0d / 10765, target 0x2a13 / 10771, func [10640,11186]): at 11,910 misses (4.99983% of 238,208 edges) output keeps branch as 6-byte jae (0f831d000000, 32 blocks, image 43,804 B); at 11,911 misses (5.00025% of 238,208 edges) output replaces with 43-byte sequence 488d6424f00f9244240980442409000f944424084c89042441c1e802807c2408014c0f450424488d642410 (lea/setb/add/sete/mov/shr/cmp/cmovne/lea, 31 blocks, image 43,820 B). Separate site zlib-branch-conversion.json (RVA 0x121ad, 10,000 misses) emits 46-byte sequence (lea/setge/add/sete/mov/add/cmp/cmove/cmovne/lea). | `ibot/evidence/intel-1.0.10072.1125/zlib-branch-rate.json`, `ibot/evidence/intel-1.0.10072.1125/zlib-branch-conversion.json`, `ibot/reference/mispredict.py` |
| `A-019` | low | `patch_and_mono_intake` | patches/audit_package_mono_compiler_intake.patch is already applied at lines 425-427 of ibot/tools/audit_package_mono_compiler_intake.py (ignoring skipdata_keys: independent_instruction_starts, intel_only, independent_only while asserting 8 core XED scan keys match). | `patches/README.md`, `patches/audit_package_mono_compiler_intake.patch`, `ibot/tools/audit_package_mono_compiler_intake.py` |

### Lane A Detail: 13 Contiguous `.text` Link-Order Zones (`binary_anatomy.py`)
| # | Zone | Start RVA | End RVA |
| ---: | --- | --- | --- |
| 1 | `skr_ipc_and_bt_messages` | `0x0001000` | `0x00537F0` |
| 2 | `ibtpgo_core_config_and_cache` | `0x00537F0` | `0x009FD40` |
| 3 | `ibtpgo_translator_sdk_staticbt` | `0x009FD40` | `0x00E8230` |
| 4 | `ibtpgo_eh_engine_and_writers` | `0x00E8230` | `0x01730C0` |
| 5 | `ibtpgo_dispatch_fd_xed_exports` | `0x01730C0` | `0x02089F0` |
| 6 | `crt_xcu_static_initializers` | `0x02089F0` | `0x026A130` |
| 7 | `apc_detours_and_dbghelp` | `0x026A130` | `0x0275000` |
| 8 | `llvm_bolt_and_angelfire_passes` | `0x0275000` | `0x03B4000` |
| 9 | `msvc_cxx_eh_and_rtti_runtime` | `0x03B4000` | `0x03BE000` |
| 10 | `llvm19_mc_and_target_core` | `0x03BE000` | `0x0820000` |
| 11 | `angelfire_ir_vect_misp_helpers` | `0x0820000` | `0x0879000` |
| 12 | `llvm19_codegen_and_analysis` | `0x0879000` | `0x16ECC00` |
| 13 | `ucrt_vcruntime_and_iat_thunks` | `0x16ECC00` | `0x1753000` |

### Lane A Detail: All 23 Pass Dispatcher Sites (`pass-sequence.json` / `pass_dispatch.py`)
| Call Site | Pass Name | Run RVA | VTable RVA | Option Slot | Bytes | Default |
| --- | --- | --- | --- | ---: | ---: | --- |
| `0x17632b` | `IBTDebugDumpPass` | `0x3333e0` | `0x1ec7898` | 408 | 4 | OFF/Cond |
| `0x1763a4` | `RemoveNops` | `0x331560` | `0x1ec7968` | 512 | 4 | ON |
| `0x17641e` | `AngelFireRemovePrefetch` | `0x336cb0` | `0x1ec79f8` | 624 | 4 | OFF/Cond |
| `0x1764b5` | `AngelFireNtStoreOptimizer` | `0x3378b0` | `0x1ec7a88` | 560 | 4 | OFF/Cond |
| `0x17659a` | `AngelFireVect` | `0x346f40` | `0x1ec7b18` | 400 | 4 | OFF/Cond |
| `0x176611` | `NormalizeCFG` | `0x330050` | `0x1ec7ba8` | 504 | 4 | ON |
| `0x176683` | `IBTPeekCmpxchg` | `0x34d0b0` | `0x1ec7c38` | 424 | 4 | OFF/Cond |
| `0x176868` | `IndirectCallPromotion` | `0x359b60` | `0x1ec7cc8` | 376 | 4 | ON |
| `0x1768d8` | `AngelFireInliner` | `0x3657c0` | `0x1ec7d58` | 392 | 4 | ON |
| `0x17694a` | `IBTMispredictOpt` | `0x369720` | `0x1ec7de8` | 384 | 4 | ON |
| `0x1769bc` | `ReorderBasicBlocks` | `0x3307c0` | `0x1ec7e78` | 352 | 4 | ON |
| `0x176a2e` | `AngelFireFalseDepBreaker` | `0x36a890` | `0x1ec7f08` | 416 | 4 | ON |
| `0x176aab` | `SplitFunctions` | `0x37b730` | `0x1ec7f98` | 360 | 4 | ON |
| `0x176da8` | `ReorderFunctions` | `0x3824b0` | `0x1ec8028` | 368 | 4 | ON |
| `0x176e19` | `FixupBranches` | `0x331480` | `0x1ec80b8` | — | — | ON |
| `0x176e83` | `NormalizeCFG` | `0x330050` | `0x1ec7ba8` | 504 | 4 | ON |
| `0x176f00` | `AngelFireMAPAdder` | `0x388b80` | `0x1ec8148` | 608 | 4 | OFF/Cond |
| `0x17705a` | `ReorderData` | `0x38c130` | `0x1ec81d8` | 608 | 4 | OFF/Cond |
| `0x177117` | `AngelFireDeVector` | `0x3929b0` | `0x1ec8268` | 552 | 4 | OFF/Cond |
| `0x177194` | `AngelFireReVectorizer` | `0x395400` | `0x1ec82f8` | 632 | 4 | OFF/Cond |
| `0x17720d` | `AngelFireTPause` | `0x3975c0` | `0x1ec8388` | 520 | 4 | ON |
| `0x177286` | `AngelFireSerialize` | `0x397930` | `0x1ec8418` | 864 | 1 | OFF/Cond |
| `0x17731e` | `AlignerPass` | `0x398790` | `0x1ec84a8` | 528 | 4 | ON |

### Lane A Detail: All 32 Bundled Trace Profiles (`package-trace-catalog.json` + `package-trace-response.json`)
| # | Module | Identity Prefix | 40B Branches | 32B Ranges | Reply Bytes |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | `UnityPlayer.dll` | `SHA512_File_0d14` | 74,446 | 70,394 | 5,230,744 |
| 2 | `UnityPlayer_LVB.dll` | `SHA512_File_c0d0` | 61,858 | 63,694 | 4,512,824 |
| 3 | `Spider-Man.exe` | `rsds_050edc7e-34` | 119,820 | 108,375 | 8,261,032 |
| 4 | `UnityPlayer.dll` | `rsds_0eed5c10-66` | 46,201 | 43,154 | 3,229,200 |
| 5 | `MetroExodus.exe` | `rsds_13eef054-b9` | 62,408 | 58,156 | 4,357,544 |
| 6 | `nvwgf2umx.dll` | `rsds_14427261-f6` | 67,889 | 65,548 | 4,813,328 |
| 7 | `FC_m64d3d12.dll` | `rsds_15aaaa95-55` | 250,287 | 204,750 | 16,563,712 |
| 8 | `GameAssembly.dll` | `rsds_17e2e5b4-c5` | 57,489 | 48,067 | 3,837,944 |
| 9 | `tlou-ii.exe` | `rsds_1ac8b2fe-0b` | 190,170 | 160,241 | 12,734,744 |
| 10 | `ffxiv_dx11.exe` | `rsds_2c38ac59-19` | 77,108 | 71,511 | 5,372,904 |
| 11 | `WHGame.dll` | `rsds_300825fe-3f` | 242,737 | 206,038 | 16,302,928 |
| 12 | `Remnant2-Win64-Shipping.exe` | `rsds_35d34730-b7` | 153,482 | 138,802 | 10,581,192 |
| 13 | `ffxiv_dx11.exe` | `rsds_38e88e5b-b7` | 62,312 | 59,193 | 4,386,888 |
| 14 | `Returnal-Engine-Win64-Shipping.dll` | `rsds_3c339fcf-bd` | 27,863 | 33,817 | 2,196,920 |
| 15 | `UnityPlayer.dll` | `rsds_59e4cb50-21` | 39,964 | 37,485 | 2,798,312 |
| 16 | `HogwartsLegacy.exe` | `rsds_5e907f04-bc` | 227,872 | 200,756 | 15,539,312 |
| 17 | `ACMirage.exe` | `rsds_5f61a3a1-f5` | 302,722 | 251,904 | 20,170,040 |
| 18 | `mono-2.0-bdwgc.dll` | `rsds_6ca524df-d3` | 17,135 | 15,910 | 1,194,760 |
| 19 | `TheCallistoProtocol-Win64-Shipping.exe` | `rsds_84db6758-d0` | 123,725 | 111,000 | 8,501,256 |
| 20 | `OblivionRemastered-Win64-Shipping.exe` | `rsds_85288180-9f` | 118,207 | 102,903 | 8,021,432 |
| 21 | `MetroExodus.exe` | `rsds_897c60ac-6c` | 62,017 | 57,804 | 4,330,640 |
| 22 | `Wonderlands.exe` | `rsds_a2c6e341-29` | 145,731 | 131,453 | 10,035,968 |
| 23 | `ffxiv_dx11.exe` | `rsds_a995de62-74` | 66,536 | 61,557 | 4,631,496 |
| 24 | `Borderlands3.exe` | `rsds_b0385946-e0` | 153,449 | 136,644 | 10,510,808 |
| 25 | `Returnal-Renderer-Win64-Shipping.dll` | `rsds_cabd3fa6-4e` | 17,572 | 20,484 | 1,358,624 |
| 26 | `Warframe.x64.exe` | `rsds_dfdefe2e-bd` | 88,626 | 72,283 | 5,858,336 |
| 27 | `LittleNightmaresIII.exe` | `rsds_e1a7d0d5-c6` | 122,094 | 113,529 | 8,516,928 |
| 28 | `HITMAN3.exe` | `rsds_e5511a07-7a` | 90,111 | 87,210 | 6,395,392 |
| 29 | `Homeworld3.exe` | `rsds_e6709b9e-14` | 150,857 | 131,527 | 10,243,376 |
| 30 | `ffxiv_dx11.exe` | `rsds_ecbf7617-1a` | 77,490 | 71,021 | 5,372,504 |
| 31 | `SOTTR.exe` | `rsds_efa210c4-5b` | 95,571 | 90,292 | 6,712,416 |
| 32 | `ACMirage.exe` | `rsds_f40641ba-72` | 295,668 | 245,547 | 19,684,456 |
| **Sum** | **25 unique filenames** | **32 profiles** | **3,689,417** | **3,271,049** | **252,257,960** |

## 5. Lane B — Runtime, Audit Replay & Microbenchmark Validation (`@runtime-bench`, 9 items)

| ID | Priority | Category | Scope & Expected Results | Key Refs |
| --- | --- | --- | --- | --- |
| `B-001` | critical | `unit_test_suite` | Full clean-room unittest suite: ibot/tests/ has 65 test files and 266 test_* methods (docs claim 256/256 passing in 0.058s). Note test_translated_handler_unwind.py conditionally skips validate_wine_unwind_receipt if pefile is missing. — **Expected**: Report exact discovered, passed, failed, skipped counts (both without and with pefile installed if applicable). | `ibot/tests/`, `README.md`, `docs/reference/REVERSE-ENGINEERING.md` |
| `B-002` | critical | `reconstruction_803_806_cli_tools` | Run Reconstruction 803-806 CLI tools against extracted IPPP v26.08.100.3 binaries (ibtpgo64.dll, apo.config) to regenerate and compare missing evidence receipts. — **Expected**: Verify 57/57 Unicorn tests at 0x34000, DllMain(0x569d0)==1, CPUID GenuineIntel check, 21 LZMA_ALONE segments (incl. canceled 290K Plus), 91,464 .pdata records, 592 RTTI TypeDescriptors, 207 vtables, and 20-register SEH matrix. | `ibot/tools/audit_ibtpgo_binary_anatomy.py`, `ibot/tools/decode_apo_config.py`, `ibot/tools/check_translated_handler_unwind.py` |
| `B-003` | critical | `core_dispatch_presets_config_audits` | Re-run Unicorn/Capstone/pefile audits against extracted ibtpgo64.dll & trace-agent.exe for pass sequence (78 cases, 1,629 invocations), config exports (49 cases, 2 numeric IDs), application presets (57 stems, 120 paths, 0 DoVect writes), trace catalog (32 profiles, 2,100 bindings), and trace responses (32 profiles, 252,257,960 B). — **Expected**: Exact match against committed pass-sequence.json, config-exports.json, application-presets.json, compiler-application-presets.json, package-trace-catalog.json, package-trace-response.json. | `ibot/tools/audit_intel_pass_dispatch.py`, `ibot/tools/audit_intel_config_exports.py`, `ibot/tools/audit_intel_application_presets.py` |
| `B-004` | critical | `zlib_unicorn_compilation_and_thresholds` | All 25 zlib tools & 25 zlib evidence JSONs (incl. zlib_workload.py, audit_intel_zlib_compilation.py, audit_intel_zlib_alignment_retention.py, audit_intel_zlib_branch_conversion.py, audit_intel_zlib_branch_rate.py, audit_intel_zlib_all_measured_branches.py, audit_intel_zlib_vectorizer.py). Requires external Windows zlib1.dll (Debian libz-mingw-w64 1.3.1+dfsg-2, sha256 c17c73cb...) and LLVM 19.1.7 MC encoder (encode_llvm19_x86.cpp). — **Expected**: Verify 12 compressed stream SHA-256s, 1,861 calls (1,694 skip / 167 execute, outcome_sequence_sha256=9e1d7f20...), 11,910 (jae, 32 blocks, 43,804 B) vs 11,911 (43-byte sequence, 31 blocks, 43,820 B), 292 regions -> 26 entered 9 stages -> 18 rewritten. Also test availability/feasibility of obtaining exact Debian zlib1.dll 1.3.1+dfsg-2 and building LLVM 19.1.7 encoder. | `audit_intel_zlib_alignment_retention.py`, `audit_intel_zlib_all_measured_branches.py`, `audit_intel_zlib_branch_conversion.py` |
| `B-005` | critical | `zlib_independent_c_build_and_12_stream_check` | Independently compile zlib 1.3.1 (GCC/MSVC/Clang with -O2 -mno-red-zone, reserving R10) in 4 variants (Branch 6B jae, Intel 43B, SETAE 33B, BMI2 SHRX 15B) + instrumented build logging every longest_match comparison decision and chain-decrement count. Verify exact 1,861 decisions match outcome_sequence_sha256 (9e1d7f20...), per-input/level table (Text 0/27,0/27,1/28; HighEntropy 0/261 x3; Mixed 0/264,88/320,78/412), decrement stats (1,468/1,861 never ran; lvl6 82/88 zero, max 8; lvl9 77/78 ran, max 97), and 33rd-candidate repro (30x BCD? 183B->48B vs 48B; 31x BCD? 187B->49B vs 48B). — **Expected**: Verify 524,288 register-check combinations (u16, ~u16, u16<<16, (u16<<48)|0x80000003, CF=0/1), all 12 stream SHA-256s, exact decision counts, and 33rd candidate compressed sizes. | `Inside-Intel-iBOT.md`, `ibot/tools/zlib_workload.py`, `ibot/evidence/intel-1.0.10072.1125/zlib-branch-rate.json` |
| `B-006` | critical | `core0_pcore_microbenchmarks_and_zlib_timing` | Re-run the article's microbenchmarks on physical Windows host pinned to Core 0 (P-Core) with real hardware branch-prediction/PMU insight if available (article ran on Xeon Platinum 8573C Linux VM without branch miss counters): (1) Independent loop (32 copies = 59,552 entries, 5,344 shifts): zlib, Shuffled, Random bit across Branch/Intel 43B/SETAE 33B/BMI2 15B; (2) Requested-shift rate sweep 0%,2%,4%,5%,6%,7%,8%,10%,12%,15%,20%; (3) Dependent R8 pointer-chase loop vs R9=0 control (16-byte record XOR offset); (4) Full zlib compress2() benchmark on 6,120-byte mixed input at levels 6 and 9 (144 batches x 192 calls, 24 orderings x 2 x 3 sessions). — **Expected**: Record exact hardware CPU model, pinning method, frequency/power notes, median + IQR timings, round wins, and compare directly against article's Xeon Platinum 8573C VM numbers. | `Inside-Intel-iBOT.md` |
| `B-007` | medium | `all_remaining_tool_suites_922_files` | Catalog of all 15 tool domains (922 total files in ibot/tools/): 752 import pefile, 697 import unicorn, 242 import capstone, 117 use subprocess, 164 use llvm19_mc (encode_llvm19_x86.cpp / cdsort_llvm19_bridge.cpp), 11 mention wine. Includes 56 fixtures (.S/.c), 7 C/C++ helpers (check_linked_scoring_pair.c, check_memory_dispatch.c, check_packaged_distance.c, check_packaged_memory.c, xed_section_lengths.c, encode_llvm19_x86.cpp, cdsort_llvm19_bridge.cpp). — **Expected**: Verify environment dependencies (pefile/capstone/unicorn/LLVM 19.1.7/gcc/clang/wine) and execute representative audits across key domains (at minimum: Reconstructions 803-806, pass dispatch, presets, config exports, trace catalog/response, mispredict, zlib, plus Mono if available). | `ibot/tools/` |
| `B-008` | medium | `mono_and_wine_seh_verification` | Reconstruction 804 Wine 10 RtlVirtualUnwind receipt (96 dispatches, 2,124 checks, 20 regs, 0 diffs) and Reconstruction 805 Mono whole-module writer (601 funcs, 47,353 blocks, 331,067 MCInsts, 1,503,640 B, unlinked 7be3dc9d..., linked 453c1e1f... @ 0x140000000 & e16ef3f8... @ 0x7f0000000000). On native Windows, optionally probe real ntdll.dll RtlVirtualUnwind on the clean-room synthetic SEH matrix from seh_handler_unwind.py / check_translated_handler_unwind.py! — **Expected**: Document whether Mono DLL / XED kit / Wine are present; run native Windows RtlVirtualUnwind check if feasible without mutating OS. | `ibot/tools/audit_package_mono_miss_writer.py`, `ibot/tools/check_translated_handler_unwind.py`, `ibot/evidence/intel-1.0.10072.1125/package-mono-miss-promotion.json` |
| `B-009` | high | `live_ibot_execution_feasibility` | Check whether ibtpgo64.dll can be executed directly/emulated in Unicorn or safely invoked via test harness on Windows without installing kpe_apo.sys (note README warns against live OS install without coordinator approval). — **Expected**: Safe Unicorn emulation verified on extracted ibtpgo64.dll (0x34000, 0x569d0, 0x1fd8ae, 0x175ef0..0x18ac01, etc.). Do NOT install kpe_apo.sys. | `ibot/tools/audit_ibtpgo_binary_anatomy.py`, `ibot/tools/audit_package_mono_pipeline.py`, `ibot/reference/binary_anatomy.py` |

### Lane B Detail: `ibot/reference/`, `ibot/tools/`, and `ibot/evidence/` Domain Breakdown
| Domain | `ibot/reference/` (115) | `ibot/tools/` (922) | `ibot/evidence/` JSONs (834) |
| --- | ---: | ---: | ---: |
| Vectorizer / DeVect / ReVect | 35 | 192 | 181 |
| Layout / Split / Order / Align | 14 | 116 | 113 |
| ICP / Switch Promotion | 8 | 68 | 49 |
| Microarch passes (Prefetch/NT/CAS/Serialize/FalseDep) | 11 | 50 | 49 |
| Package & Mono audits | — | 57 | 49 |
| Inliner | 4 | 29 | 29 |
| Mispredict opt | 3 | 28 | 28 |
| SEH / EH / Unwind | 5 | 26 | 25 |
| zlib | — | 25 | 25 |
| Runtime / Config / Presets / Cache / Affinity | 13 | 20 | 21 |
| Reconstructions 803–806 & Host/Wine checks | 3 | 12 | 26 |
| Core / Fixtures / C&C++ helpers / Other Intel audits | 19 | 299 | 239 |

### Lane B Detail: All 25 zlib Audit Tools & 25 zlib Evidence JSONs
- **Tools (`ibot/tools/`)**: `audit_intel_zlib_alignment_retention.py`, `audit_intel_zlib_all_measured_branches.py`, `audit_intel_zlib_branch_conversion.py`, `audit_intel_zlib_branch_rate.py`, `audit_intel_zlib_cached_translation.py`, `audit_intel_zlib_cloned_increment.py`, `audit_intel_zlib_combined_regions.py`, `audit_intel_zlib_compilation.py`, `audit_intel_zlib_exit_branches.py`, `audit_intel_zlib_inline_policy.py`, `audit_intel_zlib_inlining.py`, `audit_intel_zlib_instruction_regions.py`, `audit_intel_zlib_late_vectors.py`, `audit_intel_zlib_measured_liveness.py`, `audit_intel_zlib_memory_conversion.py`, `audit_intel_zlib_nested_limits.py`, `audit_intel_zlib_pe_pipeline.py`, `audit_intel_zlib_pipeline.py`, `audit_intel_zlib_region_liveness.py`, `audit_intel_zlib_spill_conversion.py`, `audit_intel_zlib_splitting.py`, `audit_intel_zlib_symbolic_writer.py`, `audit_intel_zlib_taken_region.py`, `audit_intel_zlib_vectorizer.py`, `zlib_workload.py`
- **Evidence (`ibot/evidence/intel-1.0.10072.1125/`)**: `zlib-alignment-retention.json`, `zlib-all-measured-branches-zero.json`, `zlib-all-measured-branches.json`, `zlib-branch-conversion.json`, `zlib-branch-rate.json`, `zlib-cached-translation.json`, `zlib-cloned-increment.json`, `zlib-combined-regions.json`, `zlib-compilation.json`, `zlib-dispatch-image.json`, `zlib-exit-branches.json`, `zlib-inline-policy.json`, `zlib-inlining.json`, `zlib-instruction-regions.json`, `zlib-late-vector-passes.json`, `zlib-measured-liveness.json`, `zlib-memory-conversion.json`, `zlib-nested-limits.json`, `zlib-pe-dispatch-image.json`, `zlib-region-liveness.json`, `zlib-spill-conversion.json`, `zlib-splitting.json`, `zlib-symbolic-writer.json`, `zlib-taken-region.json`, `zlib-vectorizer.json`
- **Unit tests (`ibot/tests/`)**: `65` files, `266` `test_*` methods (conditional skip only in `test_translated_handler_unwind.py` when `pefile` is absent).
- **External deps across `ibot/tools/`**: `pefile` (752), `unicorn` (697), `capstone` (242), `llvm19_mc` (164), `subprocess` (117), `wine` (11).

## 6. `Inside-Intel-iBOT.md` Draft Article Cross-Reference (`ART-001`..`ART-031`)

Every single factual claim, link, table number, assembly snippet, and benchmark measurement in [`Inside-Intel-iBOT.md`](file:///C:/Users/23j20/Downloads/iBOT%20Article/Inside-Intel-iBOT.md) mapped to its validation source:

| ID | Line(s) | Type | Claim / Number / Link | Validation Status / Dependency |
| --- | --- | --- | --- | --- |
| `ART-001` | 5 | `external_fact` | Core i7-8700K (6C), Shadow of the Tomb Raider Sept 2018, ~7.5 years before Core Ultra 7 270K Plus | external_sources (Intel ARK, Square Enix press) |
| `ART-002` | 7 | `external_fact` | Intel APO thread scheduling; BOT enabled in APO advanced mode | external_sources (Intel 000095419, 000102604, gaming/bot) |
| `ART-003` | 9 | `external_bench` | Tom's Hardware (Jake Roach): SOTTR +18% avg FPS on 270K Plus (APO on, RTX 5090, 1080p); 250K Plus Remnant II +10.9%, Cyberpunk 2077 +1.8% | external_press (Tom's Hardware) |
| `ART-004` | 11 | `external_bench` | PC Gamer (Nick Evanson): SOTTR CPU game figure +35% on 270K Plus (RTX 4070, 1080p High, APO+iBOT on together -> <=4-5% avg FPS) | external_press (PC Gamer) |
| `ART-005` | 13 | `repo_link` | MCShotty/ibotstuf commit 3325857e3912612acb6aaf807daf47a974d94ada | REPO HEAD == exact match (verified!) |
| `ART-006` | 19 | `repo_and_binary` | trace-agent.exe supplies profile; ibtpgo64.dll contains XED, LLVM 19.1.7, AngelFire passes; version 1.0.10072.1125 from IPPP 26.08.100.3 | Lane A (A-001, A-002, A-003, A-004, DISC-09) + docs/ARCHITECTURE.md |
| `ART-007` | 21 | `repo_evidence` | 32 profiles for 25 filenames; 4 for ffxiv_dx11.exe | Lane A (A-009) & Lane B (B-003); verified in JSON: 32 profiles, 25 unique filenames, 4 ffxiv_dx11.exe |
| `ART-008` | 25-29 | `repo_evidence_table` | ffxiv 2c38ac59 (77,108 / 71,511 / 5,372,904), 38e88e5b (62,312 / 59,193 / 4,386,888), a995de62 (66,536 / 61,557 / 4,631,496), ecbf7617 (77,490 / 71,021 / 5,372,504), SOTTR efa210c4 (95,571 / 90,292 / 6,712,416) | Lane A (A-009); ALL 15 numbers verified exact match against JSON |
| `ART-009` | 33 | `derived_fact` | Two ffxiv_dx11 replies within 400 bytes (5,372,904 - 5,372,504 = 400 B exactly!) | Note wording: 'within 400 bytes' matches exact diff=400 |
| `ART-010` | 35 | `repo_evidence` | 40 B/branch, 32 B/range -> SOTTR records = 6,712,184 B, leaving 232 B; compiler caches code | Lane A (A-009, A-010, A-011); math verified: 40*95571 + 32*90292 = 6,712,184, 6,712,416 - 6,712,184 = 232 |
| `ART-011` | 39 | `repo_evidence` | Cyberpunk2077 preset turns off PinHotThreads (1->0); no Cyberpunk2077.exe in 32 profiles; nvwgf2umx.dll IS present; service fetches more profiles | Lane A (A-008, A-009, A-010); verified in JSON (cb 575456, 0 Cyberpunk2077 in catalog, 1 nvwgf2umx.dll) |
| `ART-012` | 41 | `external_bench` | Primate Labs (John Poole, March 2026, Panther Lake): GB 6.3 2,955->3,119 (+5.55%), GB 6.7 2,938->2,937, +2s startup, +40s first run of 6.3 | external_press (geekbench.com/blog/2026/03) |
| `ART-013` | 45-53 | `external_bench` | 100 HDR iterations SDE counts: Scalar 220B->84.6B (-135.4B), Vector 1.25B->18.3B (+17.05B), Total 1.26T->1.08T; ratio 7.94 scalar/vector | external_press; arithmetic verified: 135.4/17.05 = 7.9413; note ~62B unexplained gap = (1260-1080)-(135.4-17.05)=180-118.35=61.65B |
| `ART-014` | 55 | `repo_evidence` | AngelFireVect exists; DoVect starts cleared (0); none of 120 tested paths sets it; Geekbench absent from 57 presets; IBTMispredictOpt enabled | Lane A (A-007, A-008, A-012, DISC-10); verified in JSON |
| `ART-015` | 59-61 | `repo_evidence` | zlib 1.3.1 longest_match level 6 allowance 128 -> 32 if prev_match >= 8; Windows build offset 0x2a0d (jb skipping 4-byte shr r8d, 2) | Lane A (A-018) & Lane B (B-004); 0x2a0d == 10765 verified in zlib-branch-rate.json |
| `ART-016` | 63 | `repo_evidence` | 3 inputs x 4 levels under Unicorn: 1,694 skip / 1,861 visits (91.03%) | Lane B (B-004, B-005); verified in zlib-branch-rate.json (1694 skip, 167 execute, total 1861) |
| `ART-017` | 65-74 | `repo_evidence_table` | Counts multiplied by 128; profiles differ by 1 byte; 11,910 (4.99983%, 32 blocks, keep branch) vs 11,911 (5.00025%, 31 blocks, remove branch); taken=216,832, fall=21,376, edge_sum=238,208, 5%=11,910.4; min_miss=10,000, min_rate=5% | Lane A (A-013, A-018) & Lane B (B-004); all math verified exact |
| `ART-018` | 76 | `repo_evidence` | Separate run with inflated miss counts (zlib-all-measured-branches.json): 26 of 292 regions entered conversion stages, 18 rewritten | Lane B (B-004); verified in JSON (regions=292, len(stages)==9: 26, installed==True: 18) |
| `ART-019` | 80 | `repo_evidence` | At 11,910 misses: shift moved out of line, 6-byte jae (0f831d000000) | Lane A (A-018) & Lane B (B-004); verified in zlib-branch-rate.json |
| `ART-020` | 82-98 | `repo_evidence_asm` | At 11,911 misses: 43-byte 9-instruction sequence (lea/setb/add/sete/mov/shr/cmp/cmovne/lea) from zlib-branch-rate.json#L935-L1000 | Lane A (A-018) & Lane B (B-004); exact hex length=43 B, 9 instructions verified |
| `ART-021` | 106-120 | `article_asm` | SETAE alternative (33 B) and BMI2 SHRX alternative (15 B) | Lane B (B-005) — assemble & verify exact byte sizes (33 B & 15 B) and equivalence |
| `ART-022` | 122-134 | `article_bench` | 524,288 combinations agree; Linux zlib 1.3.1 matches all 12 streams & 1,861 decisions; Text 0/27,0/27,1/28; HighEntropy 0/261 x3; Mixed 0/264,88/320,78/412; first 1,129 -> 1 shift, remaining 732 -> 166 shifts | Lane B (B-005); note 27+27+28+261*3+264 = 1,129 (1 shift), 320+412 = 732 (166 shifts), total 1,861 (167 shifts) |
| `ART-023` | 140-150 | `article_bench` | Independent loop (32x=59,552, 5,344 shifts) on Xeon Platinum 8573C VM (3x48=144 batches): zlib (0.73/1.60/1.22/0.79 ns), Shuffled (1.99/1.67/1.21/0.78), Random bit (5.67/1.63/1.23/0.78); branch beats Intel 144/144 zlib, 20/144 shuffled | Lane B (B-006) — re-measure on Core 0 P-Core Windows host! (59,552 = 32*1,861; 5,344 = 32*167) |
| `ART-024` | 154-163 | `article_bench` | Requested-shift rate sweep 0..20% (crossover between 6% and 7%: 1.59 vs 1.62, 1.67 vs 1.59) | Lane B (B-006) — re-measure on Core 0 P-Core! |
| `ART-025` | 169-190 | `article_bench` | Dependent R8 pointer-chase loop vs R9=0 control: Offset alone zlib 2.93/3.19/3.24/2.87 vs Offset needs R8 2.98/9.07/6.35/3.61 (SETAE recovers 2.72 ns); Shuffled & Random bit rows | Lane B (B-006) — re-measure on Core 0 P-Core! |
| `ART-026` | 198-200 | `article_instrument` | Decrement counter never ran in 1,468/1,861 calls; lvl6 mixed shortened 88x (82 zero, max 8/32); lvl9 mixed shortened 78x (77 ran, max 97/1024) | Lane B (B-005) — verify with instrumented zlib 1.3.1! |
| `ART-027` | 202-213 | `article_bench` | 4 GCC 14.2 builds of zlib 1.3.1, 6,120 B mixed input, 144x192 calls: lvl6 medians 59.11/62.18/60.44/60.66 us (branch ahead 91/144), lvl9 64.88/66.94/65.45/68.00 us (branch ahead 86/144) | Lane B (B-006) — re-measure on Core 0 P-Core! |
| `ART-028` | 221-238 | `article_repro` | 33rd candidate repro: 30x BCD? (183 B -> 48 B normal vs 48 B allow-128), 31x BCD? (187 B -> 49 B normal vs 48 B allow-128) | Lane B (B-005) — verify directly with zlib 1.3.1! |
| `ART-029` | 242 | `missing_companion` | References accompanying iBOT-replay.py and iBOT-timings.csv (12,672 batch measurements) | NOT in work/repo or workspace root — note for article author! (12,672 = (3+11+6+2)*4*144?) |
| `ART-030` | 252 | `derived_math` | 320 ns out of ~60,000 ns = 0.53% (other 99.5%) | Math verified: 320/60000 = 0.533% |
| `ART-031` | 256 | `external_fact` | Geekbench 6.7 flags BOT-enabled runs; 5.5% gain (3119/2955 = 1.0555) | external_press (geekbench.com/blog/2026/04/geekbench-67/) |

### Key Article Link Check (All 22 `github.com/MCShotty/ibotstuf` Links)
- All **22/22** links point to commit `3325857e3912612acb6aaf807daf47a974d94ada` (`HEAD`).
- All **22/22** target paths exist in the clone.
- Both line-range anchors (`mispredict.py#L132-L141` and `zlib-branch-rate.json#L935-L1000`) are valid and match the quoted code/JSON.
- **Action item for article**: `ART-029` — line 242 mentions companion files `iBOT-replay.py` and `iBOT-timings.csv` (`12,672` batch measurements), which are **not** present in `work/repo` or the workspace root.

