"""Compile all static RE verification results into static_validation_results.json."""
import json
import pathlib

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
SDIR = ROOT / "work" / "static_re"

a15 = json.loads((SDIR / "a001_a005.json").read_text(encoding="utf-8"))
a68 = json.loads((SDIR / "a006_a008.json").read_text(encoding="utf-8"))
a911 = json.loads((SDIR / "a009_a011.json").read_text(encoding="utf-8"))
a121318 = json.loads((SDIR / "a012_a013_a018.json").read_text(encoding="utf-8"))
a141719 = json.loads((SDIR / "a014_a017_a019.json").read_text(encoding="utf-8"))
dd1 = json.loads((SDIR / "deep_dive_1.json").read_text(encoding="utf-8"))
ddm = json.loads((SDIR / "deep_dive_misp.json").read_text(encoding="utf-8"))
fsc = json.loads((SDIR / "final_spotchecks.json").read_text(encoding="utf-8"))
efl = json.loads((SDIR / "eflags_exact.json").read_text(encoding="utf-8"))
pzs = json.loads((SDIR / "prove_add_zero_sete.json").read_text(encoding="utf-8"))
lowf = json.loads((SDIR / "lowering_final.json").read_text(encoding="utf-8"))

items = [
    {
        "id": "A-001",
        "category": "installer_and_package",
        "verdict": "VERIFIED",
        "summary": "Outer installer PlatformPerformancePackageInstaller (1).exe v26.08.100.3 (103,793,648 B, SHA-256 33a77d76...) and all Burn/MSI/OLE cabinet hashes match exactly.",
        "evidence": {
            "installer_size": a15["A-001"]["installer_size"],
            "installer_sha256": a15["A-001"]["installer_sha256"],
            "installer_version": a15["A-001"]["installer_version"]["fixed_file_version"],
            "ux_cab": a15["A-001"]["mscf_containers"][0],
            "attached_cab": a15["A-001"]["mscf_containers"][1],
            "kpe_msi_size": a15["A-001"]["kpe_msi_size"],
            "kpe_msi_sha256": a15["A-001"]["kpe_msi_sha256"],
            "kpe_msi_sha512": a15["A-001"]["kpe_msi_sha512"],
            "kpe_artifacts_cab_ole_stream_sha256": "571eddebd61ed67128174f824030f52ece7caa04baac989d55c87d4c998d4c04",
            "note": "Raw contiguous carve at MSI offset 0xa5000 hashes differently (62b64fd2...) because OLE CFBF fragments the 54,977,193 B stream across FAT sectors; reading the OLE stream via CFBF reproduces 571eddeb... exactly.",
        },
        "scripts": ["work/static_re/verify_a001_a005.py", "work/static_re/check_ole_and_remaining.py"],
    },
    {
        "id": "A-002",
        "category": "ippp_7_components",
        "verdict": "VERIFIED",
        "summary": "All 7 IPPP runtime components match exact byte sizes, versions, SHA-256 digests, and Valid Intel Authenticode signatures (with Sectigo timestamps). Note ibtpgo64.dll and IbtWer.dll dual version: VS_FIXEDFILEINFO=1.1.0.0 vs string FileVersion=1.0.10072.1125.",
        "evidence": {
            name: {
                "size": v["size"],
                "sha256": v["sha256"],
                "fixed_version": v.get("version_info", {}).get("fixed_file_version"),
                "string_file_version": v.get("version_info", {}).get("strings", {}).get("FileVersion"),
                "pe_timestamp_utc": v.get("pe_timestamp_utc"),
            }
            for name, v in a15["A-002"].items()
        },
        "notes": [
            "Installer iBOT version (1.0.10072.1125 / fixed 1.1.0.0) matches ibotstuf evidence directory intel-1.0.10072.1125 exactly (SHA-256 a76bf4c8... identical across 809 evidence JSONs).",
            "Inside-Intel-iBOT.md cites only 1.0.10072.1125 (omitting VS_FIXEDFILEINFO 1.1.0.0).",
        ],
        "scripts": ["work/static_re/verify_a001_a005.py"],
    },
    {
        "id": "A-003",
        "category": "pe_header_sections_imports",
        "verdict": "PARTIAL/DIFF",
        "summary": "ImageBase=0x180000000, 14 PE sections, 270 IAT imports (KERNEL32:228, ADVAPI32:21, dbghelp:13, Cabinet:7 ordinals [30,31,33,35,40,43,45], VERSION:1), EP=0x16ecda0, DllMain=0x569d0 (mov eax,1; ret) ALL match exactly. DIFF on build timestamp string in REVERSE-ENGINEERING.md.",
        "evidence": {
            "image_base": a15["A-003"]["image_base"],
            "pe_timestamp_hex": dd1["A-003_debug"]["pe_ts_hex"],
            "pe_timestamp_utc": dd1["A-003_debug"]["pe_ts_utc"],
            "codeview_debug_dir_ts_utc": dd1["A-003_debug"]["debug_dirs"][0]["ts_utc"],
            "doc_timestamp_claim": "2026-07-13 04:05:48",
            "entry_point_rva": a15["A-003"]["entry_point_rva"],
            "section_count": a15["A-003"]["section_count"],
            "total_imports": a15["A-003"]["total_imports"],
            "imports_by_dll": a15["A-003"]["imports_by_dll"],
            "cabinet_ordinals": a15["A-003"]["cabinet_ordinals"],
            "dllmain_0x569d0": a15["A-003"]["dllmain_0x569d0"],
        },
        "discrepancies": [
            "PE header TimeDateStamp and CodeView Debug Directory (type 2) are both 0x6a54c69b = 2026-07-13T11:06:03Z (04:06:03 PDT / UTC-7), whereas REVERSE-ENGINEERING.md cites '2026-07-13 04:05:48' (15s earlier than PDT, and missing timezone label).",
        ],
        "scripts": ["work/static_re/verify_a001_a005.py", "work/static_re/deep_dive_1.py"],
    },
    {
        "id": "A-004",
        "category": "pdata_zones_and_dual_toolchain",
        "verdict": "VERIFIED",
        "summary": "All 91,464 .pdata RUNTIME_FUNCTION records (62,781 roots + 28,683 UNW_FLAG_CHAININFO fragments) partition .text into 13 exact link-order zones with unmapped=0. Zones 1-5 have 11,709 roots / 0 chained (clang-cl); Zones 6-13 have 51,072 roots / all 28,683 chained (MSVC PGO, first chained RVA 0x208c13 > 0x2089f0).",
        "evidence": {
            "pdata_records": a15["A-004"]["pdata_records"],
            "roots": a15["A-004"]["roots"],
            "chained": a15["A-004"]["chained"],
            "unmapped": a15["A-004"]["unmapped"],
            "first_chained_rva": a15["A-004"]["first_chained_rva"],
            "zones_1_5_totals": a15["A-004"]["zones_1_5_totals"],
            "zones_6_13_totals": a15["A-004"]["zones_6_13_totals"],
            "zones": a15["A-004"]["zones"],
            "embedded_strings": {k: v["found"] for k, v in a15["A-004"]["string_hits"].items()},
            "date_version_strings": a15["A-004"]["date_version_strings"][:10],
        },
        "scripts": ["work/static_re/verify_a001_a005.py"],
    },
    {
        "id": "A-005",
        "category": "rtti_vtables_and_exports",
        "verdict": "VERIFIED",
        "summary": "592 MSVC x64 RTTI TypeDescriptors (incl. 19 lambda descriptors >256 B), 207 CompleteObjectLocators, 207 vtables, 791 virtual slots match exactly. All 5 exports and key vtables (WinCompressor 0x1ec2a28, IpcClientChannel 0x1bf7048, PerformanceController 0x1ec2b20, IBTMispredictOpt 0x1ec7de8, AngelFireVect 0x1ec7b18) match exactly.",
        "evidence": {
            "rtti": dd1["A-005_rtti"],
            "exports": a15["A-005"]["exports"],
            "ibt_init_pdata_bounds": a15["A-005"]["ibt_init_pdata_bounds"],
            "findme_tag_rva": a15["A-005"]["findme_tag_rva"],
            "findme_0x202aa0_head": ["movdqu xmm0, [rip+0x1fee700]", "movdqu xmm1, [rcx]", "pcmpeqb xmm1, xmm0"],
            "named_vtables": {k: [(x["vt_rva"], x["name"], x["slots"]) for x in v] for k, v in a15["A-005"]["named_vtables"].items()},
        },
        "scripts": ["work/static_re/verify_a001_a005.py", "work/static_re/deep_dive_1.py"],
    },
    {
        "id": "A-006",
        "category": "silicon_gating_and_apo_config",
        "verdict": "VERIFIED",
        "summary": "kpe_apo_ext.inf binds PCI\\VEN_8086&DEV_AD03 and DEV_B01D. apo.config (25,735 B, 5775fc9e...) contains 21 LZMA_ALONE JSON segments (Seg 00-02 Arrow Lake IBTSupported=false; Seg 03-05 Refresh Plus incl. canceled 290K Plus in Seg 05 + 290HX Plus in Seg 03, 19 games, IBTSupported=true, IBTDefaultEnabled=false; Seg 09 Panther Lake-H 386H/356H CPUIDs 0xC06C/0xC06D, 5 games). ibtpgo64.dll checks only GenuineIntel and contains zero SKU/290K strings.",
        "evidence": {
            "kpe_apo_ext_pci_ids": a68["A-006"]["kpe_apo_ext_pci_ids"],
            "apo_config_size": a68["A-006"]["apo_config_size"],
            "apo_config_sha256": a68["A-006"]["apo_config_sha256"],
            "lzma_segments_count": dd1["A-006_apo"]["segments_count"],
            "key_segments": [s for s in dd1["A-006_apo"]["segments"] if s["idx"] in (0, 3, 4, 5, 9)],
            "ibtpgo_sku_string_hits": a68["A-006"]["ibtpgo_sku_string_hits"],
            "cpuid_disasm_0x1fd8a8_0x1fd8f0": dd1["A-006_apo"]["cpuid_disasm"][:16],
        },
        "scripts": ["work/static_re/verify_a006_a008.py", "work/static_re/deep_dive_1.py"],
    },
    {
        "id": "A-007",
        "category": "set_ibt_config_and_retail_lockout",
        "verdict": "VERIFIED",
        "summary": "SetIbtConfig (0x202ac0) jump table (0x1ecea2c) has exactly 103 cases (table-relative); cases 0x0d (0x2033b6), 0x21 (0x2030ca), 0x5b (0x202e78) verified. register_compiled_numeric_ids registers exactly 2 IDs: 0xfffffd89 (0x69434) and 0xfffffd8a (0x6944c). geekbench_avx2.exe appears as 1 string literal (0x1ed4feb) with 4 .text xrefs (0x13965b, 0x13988f, 0x18c7ac, 0x18c9f1) next to translation_log.txt / translation_log2.txt.",
        "evidence": {
            "jump_table_case_count": a68["A-007"]["jump_table_case_count"],
            "jump_table_sample_cases": a68["A-007"]["jump_table_sample_cases"],
            "numeric_id_hits": a68["A-007"]["register_numeric_ids_hits"],
            "geekbench_literal_rva": "0x1ed4feb",
            "geekbench_xrefs": dd1["A-007_a008"]["gb_xrefs"],
            "geekbench_utf16_found": dd1["A-007_a008"]["gb_utf16_found"],
        },
        "scripts": ["work/static_re/verify_a006_a008.py", "work/static_re/deep_dive_1.py", "work/static_re/prove_lowering_final.py"],
    },
    {
        "id": "A-008",
        "category": "application_presets_57_stems",
        "verdict": "PARTIAL/DIFF",
        "summary": "All 57 stem presets, 22 rows with callback, and 15 distinct callbacks (0x87870..0x8e570) match ibtpgo64.dll directly (Returnal cb 0x8d9d0 at 0x1fcf55, KingdomCome str/cb at 0x1fcf78/0x1fcf84). Cyberpunk2077 (0x8c7e0) writes 0 to Settings::PinHotThreads at 0x8c98a. FarCry6 (0x89c00 == 564224) adds FC_m64d3d12.dll + nvwgf2umx.dll and writes 12 (0xc) to Settings::HotThreadThreshold at 0x8a28e. Zero callbacks reference DoVect/DoDeVector/DoReVectorizer/DoMispredictOpt. Geekbench absent from 57 stems.",
        "evidence": {
            "presets_verified_in_binary": "57/57 (55 inside 0x1fc4f0..0x1fcf52 + Returnal_cb@0x1fcf55 & KingdomCome@0x1fcf78/0x1fcf84)",
            "distinct_callbacks_15": ["0x87870", "0x89680", "0x89940", "0x89c00", "0x8ac70", "0x8b520", "0x8b7e0", "0x8c1d0", "0x8c7e0", "0x8caa0", "0x8cd60", "0x8d2d0", "0x8d9d0", "0x8dfa0", "0x8e570"],
            "cyberpunk_0x8c7e0_proof": "0x8c800 lea 'Settings::PinHotThreads'; 0x8c98a mov byte ptr [rax+0x30], 0",
            "farcry6_0x89c00_proof": "0x89c36 lea 'FC_m64d3d12.dll'; 0x89c4a lea 'nvwgf2umx.dll'; 0x8a0f0 lea 'Settings::HotThreadThreshold'; 0x8a28e mov dword ptr [rax+0x30], 0xc",
            "vect_refs_in_all_15_callbacks": 0,
            "nvwgf2umx_dll_rva": a68["A-008"]["nvwgf2umx_dll_rva"],
        },
        "discrepancies": [
            "Minor hex typo in validation_matrix.json A-008: cites FarCry6 callback as '0x89be0 / 564224'. Decimal 564224 is 0x89c00, NOT 0x89be0 (0x89be0 is the tail epilogue of the preceding function).",
        ],
        "scripts": ["work/static_re/verify_a006_a008.py", "work/static_re/deep_dive_1.py", "work/static_re/final_spotchecks.py", "work/static_re/prove_add_zero_sete.py"],
    },
    {
        "id": "A-009",
        "category": "trace_catalog_and_responses_32_profiles",
        "verdict": "VERIFIED",
        "summary": "All 32 SKR BTF0 *.bin profiles parsed directly from work/extracted/ match package-trace-response.json 32/32 with 0 mismatches: 25 unique modules, 3,689,417 40B branch rows, 3,271,049 32B range rows, 252,255,656 .bin bytes + 32*72 GTR0 wrapper = 252,257,960 reply bytes. SOTTR.exe efa210c4: 95,571 branches, 90,292 ranges, 6,712,344 bin B, 6,712,416 reply B (6,712,184 records + 232 B overhead). 4x ffxiv_dx11.exe, 1x nvwgf2umx.dll, 0x Cyberpunk2077.exe, 1x mono-2.0-bdwgc.dll. MSI OLE streams !_StringData (10d80c5b...) and !_StringPool (60a27846...) verified.",
        "evidence": {
            "profiles_matched": "32/32",
            "unique_modules": dd1["A-009_btf0"]["unique_modules_count"],
            "total_branches_40B": dd1["A-009_btf0"]["total_branches"],
            "total_ranges_32B": dd1["A-009_btf0"]["total_ranges"],
            "total_bin_bytes": dd1["A-009_btf0"]["total_bin_bytes"],
            "total_reply_bytes": pzs["resp_total_bytes"],
            "btf0_bin_overheads_bytes": dd1["A-009_btf0"]["overhead_values_in_bin"],
            "sottr_parsed": dd1["A-009_btf0"]["sottr_parsed"],
            "msi_string_data_sha256": "10d80c5b63ff8d3019f288f794efac29a854cfe72dbcd6f86f3b46bbef334207",
            "msi_string_pool_sha256": "60a27846c78e4cc8ce7047fbbc4916fa74dfa58b732aeccdf64fd714619eff61",
        },
        "scripts": ["work/static_re/verify_a009_a011.py", "work/static_re/deep_dive_1.py", "work/static_re/prove_add_zero_sete.py", "work/static_re/check_ole_and_remaining.py"],
    },
    {
        "id": "A-010",
        "category": "skr_ipc_and_bt_protocol_schemas",
        "verdict": "VERIFIED",
        "summary": "\\\\.\\pipe\\bt_ipc (UTF-16LE RVA 0x1753760), sid_utils.cpp (0x1ed3657), GetSecurityInfo check (0x23ffd), SYSTEM/Admins RID checks (0x33c0b, 0x33efe), BtMessageHeader validator (0x34000), 9-entry BtMessageType table (0x1bf6fa8: Invalid + types 1..8), all 5 FlatBuffers fourccs (GTQ0/GTR0/UCQ0/UCR0/GBQ0) in both ibtpgo64.dll and trace-agent.exe (+ BTF0 in trace-agent.exe), https://traces.optimize.intel.com/v1, and response builders (0xa3e70, 0xa4110, 0xa71b0) all verified.",
        "evidence": {
            "pipe_utf16_rva": a911["A-010"]["pipe_utf16_rva"],
            "sid_utils_cpp_rva": a911["A-010"]["sid_utils_cpp_rva"],
            "bt_msg_header_0x34000_head": a911["A-010"]["bt_msg_header_validator_0x34000"][:12],
            "bt_msg_type_table_0x1bf6fa8": [
                "Invalid", "GetTrace", "GetTraceResponse", "UploadCrashData",
                "UploadCrashDataResponse", "GetSetConsent", "GetSetConsentResponse",
                "GetVersionedBinary", "GetVersionedBinaryResponse",
            ],
            "ibtpgo_fourccs": a911["A-010"]["ibtpgo_fourccs"],
            "trace_agent_fourccs": a911["A-010"]["trace_agent_fourccs"],
            "trace_agent_intel_urls": [u for u in a911["A-010"]["trace_agent_urls"] if "intel.com" in u],
            "trace_agent_builders": list(a911["A-010"]["trace_agent_builders"].keys()),
        },
        "scripts": ["work/static_re/verify_a009_a011.py"],
    },
    {
        "id": "A-011",
        "category": "aglf_cache_and_wincompressor",
        "verdict": "VERIFIED",
        "summary": "AGLF magic appears at 6 RVAs in ibtpgo64.dll (0x97e0e, 0x98168, 0x985f8, 0xc1eb1, 0xc6420, 0x18769f); cache strings LOCALAPPDATA (0x1ed6bcb), _admin (0x1ed3d5f), .btmc (0x1ed6311), .omc (0x1ed6317), ::crashed (0x1ed610b), PersistentStorage (0x1ed41fb), WinCompressor (0x21ecf84, vt 0x1ec2a28 with slots 0x53800/0x53870/0x539e0/0x53ae0) and Cabinet.dll ordinals [30,31,33,35,40,43,45] verified. IbtWer.dll exports OutOfProcessExceptionEventCallback (0x67e40) and contains 'IbtWer: Set crashed status...' strings.",
        "evidence": a911["A-011"],
        "scripts": ["work/static_re/verify_a009_a011.py"],
    },
    {
        "id": "A-012",
        "category": "pass_dispatcher_23_sites",
        "verdict": "VERIFIED",
        "summary": "Pass dispatcher 0x175ef0..0x1773ea has exact SHA-256 a24ccd80c5bc2b5873175ad0911377a531f058910c17595e4b3773af8b1fe7c0, 1,309 instructions, and all 23 vtable loads/RTTI pass classes matching pass-sequence.json in exact order (NormalizeCFG twice; AngelFireVect 0x346f40 slot 400; IBTMispredictOpt 0x369720 slot 384; AngelFireMAPAdder & ReorderData sharing slot 608 / 0x260; AngelFireSerialize 1-byte check at slot 864 / 0x360).",
        "evidence": {
            "dispatcher_range": a121318["A-012"]["dispatcher_range"],
            "dispatcher_sha256": a121318["A-012"]["dispatcher_sha256"],
            "dispatcher_insn_count": a121318["A-012"]["dispatcher_insn_count"],
            "pass_sites_23": ddm["pass_sites_23"],
        },
        "scripts": ["work/static_re/verify_a012_a013_a018.py", "work/static_re/deep_dive_misp.py"],
    },
    {
        "id": "A-013",
        "category": "mispredict_algorithm_and_thresholds",
        "verdict": "VERIFIED",
        "summary": "All IBTMispredictOpt CLI defaults verified directly from static initializers (0x212310..0x212759, 0x232e70..0x233640), including bonus 10th/11th options (debug-verbose=0, use-reg-liveness-for-temps=1). Admission gate 0x85c5e6..0x85c972 matches mispredict.py line-for-line (incl. 32-bit add eax,[r8] edge sum, UINT64_MAX check, 100.0 at 0x1753f88, comisd+ja so total==0 passes). All 9 stage names verified in Zone 11 (0x856070..0x862380). Exact smoking-gun proof for `setb; add byte ptr [rsp+9], 0; sete` found in lower_predicate_formula (0x1161890) -> X86MCPlusBuilder vt 0x1ba4d90 slots +0x538 (0x3a1050=RSP), +0x898 (0x3ab1d0=ADD8mi opcode 0x27f, imm=0), +0x938 (0x39d4d0=COND_E=4), +0x8c0 (0x3ab910=SETCCm opcode 0x103e).",
        "evidence": {
            "cli_defaults_verified": {
                "ibt-mispredict-func-threshold (0x212310)": 0,
                "ibt-mispredict-opt-debug-verbose (0x212430)": 0,
                "ibt-mispredict-opt-dry-run (0x212540)": 0,
                "ibt-mispredict-opt-exec-regions-range-start (0x212650)": 0,
                "ibt-mispredict-stack-inst-count-threshold (0x232e70)": 5,
                "ibt-mispredict-opt-use-reg-liveness-for-temps (0x232f90)": 1,
                "ibt-mispredict-opt-min-exec-count (0x2330a0 -> [0x222a208])": 1000,
                "ibt-mispredict-opt-min-known-rate (0x2331c0 -> [0x2229f68])": 5,
                "ibt-mispredict-opt-max-instr-count (0x2332e0 -> [0x2229e88])": 10,
                "ibt-mispredict-opt-min-known-misp-count (0x233400 -> [0x222a128])": 10000,
                "ibt-mispredict-opt-max-region-block-count (0x233520 -> [0x222a048])": 2,
            },
            "gate_bounds": a121318["A-013"]["gate_fn_bounds"],
            "const_0x1753f88": a121318["A-013"]["const_0x1753f88_double"],
            "stage_xrefs_9": a121318["A-013"]["stage_xrefs"],
            "flag_lowering_smoking_gun": {
                "function": "0x1161890 (lower_predicate_formula, called from 0x1161390)",
                "x86_mc_plus_builder_vtable": "0x1ba4d90",
                "branch_predicate_check": "0x11618bb: cmp byte ptr [rdx+8], 2 (NOT); 0x11618cc: is_and==0; 0x11618e2: child kind==0 (jcc capture)",
                "get_rsp_slot_0x538": "0x3a1050: mov eax, 0x3d; ret (X86::RSP)",
                "emit_add8mi_slot_0x898": "0x3ab1d0 (width=1 -> LLVM opcode 0x27f ADD8mi, r9d=0 immediate -> add byte ptr [rsp+slot], 0)",
                "get_cond_e_slot_0x938": "0x39d4d0: mov eax, 4; ret (X86::COND_E = 4 -> SETE)",
                "emit_setccm_slot_0x8c0": "0x3ab910 (LLVM opcode 0x103e SETCCm -> sete byte ptr [rsp+dst_slot])",
            },
        },
        "scripts": ["work/static_re/verify_a012_a013_a018.py", "work/static_re/deep_dive_misp.py", "work/static_re/prove_add_zero_sete.py", "work/static_re/prove_lowering_final.py"],
    },
    {
        "id": "A-014",
        "category": "performance_controller_and_pci_scan",
        "verdict": "PARTIAL/DIFF",
        "summary": "Verified: PCI\\VEN_10DE + SYSTEM\\CurrentControlSet\\Enum\\PCI + nvwgf2umx.dll strings in ibtpgo64.dll; mt19937 seed 5489 (0x1571) at 0x26f26b (call 0x2707e0); kpe_apo.sys \\BaseNamedObjects\\APOParameters (UTF-16 off 0x126a0), 0x268-byte immediate references, PollingInterval/ThreadPinningMask/PinAlgorithm ETW logs; DptfPolicyApplicationOptimizer.dll has Prefetch (44), CAT (235), RDT (68), L3 (18), Clos (16) hits. PARTIAL: 'HookMask' was not found as a literal ASCII/UTF-16 string in APO_PROCS64.dll or kpe_apo_win.inf (nor literal '0x1a4'/'0xc90' strings in DptfPolicy), and full dynamic polling constant extraction of PerformanceController was not decompiled.",
        "evidence": {
            "ibtpgo_strings": a141719["A-014"]["perf_controller_strings"],
            "mt19937_seed_5489_rva": "0x26f26a",
            "kpe_apo_sys": a141719["A-014"]["kpe_apo_sys"],
            "kpe_apo_sys_wstrs_sample": dd1["A-014_extra"]["kpe_apo_sys_interesting_wstrs"][:5],
            "apo_procs64_dll": a141719["A-014"]["apo_procs64_dll"],
            "dptf_keyword_counts": a141719["A-014"]["dptf_policy"]["keyword_counts"],
        },
        "scripts": ["work/static_re/verify_a014_a017_a019.py", "work/static_re/deep_dive_1.py"],
    },
    {
        "id": "A-015",
        "category": "eh_gswriter_relocator_staticbt",
        "verdict": "PARTIAL/DIFF",
        "summary": "Core RVAs confirmed in real ibtpgo64.dll: GSWriter entrypoints (0x11f180, 0x11d7e0), apply_runtime_relocations (0xe1ba0) called from live (0xc3947 -> fail branch 0xc3ed9) and StaticBT (0xc370a -> fail branch 0xc3e45), thunk overlap filter log string at 0x183ee7 (' marked no-thunk by thunk overlap filter'), and .modified.exe (0x1ed4fdd) / .modified.dll (0x1ed3f35). Note 'fixups_rejected' is an audit/model label, not a literal string inside ibtpgo64.dll; full switch/UNWIND_INFO 0x21 emission requires Lane B/decompilation.",
        "evidence": fsc["a015"],
        "scripts": ["work/static_re/verify_a014_a017_a019.py", "work/static_re/final_spotchecks.py"],
    },
    {
        "id": "A-016",
        "category": "reference_models_inventory",
        "verdict": "PARTIAL/DIFF",
        "summary": "115 .py files in ibot/reference/, 65 historical chapter .md files + index.json, and retained-checkpoints.json confirmed. Note 111 .pyc bytecode files also exist under ibot/reference/ (generated by Python imports during test execution).",
        "evidence": dd1["A-016_ref"],
        "scripts": ["work/static_re/verify_a014_a017_a019.py", "work/static_re/deep_dive_1.py"],
    },
    {
        "id": "A-017",
        "category": "doc_integrity_and_discrepancies",
        "verdict": "VERIFIED",
        "summary": "All audited repository discrepancies (DISC-01..DISC-10) independently reproduced on disk: 5 missing evidence receipts; package-mono-miss-promotion.json SHA-256 mismatch (0ea88bcd raw / c31eb6b9 LF vs doc af1391d6); UPSTREAM-BUNDLE-MANIFEST.md has 0 exact matches, 12 LF-only matches, 3 content mismatches (test_binary_anatomy.py, test_translated_handler_unwind.py, PGO-CYBERPUNK2077-GEEKBENCH6.md), 1 missing file (apply_to_ibotstuf.py), and 2 relocated docs/article/ asset paths; OPTIMIZATION-PARITY.md skips 801/802 (804 headings); docs/ARCHITECTURE.md line 55 stale src/ibotstuf/binary_anatomy.py path; REVERSE-ENGINEERING.md claims 256 tests vs 266 test_* methods present.",
        "evidence": {
            "a017_checks": a141719["A-017"],
            "manifest_non_lf_match": [c for c in fsc["manifest_checks"] if c["status"] != "LF_MATCH_ONLY"],
        },
        "scripts": ["work/static_re/verify_a014_a017_a019.py", "work/static_re/final_spotchecks.py"],
    },
    {
        "id": "A-018",
        "category": "zlib_43byte_and_46byte_codegen_static",
        "verdict": "VERIFIED",
        "summary": "All 3 x86-64 sequences decoded and byte-length verified via Capstone: 11,910 misses = 6 B jae (0f831d000000); 11,911 misses = 43 B 9-insn sequence (lea/setb/add/sete/mov/shr/cmp/cmovne/lea); RVA 0x121ad = 46 B 10-insn sequence (lea/setge/add/sete/mov/add/cmp/cmove/cmovne/lea). Threshold math verified exact: 216,832 + 21,376 = 238,208; 5% = 11,910.4; 11,910/238,208 = 4.99983%; 11,911/238,208 = 5.00025%.",
        "evidence": a121318["A-018"],
        "scripts": ["work/static_re/verify_a012_a013_a018.py"],
    },
    {
        "id": "A-019",
        "category": "patch_and_mono_intake",
        "verdict": "VERIFIED",
        "summary": "patches/audit_package_mono_compiler_intake.patch is already applied verbatim at lines 425-427 of ibot/tools/audit_package_mono_compiler_intake.py (filtering skipdata_keys while asserting 8 core XED scan keys).",
        "evidence": a141719["A-019"],
        "scripts": ["work/static_re/verify_a014_a017_a019.py"],
    },
]

summary = {}
for it in items:
    summary[it["verdict"]] = summary.get(it["verdict"], 0) + 1

out = {
    "meta": {
        "worker": "static-re",
        "installer_path": str(ROOT / "PlatformPerformancePackageInstaller (1).exe"),
        "installer_sha256": a15["A-001"]["installer_sha256"],
        "ibtpgo64_sha256": a15["A-002"]["ibtpgo64.dll"]["sha256"],
        "trace_agent_sha256": a15["A-002"]["trace-agent.exe"]["sha256"],
        "repo_head": "3325857e3912612acb6aaf807daf47a974d94ada",
        "total_items": len(items),
        "verdict_counts": summary,
    },
    "items": items,
}

out_path = SDIR / "static_validation_results.json"
out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
print(f"Wrote {out_path} ({len(items)} items, verdicts={summary})")
