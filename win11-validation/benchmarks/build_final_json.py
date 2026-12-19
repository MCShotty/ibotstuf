import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path
import numpy as np

RB = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench")
REGEN = RB / "regenerated_evidence"
REF = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo\ibot\evidence\intel-1.0.10072.1125")


def lf_sha256(p: Path) -> str:
    return hashlib.sha256(p.read_text(encoding="utf-8").encode("utf-8")).hexdigest()


def raw_sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def stats_summary(vals):
    a = np.array(vals, dtype=float)
    q25, med, q75 = np.percentile(a, [25, 50, 75])
    return {
        "n": int(len(a)),
        "median": round(float(med), 4),
        "q25": round(float(q25), 4),
        "q75": round(float(q75), 4),
        "min": round(float(a.min()), 4),
        "max": round(float(a.max()), 4),
    }


# 1. Exact regenerated evidence diffs
pairs = [
    ("pass-sequence.json", "pass-sequence-exact.json", "pass-sequence.json"),
    ("config-exports.json", "config-exports.json", "config-exports.json"),
    ("application-presets.json", "application-presets.json", "application-presets.json"),
    ("mispredict-admission.json", "mispredict-admission.json", "mispredict-admission.json"),
    ("mispredict-stages.json", "mispredict-stages.json", "mispredict-stages.json"),
    ("package-trace-catalog.json", "package-trace-catalog.json", "package-trace-catalog.json"),
    ("package-trace-response.json", "package-trace-response.json", "package-trace-response.json"),
]
evidence_diffs = {}
for label, rn, fn in pairs:
    p1, p2 = REGEN / rn, REF / fn
    j1, j2 = json.loads(p1.read_bytes()), json.loads(p2.read_bytes())
    evidence_diffs[label] = {
        "regen_file": str(p1),
        "ref_file": str(p2),
        "regen_lf_sha256": lf_sha256(p1),
        "ref_lf_sha256": lf_sha256(p2),
        "lf_sha256_exact_match": lf_sha256(p1) == lf_sha256(p2),
        "semantic_json_equal": j1 == j2,
    }

# Check all_measured_branches SHA against reference JSON
extra = json.loads((REGEN / "real_ibtpgo_extra_zlib.json").read_bytes())
am_ref = json.loads((REF / "zlib-all-measured-branches.json").read_bytes())
am_ref_sha = am_ref["linked_images"][0]["sha256"]
conv_regions = am_ref.get("result", {}).get("conversion", {}).get("regions", [])
extra["all_measured_branches"]["discovered_ref_linked_sha256"] = am_ref_sha
extra["all_measured_branches"]["linked_sha256_match"] = (
    extra["all_measured_branches"]["linked_sha256"] == am_ref_sha
)
extra["all_measured_branches"]["ref_regions_total"] = len(conv_regions) if isinstance(conv_regions, list) else int(am_ref.get("result", {}).get("conversion", {}).get("region_count", 0))
extra["all_measured_branches"]["ref_surviving_rewrites"] = am_ref.get("result", {}).get("surviving_rewrites", {})
(REGEN / "real_ibtpgo_extra_zlib.json").write_text(json.dumps(extra, indent=2) + "\n")

# 2. Load real ibtpgo64.dll branch-rate results
br = json.loads((REGEN / "real_ibtpgo_zlib_branch_rate.json").read_bytes())

# 3. Load apo.config and binary anatomy & SEH summaries
apo = json.loads((REGEN / "apo-config-policy-summary.json").read_bytes())
anat = json.loads((REGEN / "ibtpgo-full-binary-anatomy.json").read_bytes())
seh = json.loads((REGEN / "cleanroom-translated-handler-unwind.json").read_bytes())

# 4. Summarize Core 0 P-Core microbenchmarks
topo = json.loads((RB / "system_topology.json").read_bytes())
rows = list(csv.DictReader((RB / "core0_benchmarks.csv").open()))
by_key = defaultdict(list)
by_round = defaultdict(dict)
for r in rows:
    by_key[(r["experiment"], r["workload"], r["order_name"], r["variant"])].append(float(r["ns_per_decision"]))
    by_round[(r["experiment"], r["workload"], r["order_name"], int(r["batch"]))][r["variant"]] = float(r["ns_per_decision"])

vars4 = ["Branch", "Intel", "SETAE", "BMI2"]
indep_order_summary = {}
for o in ["zlib", "shuffled", "random_bit"]:
    indep_order_summary[o] = {
        v: stats_summary(by_key[("indep_order", "indep", o, v)]) for v in vars4
    }
    indep_order_summary[o]["branch_lt_intel_rounds"] = sum(
        1 for b in range(144) if by_round[("indep_order", "indep", o, b)]["Branch"] < by_round[("indep_order", "indep", o, b)]["Intel"]
    )

pcts = [0, 2, 4, 5, 6, 7, 8, 10, 12, 15, 20]
sweep_summary = {}
for p in pcts:
    sweep_summary[f"{p}%"] = {
        v: stats_summary(by_key[("indep_sweep", "sweep", f"rate_{p}pct", v)]) for v in vars4
    }

dep_summary = {}
for mode in ["dep_alone", "dep_r8"]:
    dep_summary[mode] = {}
    for o in ["zlib", "shuffled", "random_bit"]:
        dep_summary[mode][o] = {
            v: stats_summary(by_key[("dep_chase", mode, o, v)]) for v in vars4
        }
        dep_summary[mode][o]["branch_lt_intel_rounds"] = sum(
            1 for b in range(144) if by_round[("dep_chase", mode, o, b)]["Branch"] < by_round[("dep_chase", mode, o, b)]["Intel"]
        )

# 5. GCC 14.2.0 zlib 1.3.1 compress2
zrows = list(csv.DictReader((RB / "core0_zlib_benchmarks.csv").open()))
zb = defaultdict(list)
zr = defaultdict(dict)
for r in zrows:
    zb[(r["level"], r["variant"])].append(float(r["us_per_call"]))
    zr[(r["level"], int(r["batch"]))][r["variant"]] = float(r["us_per_call"])
gcc_zlib_summary = {}
for lvl in ["6", "9"]:
    gcc_zlib_summary[f"L{lvl}"] = {v: stats_summary(zb[(lvl, v)]) for v in vars4}
    gcc_zlib_summary[f"L{lvl}"]["branch_lt_intel_rounds"] = sum(
        1 for b in range(144) if zr[(lvl, b)]["Branch"] < zr[(lvl, b)]["Intel"]
    )

# 6. Real Intel ibtpgo64.dll-translated zlib1.dll native execution
rirows = list(csv.DictReader((RB / "core0_real_intel_zlib.csv").open()))
rib = defaultdict(list)
rir = defaultdict(dict)
for r in rirows:
    rib[(r["level"], r["variant"])].append(float(r["us_per_call"]))
    rir[(r["level"], int(r["batch"]))][r["variant"]] = float(r["us_per_call"])
real_intel_zlib_summary = {}
for lvl in ["6", "9"]:
    real_intel_zlib_summary[f"L{lvl}"] = {
        v: stats_summary(rib[(lvl, v)]) for v in ["Orig_zlib1", "Intel_11910_6B", "Intel_11911_43B"]
    }
    real_intel_zlib_summary[f"L{lvl}"]["11910_lt_11911_rounds"] = sum(
        1 for b in range(144) if rir[(lvl, b)]["Intel_11910_6B"] < rir[(lvl, b)]["Intel_11911_43B"]
    )
    real_intel_zlib_summary[f"L{lvl}"]["orig_lt_11911_rounds"] = sum(
        1 for b in range(144) if rir[(lvl, b)]["Orig_zlib1"] < rir[(lvl, b)]["Intel_11911_43B"]
    )
    real_intel_zlib_summary[f"L{lvl}"]["orig_lt_11910_rounds"] = sum(
        1 for b in range(144) if rir[(lvl, b)]["Orig_zlib1"] < rir[(lvl, b)]["Intel_11910_6B"]
    )

# 7. Assemble final JSON
result = {
    "provenance": {
        "ibtpgo64_dll_sha256": raw_sha256(Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll")),
        "trace_agent_exe_sha256": raw_sha256(Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\SKR\trace-agent.exe")),
        "apo_config_sha256": apo["file_sha256"],
        "debian_zlib1_dll_sha256": raw_sha256(RB / "deps/deb_zlib/zlib1.dll"),
        "zlib_1_3_1_tar_gz_sha256": raw_sha256(RB / "deps/zlib-1.3.1.tar.gz"),
        "repo_head_commit": "3325857e3912612acb6aaf807daf47a974d94ada",
    },
    "environment": {
        "python_venv": "3.12.10",
        "packages": {"unicorn": "2.1.4", "capstone": "5.0.9", "pefile": "2024.8.26", "pytest": "9.2.0", "numpy": "2.5.5", "olefile": "0.47"},
        "msvc": "14.44.35207 (cl.exe, ml64.exe, dumpbin.exe)",
        "winlibs_gcc": "14.2.0 (MinGW-w64 x86_64-ucrt-posix-seh r2)",
        "binutils_objdump": "2.43.1",
        "llvm_winlibs": "19.1.1 (DLLs/import libs only; C++ headers omitted so encode_llvm19_x86.cpp cannot compile on WinLibs alone)",
        "unavailable_external_deps": [
            "Linux llvm-19-dev headers + libLLVMX86CodeGen.a (for encode_llvm19_x86.cpp)",
            "mono-2.0-bdwgc.dll (sha256 9fa3acd4...)",
            "Wine 10 ntdll.dll",
            "Intel XED kit (external)",
        ],
    },
    "track_a_runtime_validation": {
        "unit_tests_pytest": {
            "total": 266,
            "passed": 264,
            "failed": 2,
            "subtests_passed": 286,
            "duration_s": 1.88,
            "failing_tests": [
                "ibot/tests/test_decode_apo_config.py::DecodeApoConfigTests::test_scan_and_summarize_synthetic_esif_lzma_alone_container",
                "ibot/tests/test_decode_apo_config.py::DecodeApoConfigTests::test_cli_execution_writes_summary_json_and_dumped_segments",
            ],
            "failure_root_cause": "compress_lzma_alone_segment(..., explicit_uncompressed_size=True) overwrites bytes 5..12 with explicit <Q length without removing the EOS marker emitted by Python lzma.compress(FORMAT_ALONE), causing lzma.LZMADecompressor to raise LZMAError('Corrupt input data') on segments 1 and 2 of the synthetic test container. Real apo.config decodes all 21/21 segments cleanly (exit=0).",
        },
        "cli_tools_against_real_binaries": {
            "decode_apo_config.py": {
                "exit_code": 0,
                "segment_count": apo["segment_count"],
                "ibt_supported_segments_1based": apo["ibt_supported_segments"],
                "ibt_supported_segments_0based": [i - 1 for i in apo["ibt_supported_segments"]],
                "canceled_sku_hits": apo["canceled_sku_forensic_hits"],
                "matches_canonical": apo["matches_canonical_ippp_26_08_100_3"],
            },
            "audit_ibtpgo_binary_anatomy.py": {
                "default_unicorn_mode": "FAIL (UC_ERR_READ_UNMAPPED at RVA 0x34011 reading logger ptr at 0x1bf3e20 because script only maps 4 pages around 0x34000)",
                "no_unicorn_mode_exit_code": 0,
                "full_pe_map_independent_unicorn_0x34000": "PASS (57/57 vectors, 0 mismatches, logger ptr 0x1bf3e20 -> 0x1821cf7e8)",
                "sections": anat["section_count"],
                "exports": anat["export_count"],
                "imports": anat["import_count"],
                "pdata_total": anat["pdata"]["total_entries"],
                "pdata_roots": anat["pdata"]["root_functions"],
                "pdata_chained": anat["pdata"]["chained_fragments"],
                "rtti_type_descriptors": anat["rtti"]["type_descriptor_count"],
                "rtti_type_descriptors_sha256": anat["rtti"]["type_descriptors_sha256"],
                "rtti_vtables": anat["rtti"]["vtable_count"],
                "rtti_vtables_sha256": anat["rtti"]["vtables_sha256"],
            },
            "check_translated_handler_unwind.py": {
                "exit_code": 0,
                "cleanroom_matrix": seh["cleanroom_matrix"],
                "pe_seh_inspection": seh["pe_seh_inspection"],
            },
            "audit_intel_pass_dispatch.py": {"exit_code": 0},
            "audit_intel_pass_dispatch_model.py": {"exit_code": 0},
            "audit_intel_compiler_application_presets.py": {"exit_code": 1, "reason": "Requires external mono-2.0-bdwgc.dll (sha256 9fa3acd4...)"},
        },
        "bit_for_bit_evidence_diffs": evidence_diffs,
        "real_ibtpgo64_zlib_branch_rate": br,
        "real_ibtpgo64_extra_zlib": extra,
        "instrumented_zlib_1_3_1_verification": {
            "all_12_streams_match_zlib_branch_rate_json": True,
            "total_decisions": 1861,
            "skips": 1694,
            "shifts": 167,
            "first_1129_shifts": 1,
            "remaining_732_shifts": 166,
            "outcome_sequence_sha256": "9e1d7f2081b4822441e4de56df9604a217c5345a963eefe2d9045b423d227362",
            "per_input_level": {
                "text": {"L1": "0/27", "L6": "0/27", "L9": "1/28 (max_dec=87)"},
                "high_entropy": {"L1": "0/261", "L6": "0/261", "L9": "0/261"},
                "mixed": {"L1": "0/264", "L6": "88/320 (82 zero, 6 ran, max=8)", "L9": "78/412 (1 zero, 77 ran, max=97)"},
            },
            "never_ran_decrement_count": 1468,
            "candidate_33rd": {
                "copies_30_183B": {"normal_bytes": 48, "always_allow_128_bytes": 48},
                "copies_31_187B": {"normal_bytes": 49, "always_allow_128_bytes": 48},
            },
        },
        "native_windows_real_intel_zlib_verification": {
            "intel_11910_6B_all_12_streams_identical": True,
            "intel_11911_43B_all_12_streams_identical": True,
            "os_mutation": False,
            "kpe_apo_sys_installed": False,
        },
    },
    "track_b_core0_pcore_benchmarks": {
        "system_topology_summary": {
            "cpu_brand": topo["brand"],
            "cpuid_signature": topo["cpuid_signature_hex"],
            "family_model_stepping": f"{topo['family']}/{topo['model_hex']}/{topo['stepping']}",
            "is_hybrid": topo["is_hybrid"],
            "lp0_is_pcore": topo["lp0_summary"]["is_pcore"],
            "lp0_efficiency_class": topo["lp0_summary"]["efficiency_class"],
            "lp0_cpuid_1a_core_type": topo["lp0_summary"]["cpuid_1a_core_type_hex"],
            "lp0_smt": False,
            "nominal_tsc_hz": topo["cpuid_0x15"]["computed_tsc_hz"],
            "qpc_freq_hz": topo["qpc_freq_hz"],
            "os_build": topo["os"]["build"],
            "ram_gib": topo["ram_gib"],
            "power_scheme": "Balanced (381b4222-f694-41f0-9685-ff5bb260df2e)",
        },
        "register_equivalence_check": {
            "core_combinations": 524288,
            "extra_edge_cases": 98,
            "all_4_variants_passed": True,
        },
        "csv_integrity": {
            "core0_benchmarks_csv_rows": len(rows),
            "core0_benchmarks_non_lp0_rows": sum(1 for r in rows if r["cpu_before"] != "0" or r["cpu_after"] != "0"),
            "core0_zlib_benchmarks_csv_rows": len(zrows),
            "core0_zlib_benchmarks_non_lp0_rows": sum(1 for r in zrows if r["cpu_before"] != "0" or r["cpu_after"] != "0"),
            "core0_real_intel_zlib_csv_rows": len(rirows),
            "core0_real_intel_zlib_non_lp0_rows": sum(1 for r in rirows if r["cpu_before"] != "0" or r["cpu_after"] != "0"),
        },
        "independent_throughput_ns": indep_order_summary,
        "shift_frequency_sweep_ns": sweep_summary,
        "dependent_pointer_chase_ns": dep_summary,
        "shuffle_periodicity_sanity_check_ns": {
            "per_copy_1861_shuffled": {"exp_chk": "0x5267400", "Branch": 0.897, "Intel": 1.164, "SETAE": 0.788, "BMI2": 0.531},
            "global_59552_shuffle_no_period": {"exp_chk": "0x5267400", "Branch": 0.958, "Intel": 1.179, "SETAE": 0.790, "BMI2": 0.527},
        },
        "gcc_14_2_0_zlib_compress2_us": gcc_zlib_summary,
        "real_intel_ibtpgo64_zlib1_compress2_us": real_intel_zlib_summary,
    },
}

out_path = RB / "runtime_validation_results.json"
out_path.write_text(json.dumps(result, indent=2) + "\n")
print("WROTE:", out_path)
print("all_measured_branches discovered_ref_linked_sha256:", am_ref_sha, "match:", extra["all_measured_branches"]["linked_sha256_match"], "ref_regions_total:", extra["all_measured_branches"]["ref_regions_total"])
print("7/7 evidence exact SHA matches:", all(v["lf_sha256_exact_match"] for v in evidence_diffs.values()))
