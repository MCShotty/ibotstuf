"""Run the REAL extracted ibtpgo64.dll + trace-agent.exe + exact Debian zlib1.dll
for:
  1) zlib-compilation profile identity & BTF0 verification
  2) zlib branch-rate threshold (11,910 vs 11,911 misses) directly in Intel's native pass & writer
  3) exact 43-byte conditional shift bytes & linked output SHA-256 verification
  4) dump the REAL Intel-translated linked images for native Core 0 P-Core execution & benchmarking!

NOTE: Does NOT require LLVM 19.1.7 headers because we execute Intel's real compiled ibtpgo64.dll
directly and compare its outputs against the committed evidence JSONs!
"""
import gc
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
sys.path.insert(0, str(REPO))

import capstone
import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.tools import audit_intel_zlib_compilation as z
from ibot.tools import audit_package_mono_image_writer as writer
from ibot.tools.audit_intel_mispredict_admission import OPTIONS, REWRITE
from ibot.tools.audit_intel_mispredict_stages import METHODS
from ibot.tools.audit_intel_zlib_alignment_retention import controlled_profiles
from ibot.tools.audit_intel_zlib_branch_conversion import run_compression
from ibot.tools.audit_intel_zlib_branch_rate import SHIFT
from ibot.tools.audit_package_mono_early_cfg import EarlyBlocks, decoded
from ibot.tools.audit_package_mono_module_discovery import BASES, EVIDENCE, independent_decode
from ibot.tools.audit_package_mono_optimization_passes import run_passes
from ibot.tools.audit_package_btf0 import AgentProfileProbe

DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll")
AGENT = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\SKR\trace-agent.exe")
ZLIB = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\deps\deb_zlib\zlib1.dll")
OUT_DIR = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\regenerated_evidence")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_intel_only(image, module, raw, section, wire, decoded_funcs, loaded, owner, branch_head_rva, expect_misses):
    p, discovery, before = z.initialize_compiler(image, module, raw, section, wire, decoded_funcs, loaded)
    ctx, = p.get(writer.FRAME + 0x820, "Q")
    functions = writer.binary_functions(p, ctx)
    sites = json.loads((EVIDENCE / "pass-sequence.json").read_bytes())["pass_sites"]
    (entry, end), = ((int(k), v["return_rva"]) for k, v in sites.items() if v["name"] == "IBTMispredictOpt")
    workers = {row[2]: row[0] for row in METHODS}
    options = {k: p.get(p.base + opt.storage, "B" if opt.width == 1 else "I")[0] for k, opt in OPTIONS.items()}
    report = dict(default_options=options, stages=[], rewrites=0)
    capture = before_cfg = None

    def observe(vm, pc, size, site):
        nonlocal capture, before_cfg
        if site == entry:
            capture = EarlyBlocks(p, image)
            before_cfg = decoded(capture.snapshot(), capture.preserve_nops)
        elif site == end:
            capture.register_blocks()
            after_cfg = decoded(capture.snapshot(), capture.preserve_nops)
            fn, _, metadata = before_cfg[owner]
            head, = (b for b in fn.blocks if owner + metadata[b.label][2] == branch_head_rva)
            taken, fall = head.successors
            report.update(
                head_count=head.count,
                taken_samples=taken.samples,
                taken_misses=taken.misses,
                fallthrough_samples=fall.samples,
                blocks_before=len(fn.blocks),
                blocks_after=len(after_cfg[owner][0].blocks),
                compared_functions=len(before_cfg),
            )
        elif site == REWRITE:
            report["rewrites"] += 1
        else:
            report["stages"].append(workers[site])

    def execute():
        p.watch((entry, end, REWRITE, *workers), observe)
        p.run(writer.DISPATCH_START, writer.DISPATCH_RETURN)

    passes = run_passes(p, image, ctx, before["compiler"]["dispatch_input"], execute=execute)
    assert all(not step["returned_error"] for step in passes["passes"])
    meta = p.output_metadata
    capacity = (section.Misc_VirtualSize + 4095) & -4096
    p.vm.mem_map(p.output, capacity, UC_PROT_READ | UC_PROT_WRITE)
    p.run(writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    lo, hi = writer.vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi - lo))
    ranks_data, ranks = writer.layout_fields(p, functions)
    records = writer.function_records(p, meta, len(body), ranks)
    layout, local_summary = writer.relocation_rows(p, meta, 0xf0)
    external, external_summary = writer.relocation_rows(p, meta, 0xd8)
    linked = writer.relocate(p, meta, body, layout, external)
    image_bytes = linked
    out_rva = p.output - loaded
    return {
        "loaded_base": hex(loaded),
        "output_rva": out_rva,
        "output_va": hex(p.output),
        "image_bytes_len": len(image_bytes),
        "unlinked_sha256": sha(body),
        "linked_sha256": sha(image_bytes),
        "native_pass": report,
        "functions_count": len(functions),
        "raw_image_bytes": image_bytes,
        "records_rows": records["rows"],
        "passes": [s["name"] for s in passes["passes"]],
    }


def main():
    raw_dll = DLL.read_bytes()
    raw_agent = AGENT.read_bytes()
    raw_zlib = ZLIB.read_bytes()
    assert sha(raw_dll) == z.REFERENCE_SHA256
    assert sha(raw_zlib) == z.MODULE_SHA256

    image, module, raw, section, decoded_funcs = z.program_inputs(DLL, ZLIB)
    # Build verified wire profile directly (host Python zlib is 1.3.1 vs repo's 1.3.2)
    workload, branches, intervals = z.measure_workload(raw, z.PROFILE_BASES[0])
    wire = write_file_hash_profile(z.MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    prior_zc = json.loads((z.EVIDENCE / "zlib-compilation.json").read_bytes())
    assert sha(wire) == prior_zc["profile_sha256"]
    print(f"WIRE PROFILE SHA-256 EXACT MATCH: {sha(wire)} (host_zlib={workload['host_zlib']} vs repo={prior_zc['measured_workload']['host_zlib']})")
    ident = z.profile_identity(image, pefile.PE(data=raw_agent, fast_load=True), wire, raw)
    print("PROFILE IDENTITY VERIFIED:", ident["branch_rows"], "branches,", ident["interval_rows"], "intervals")

    ref_br = json.loads((EVIDENCE / "zlib-branch-rate.json").read_bytes())
    summary = {
        "dll_sha256": sha(raw_dll),
        "agent_sha256": sha(raw_agent),
        "zlib_sha256": sha(raw_zlib),
        "profile_identity": ident,
        "branch_rate_results": {},
        "all_exact_match": True,
    }

    for misses in (11_910, 11_911):
        source, profiles = controlled_profiles(module, raw, (misses,), branch=SHIFT.branch)
        ctrl_wire = profiles[misses]
        ref_r = ref_br["results"][str(misses)]
        print(f"\n=== Running REAL ibtpgo64.dll for {misses} misses ===")
        # Run at BASES[0] = 0x241b90000
        res = run_intel_only(image, module, raw, section, ctrl_wire, decoded_funcs, BASES[0], SHIFT.head, SHIFT.head, misses)
        img_bytes = res.pop("raw_image_bytes")
        records_rows = res.pop("records_rows")
        (OUT_DIR / f"zlib_intel_{misses}_linked.bin").write_bytes(img_bytes)
        (OUT_DIR / f"zlib_intel_{misses}_records.json").write_text(json.dumps(records_rows, indent=2))

        # Locate the exact translated region inside img_bytes!
        prefix = module.get_data(SHIFT.prefix_start, SHIFT.branch - SHIFT.prefix_start)
        join_prefix = module.get_data(0x2a13, 7)
        assert img_bytes.count(prefix) == 1, f"prefix count = {img_bytes.count(prefix)}"
        cond = img_bytes.index(prefix) + len(prefix)
        join = img_bytes.index(join_prefix, cond, cond + 120)
        region_hex = img_bytes[cond:join].hex()
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        insns = [f"{i.mnemonic} {i.op_str}" for i in cs.disasm(img_bytes[cond:join], cond)]

        # Also compare against committed evidence!
        exp_linked_sha = ref_r["linked_sha256"]
        exp_img_len = ref_r["writer"]["image_bytes"]
        exp_region_hex = ref_r["linked_region"]["x64"]
        exp_blocks_before = ref_r["native_pass"]["blocks_before"]
        exp_blocks_after = ref_r["native_pass"]["blocks_after"]
        exp_rewrites = ref_r["native_pass"]["rewrites"]

        linked_match = (res["linked_sha256"] == exp_linked_sha)
        len_match = (res["image_bytes_len"] == exp_img_len)
        region_match = (region_hex == exp_region_hex)
        blocks_match = (
            res["native_pass"]["blocks_before"] == exp_blocks_before
            and res["native_pass"]["blocks_after"] == exp_blocks_after
            and res["native_pass"]["rewrites"] == exp_rewrites
        )

        # Locate owner's hot range in records_rows ([orig_rva, ..., hot_start, hot_end, ...])
        owner_row, = (r for r in records_rows if r[0] == SHIFT.head)
        hot_span = (owner_row[3], owner_row[4])
        comp = run_compression(
            raw, module, BASES[0], SHIFT.head, 0x2a13, SHIFT,
            body=img_bytes, output_rva=res["output_rva"], hot=hot_span
        )
        res["hot_span"] = list(hot_span)
        # Note run_compression returns (execution, compression, region) or dict - check!
        print(f"  image_bytes={res['image_bytes_len']} (exp {exp_img_len}, match={len_match})")
        print(f"  linked_sha256={res['linked_sha256']} (match={linked_match})")
        print(f"  blocks={res['native_pass']['blocks_before']}->{res['native_pass']['blocks_after']} rewrites={res['native_pass']['rewrites']} (match={blocks_match})")
        print(f"  region ({len(img_bytes[cond:join])} B): {region_hex} (match={region_match})")
        print(f"  insns: {insns}")
        print(f"  run_compression keys/type: {type(comp).__name__}")
        res["region_offset"] = cond
        res["region_join_offset"] = join
        res["region_len"] = join - cond
        res["region_x64"] = region_hex
        res["region_insns"] = insns
        res["expected_linked_sha256"] = exp_linked_sha
        res["expected_image_bytes_len"] = exp_img_len
        res["expected_region_x64"] = exp_region_hex
        res["linked_sha256_match"] = linked_match
        res["image_bytes_len_match"] = len_match
        res["region_x64_match"] = region_match
        res["blocks_match"] = blocks_match
        res["compression_check"] = comp
        summary["branch_rate_results"][str(misses)] = res
        if not (linked_match and len_match and region_match and blocks_match):
            summary["all_exact_match"] = False
        gc.collect()

    out_path = OUT_DIR / "real_ibtpgo_zlib_branch_rate.json"
    out_path.write_text(json.dumps(summary, indent=2, default=str) + "\n")
    print(f"\nSaved {out_path} | all_exact_match={summary['all_exact_match']}")


if __name__ == "__main__":
    main()
