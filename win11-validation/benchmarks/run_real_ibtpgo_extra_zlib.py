"""Execute REAL extracted ibtpgo64.dll on:
  1) zlib-branch-conversion.json (RVA 0x121ad, 9,999 vs 10,000 misses -> 46-byte sequence)
  2) zlib-all-measured-branches.json (292 regions -> 26 entered 9 stages -> 18 rewritten)
"""
import gc
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
sys.path.insert(0, str(REPO))

import capstone
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.tools import audit_intel_zlib_compilation as z
from ibot.tools import audit_package_mono_image_writer as writer
from ibot.tools.audit_intel_mispredict_admission import REWRITE
from ibot.tools.audit_intel_mispredict_stages import METHODS
from ibot.tools.audit_intel_zlib_alignment_retention import controlled_profiles
from ibot.tools.audit_intel_zlib_all_measured_branches import measured_profile
from ibot.tools.audit_intel_zlib_branch_conversion import ADD_AND_MOVE
from ibot.tools.audit_intel_zlib_instruction_regions import pass_range
from ibot.tools.audit_package_mono_early_cfg import EarlyBlocks, decoded
from ibot.tools.audit_package_mono_module_discovery import BASES, EVIDENCE
from ibot.tools.audit_package_mono_optimization_passes import run_passes
from ibot.tools.decoded_region_observation import observe_regions

DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll")
ZLIB = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\deps\deb_zlib\zlib1.dll")
OUT = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\regenerated_evidence\real_ibtpgo_extra_zlib.json")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def run_pass_and_link(image, module, raw, section, wire, decoded_funcs, loaded, hook_fn=None):
    p, discovery, before = z.initialize_compiler(image, module, raw, section, wire, decoded_funcs, loaded)
    ctx, = p.get(writer.FRAME + 0x820, "Q")
    def execute():
        if hook_fn is not None:
            hook_fn(p, image)
        p.run(writer.DISPATCH_START, writer.DISPATCH_RETURN)
    passes = run_passes(p, image, ctx, before["compiler"]["dispatch_input"], execute=execute)
    assert all(not s["returned_error"] for s in passes["passes"])
    meta = p.output_metadata
    capacity = (section.Misc_VirtualSize + 4095) & -4096
    p.vm.mem_map(p.output, capacity, UC_PROT_READ | UC_PROT_WRITE)
    p.run(writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    lo, hi = writer.vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi - lo))
    layout, _ = writer.relocation_rows(p, meta, 0xf0)
    external, _ = writer.relocation_rows(p, meta, 0xd8)
    linked = writer.relocate(p, meta, body, layout, external)
    return linked, sha(linked)


def main():
    image, module, raw, section, decoded_funcs = z.program_inputs(DLL, ZLIB)
    ref_bc = json.loads((EVIDENCE / "zlib-branch-conversion.json").read_bytes())
    ref_am = json.loads((EVIDENCE / "zlib-all-measured-branches.json").read_bytes())

    out = {"branch_conversion_0x121ad": {}, "all_measured_branches": {}}

    # 1. 0x121ad: 9,999 vs 10,000 misses (46-byte sequence)
    _, profiles = controlled_profiles(module, raw, (9_999, 10_000), branch=ADD_AND_MOVE.branch)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for m in (9_999, 10_000):
        linked, lsha = run_pass_and_link(image, module, raw, section, profiles[m], decoded_funcs, BASES[0])
        ref_r = ref_bc["results"][str(m)]
        exp_sha = ref_r["linked_sha256"]
        exp_hex = ref_r["linked_region"]["x64"]
        off = ref_r["linked_region"]["offset"]
        joff = ref_r["linked_region"]["join_offset"]
        rhex = linked[off:joff].hex()
        cond, join = off, joff
        out["branch_conversion_0x121ad"][str(m)] = {
            "image_bytes": len(linked),
            "expected_image_bytes": ref_r["writer"]["image_bytes"],
            "linked_sha256": lsha,
            "expected_linked_sha256": exp_sha,
            "linked_sha256_match": lsha == exp_sha,
            "region_len": join - cond,
            "region_x64": rhex,
            "expected_region_x64": exp_hex,
            "region_x64_match": rhex == exp_hex,
            "instructions": [f"{i.mnemonic} {i.op_str}" for i in cs.disasm(linked[cond:join], cond)],
        }
        print(f"0x121ad {m}: len={len(linked)} sha_match={lsha==exp_sha} region_len={join-cond} region_match={rhex==exp_hex}", flush=True)
        gc.collect()

    # 2. All measured branches (inflated misses -> 292 regions, 26 entered 9 stages, 18 rewritten)
    print("Starting measured_profile(zero_miss=False)...", flush=True)
    _, _, wire_am = measured_profile(module, raw, zero_miss=False)
    print(f"measured_profile ready ({len(wire_am)} B, sha={sha(wire_am)[:16]}), starting ibtpgo64.dll...", flush=True)
    p, discovery, before = z.initialize_compiler(image, module, raw, section, wire_am, decoded_funcs, BASES[0])
    ctx, = p.get(writer.FRAME + 0x820, "Q")
    observed = {}
    def run_obs():
        start, end = pass_range()
        p.run(writer.DISPATCH_START, start)
        capture = EarlyBlocks(p, image)
        obs = observe_regions(p, capture, start, end)
        p.run(start, end)
        observed.update(obs() if callable(obs) else obs)
        p.run(end, writer.DISPATCH_RETURN)
    # Simpler: count directly using entry/end/stage/REWRITE hooks!
    sites = json.loads((EVIDENCE / "pass-sequence.json").read_bytes())["pass_sites"]
    (entry, end), = ((int(k), v["return_rva"]) for k, v in sites.items() if v["name"] == "IBTMispredictOpt")
    workers = {row[2]: row[0] for row in METHODS}
    stage_runs = []
    rewrites = 0
    region_checks = 0
    def simple_obs(vm, pc, size, site):
        nonlocal rewrites, region_checks
        if site == REWRITE:
            rewrites += 1
        elif site == workers[0] if isinstance(workers, list) else site in workers:
            name = workers[site]
            stage_runs.append(name)
            if name == "LegalityCheck":
                region_checks += 1
    p2, discovery2, before2 = z.initialize_compiler(image, module, raw, section, wire_am, decoded_funcs, BASES[0])
    ctx2, = p2.get(writer.FRAME + 0x820, "Q")
    def exec2():
        p2.watch((REWRITE, *workers), simple_obs)
        p2.run(writer.DISPATCH_START, writer.DISPATCH_RETURN)
    passes2 = run_passes(p2, image, ctx2, before2["compiler"]["dispatch_input"], execute=exec2)
    meta2 = p2.output_metadata
    cap2 = (section.Misc_VirtualSize + 4095) & -4096
    p2.vm.mem_map(p2.output, cap2, UC_PROT_READ | UC_PROT_WRITE)
    p2.run(writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    lo2, hi2 = writer.vector_bounds(p2, meta2 + 0x20, 1)
    body2 = bytes(p2.vm.mem_read(lo2, hi2 - lo2))
    lay2, _ = writer.relocation_rows(p2, meta2, 0xf0)
    ext2, _ = writer.relocation_rows(p2, meta2, 0xd8)
    linked2 = writer.relocate(p2, meta2, body2, lay2, ext2)
    ref_am_stages = ref_am.get("result", ref_am)
    exp_sha2 = ref_am_stages.get("linked_sha256")
    # Count sequences of 9 stages
    legality_cnt = sum(1 for n in stage_runs if n == "LegalityCheck")
    movsp_cnt = sum(1 for n in stage_runs if n == "MoveStackPointer")
    out["all_measured_branches"] = {
        "image_bytes": len(linked2),
        "linked_sha256": sha(linked2),
        "expected_linked_sha256": exp_sha2,
        "linked_sha256_match": sha(linked2) == exp_sha2,
        "legality_check_calls": legality_cnt,
        "move_stack_pointer_calls": movsp_cnt,
        "rewrites": rewrites,
        "stage_counts": {s[0]: sum(1 for n in stage_runs if n == s[0]) for s in METHODS},
        "ref_rewrites_count": sum(1 for r in ref_am.get("native_regions", ref_am.get("regions", [])) if isinstance(r, dict) and r.get("installed") is True),
    }
    print(f"all_measured_branches: len={len(linked2)} sha={sha(linked2)[:16]} exp={str(exp_sha2)[:16]} legality={legality_cnt} movsp={movsp_cnt} rewrites={rewrites}")
    print("  stage_counts:", out["all_measured_branches"]["stage_counts"])
    OUT.write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
