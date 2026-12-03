"""Run decoded callee and loop admission through byte-level reconstruction of a second numerical loop."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.vector_lift_operands import llvm_lift_tables
from .audit_intel_compiled_read_reconstruction import MODES, programs
from .audit_intel_compiled_vectorizer_admission import SOURCE, digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_callee_screen import assembly, modify_helper
from .audit_intel_vector_carried_filter import predict_selected_loop
from .audit_intel_vector_result_consumers import linked_models
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags


def sibling_decisions(tables, roots, opcodes, flags, hp, fp, helper_rva, caller_rva, image, cs):
    scan = hp.screen_callee(flags)
    selection = fp.select_loops(flags, opcodes, {helper_rva} if scan.admitted else set())
    filters = {}
    if selection.blocks:
        h, f, graph = linked_models(tables, hp, fp, helper_rva, caller_rva)
        for b in selection.blocks:
            _, _, _, filters[b] = predict_selected_loop(hp, fp, h, f, graph, image, cs, roots, opcodes, flags, members=(b,))
    return scan, selection, filters


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    tables, flags = llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    regs = {name: int(number) for number, name in (line.split() for line in names)}
    roots = {name: tables[0][number] for name, number in regs.items()}
    reread = assembly("movl offsets(%%rip), %%r11d")
    variants = (("original", 16, 0, ""), ("register_lea", 16, 8, assembly("leaq 4(%%rbx), %%r11")),
                ("rip_lea", 16, 8, assembly("leaq offsets+4(%%rip), %%r11")),
                ("duplicate_integer", 15, 15, reread), ("extra_integer", 16, 16, reread),
                ("pointer_load", 16, 8, assembly("movl (%%rbx), %%r11d")))
    results, totals = {}, Counter()
    for name, loads, at, statement in variants:
        work = directory / name
        work.mkdir()
        kernel = work / SOURCE.name
        kernel.write_text(SOURCE.read_text())
        modify_helper(kernel, at, statement)
        screens = []

        def admit(hp, fp, helper_rva, caller_rva, image, cs):
            screen, selection, filters = sibling_decisions(tables, roots, opcodes, flags, hp, fp, helper_rva, caller_rva, image, cs)
            screens.append(screen)
            return selection, filters

        result = programs(vendor, work, tool, "rsi", "r10", regs, kernel_source=kernel, helper_loads=loads, admission=admit)
        assert len(screens) == len(MODES) and len(set(screens)) == 1
        result["callee_screen"] = screens[0]._asdict()
        for mode, case in result["cases"].items():
            for out in case["outputs"]:
                assert out["direct_calls"] == 3 and out["packed_loads"] == len(case["lowered"])
            totals.update(callers=1, candidates=len(case["selected"]), lowered_loops=len(case["lowered"]),
                          gate_returns=sum(len(returns) for _, returns in case["filter_returns"]),
                          compared_blocks=len(case["block_and_edge_profiles"]), placements=len(case["outputs"]),
                          matched_bytes=sum(out["matched_bytes"] for out in case["outputs"]))
        totals.update(images=1, hardware_calls=result["hardware_calls"],
                      eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        results[name] = result
    # Linking can move the function. Its arithmetic, reads and local branches must stay identical.
    for mode in MODES:
        assert len({v["cases"][mode]["source_sha256_without_call_displacements"] for v in results.values()}) == 1
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), variants=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
