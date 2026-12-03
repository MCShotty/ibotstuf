"""Follow a stack-using leaf through call admission, HFSort clustering and final call relocation."""

from collections import Counter
from pathlib import Path

from .audit_intel_independent_call_placement import compile_call_profile, measure_workloads, order_and_finish, run_cli
from .audit_intel_independent_pe_inlining import PLACEMENTS, host_checks, trace_caller, write_callers
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_package_btf0 import TRACE_AGENT_SHA256


FIXTURE = Path(__file__).with_name("fixtures") / "independent_stack_leaf.S"
WORKLOADS = ((12, 4), (12, 5), (12, 113), (12, 114), (12, 115), (21, 199), (21, 200))


def place_call(translator, image, worker, public, graphs, modeled, describe, functions, source, module, tool, directory):
    outer, leaf = functions
    final, result, arcs = order_and_finish(translator, image, worker, public, graphs, modeled, describe, functions, module)
    indices, sequence = result["indices"], result["writer_order"]
    retained = leaf in module
    entries, outputs = [], []
    for location in PLACEMENTS:
        written = write_callers(translator, tool, worker.opcodes, modeled, final, source, functions, module, location,
                                placement_indices=indices)
        assert tuple(sorted(module, key=lambda a: written.extents[a][0])) == sequence
        traces = {}
        for address in sequence:
            offset, _ = written.extents[address]
            trace = trace_caller(image, address, leaf, location, written.code, offset)
            traces[address] = trace
            assert trace["instructions"] == (8 if address == outer else 4)
            assert trace["source_leaf_entries"] == (address == outer and not retained)
            entries.append((address, location, written.code, offset))
        assert len(written.original_fixups) == int(not retained) and len(written.local_fixups) == int(retained)
        call, = (pc for pc, op in traces[outer]["trace"] if op == "call")
        call_offset = call - location
        assert written.unrelocated[call_offset:call_offset + 5] == bytes.fromhex("e800000000")
        target = location + written.extents[leaf][0] if retained else leaf
        displacement = int.from_bytes(written.code[call_offset + 1:call_offset + 5], "little", signed=True)
        assert call + 5 + displacement == target
        assert [pc for pc, _ in traces[outer]["trace"]][2] == target
        outputs.append(dict(placement=location, unrelocated=written.unrelocated.hex(), code=written.code.hex(),
                            extents=written.extents, local_fixups=written.local_fixups, original_fixups=written.original_fixups,
                            call_offset=call_offset, call_displacement=displacement, executed_target=target, traces=traces))
    return dict(**result, arcs=[arc._asdict() for arc in arcs], outputs=outputs,
                hardware=host_checks(directory, image, entries, home_writers={leaf}))


def run_profile(outer_calls, independent_calls, dll, agent, directory, tool):
    (outer, leaf), case = compile_call_profile(outer_calls, independent_calls, dll, agent, directory, tool,
                                              fixture=FIXTURE, placement_check=place_call)
    placed, inlining = case["placement"], case["inlining"]
    assert not inlining["clones"] and inlining["before"] == inlining["after"]
    nodes = {node["rva"]: (node["samples"], node["bytes"]) for node in placed["nodes"]}
    caller_samples, leaf_samples = case["profile"]["hottest_block_counts"]
    assert nodes[outer] == (caller_samples, 14)
    if leaf in nodes:
        assert nodes[leaf] == (leaf_samples, 12) and inlining["before"][-1] == (11, True)
        assert placed["arcs"] == [dict(caller=0, callee=1, weight=caller_samples,
                                       probability=caller_samples / leaf_samples, average_offset=4)]
        if 10 * caller_samples >= leaf_samples:
            assert placed["clusters"] == [[outer, leaf]] and placed["writer_order"] == (outer, leaf)
        else:
            assert placed["clusters"] == [[leaf], [outer]] and placed["writer_order"] == (leaf, outer)
    else:
        assert leaf_samples == 20 and not placed["arcs"] and placed["writer_order"] == (outer,)
    return case


def audit(dll, agent, directory, tool):
    cases = measure_workloads(dll, agent, directory, tool, WORKLOADS, run_profile)
    totals = Counter()
    for case in cases:
        placement = case["placement"]
        hardware = placement["hardware"]
        totals.update(profiles=1, measured_entries=case["profile"]["observed_returns"],
                      host_return_checks=hardware["result_checks"], home_slot_checks=hardware["home_slot_checks"],
                      observed_argument_stores=hardware["observed_argument_stores"])
        for output in placement["outputs"]:
            totals.update(placed_sections=1, matched_bytes=len(bytes.fromhex(output["code"])),
                          local_calls=len(output["local_fixups"]), source_calls=len(output["original_fixups"]))
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    run_cli(audit, __doc__)
