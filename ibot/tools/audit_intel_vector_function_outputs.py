"""Compare complete vectorizer function outputs derived from decoded, call-free x86 code."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn.x86_const import UC_X86_REG_RIP

from ibot.reference.vector_call_outputs import RETURN_REGISTERS
from ibot.reference.vector_exit_values import ExitPhi, exported_registers, function_exit_values
from ibot.reference.vector_lift_operands import llvm_lift_tables
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_vector_lift_values import ValueProbe, audit as compiled, compare_graph
from .audit_intel_vectorizer_deferred_joins import SETTLED
from .audit_intel_x86_shortening import RETURN
from .llvm19_mc import build_encoder


def finish_outputs(p, abstract, blocks, edges, model, ids):
    p.machine.emu_start(SETTLED, RETURN, count=5_000_000)
    assert p.machine.reg_read(UC_X86_REG_RIP) == RETURN
    return check_outputs(p, abstract, blocks, edges, model, ids)


def check_outputs(p, abstract, blocks, edges, model, ids):
    walk = tuple(model)
    successors = {b: edges[b] for b in walk}
    outputs = function_exit_values(walk, successors, {b: model[b].exit for b in walk})
    exports = exported_registers(outputs, model[walk[0]].entry, RETURN_REGISTERS)
    native = p.read_vector(abstract + 0xB8)
    merges, witnesses = [], {}
    for r, (expected, node) in enumerate(zip(outputs, native, strict=True)):
        if isinstance(expected, ExitPhi):
            merges.append(node)
            sources = tuple(blocks[b] for b, _ in expected.incoming)
            assert p.read_vector(node + 0x68) == sources
            assert p.read_vector(node + 0x1B8) == (r,) * len(sources)
            assert p.get(node + 0x110, "2I") == (r, r) and p.get(node + 0x28, "Q") == (0,)
            assert p.get(node + 0x60, "B") == p.get(node + 0x178, "B") == (1,)
            values = []
            for slot, (_, value) in zip(p.operand_slots(node), expected.incoming, strict=True):
                source, = p.get(slot, "Q")
                assert ids[source] == value and slot in p.uses(source)
                values.append(source)
            assert p.get(node + 8, "Q") == p.get(values[-1] + 8, "Q")
            witnesses[p.names[r]] = expected.incoming
        else:
            assert ids[node] == expected, (r, ids[node], expected)
    assert p.read_vector(abstract + 0xE8) == tuple(merges)
    mask, = p.get(abstract + 0x70, "Q")
    assert p.get(mask, f"{WORD_COUNT}Q") == words(exports)
    return dict(exits=[b for b in walk if not edges[b]], registers=len(outputs), merges=len(merges),
                merge_inputs=sum(len(v) for v in witnesses.values()), exports=[p.names[r] for r in exports],
                incoming=witnesses)


def exit_controls(vendor, tables):
    controls = {}
    for form in ("two_definitions", "one_definition", "shared_definition", "no_exit"):
        p = ValueProbe(vendor)
        write32 = p.row("MOV32rr", 12, "EAX", "R8D")
        write64 = p.row("MOV64rr", 20, "RAX", "R9")
        if form == "no_exit":
            edges, parents = ((1,), (1,)), ((), (0, 1))
            rows = ((write32,), (p.row("ADD64rr", 20, "RAX", "RAX", "RCX"),))
        else:
            edges, parents = ((1, 2), (), ()), ((), (0,), (0,))
            if form == "shared_definition":
                rows = ((write32,), (), ())
            else:
                rows = ((), (write32,), (write64,) if form == "two_definitions" else ())
        controls[form] = compare_graph(p, tables, edges, parents, lambda _: rows, recover=True, finish=finish_outputs)
    return controls


def audit(dll, directory, tool):
    result = compiled(dll, directory, tool, recover=True, finish=finish_outputs)
    result["exit_controls"] = exit_controls(pefile.PE(str(dll), fast_load=True), llvm_lift_tables(tool))
    totals = Counter()
    for case in result["compiled"].values():
        row = case["function_outputs"]
        totals.update(register_values=row["registers"], output_merges=row["merges"], merge_inputs=row["merge_inputs"],
                      exports=len(row["exports"]))
    result["compiled_output_totals"] = dict(totals)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
