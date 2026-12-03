"""Compare a linked callee, its callers, and the exact register snapshots kept by Intel's vectorizer."""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_exit_values import function_exit_values
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, initial_value_graph, recover_value_graph, resolved_call, unresolved_call
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_function_outputs import check_outputs
from .audit_intel_vector_lift_values import check_register_state, operands_and_order, source_rows
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_deferred_joins import FIRST_SWEEP_END, SETTLED, SWEEP
from .audit_intel_vectorizer_lift_calls import CALL_APPLIED
from .audit_intel_vectorizer_lift_order import START_LIFT
from .audit_intel_vectorizer_loop_filter import FILTER
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


@dataclass
class FunctionGraph:
    rva: int
    edges: tuple
    parents: tuple
    rows: list
    decoded: dict
    first: dict
    settled: dict
    passes: tuple
    calls: dict
    outputs: tuple


def predict_function(graph, rva, tables, callees):
    rows = source_rows(graph, int, int)
    calls = {}
    for b, body in enumerate(graph.blocks):
        for i, row in enumerate(body):
            if row.instruction.opcode in ("CALL64pcrel32", "CALL64r", "CALL64m"):
                target = row.direct_target()
                calls[b, i] = callees[target] if target in callees else unresolved_call(b, i)
    return predict_rows(rva, graph.successors, graph.predecessors, rows, tables, calls)


def predict_rows(rva, edges, parents, rows, tables, calls):
    decoded, walk = operands_and_order(tables, edges, rows)
    first = initial_value_graph(walk, parents, {0}, len(tables[0]), decoded, calls=calls)
    settled, passes = recover_value_graph(first, parents, {0}, decoded, calls=calls)
    outputs = function_exit_values(walk, dict(enumerate(edges)), {b: state.exit for b, state in settled.items()})
    return FunctionGraph(rva, edges, parents, rows, decoded, first, settled, passes, calls, outputs)


@dataclass
class NativeFunction:
    model: FunctionGraph
    abstract: int
    blocks: tuple
    external_ids: dict
    snapshots: dict = field(default_factory=dict)
    post_calls: dict = field(default_factory=dict)
    sweep_exits: list = field(default_factory=list)
    ids: dict = field(default_factory=dict)
    report: dict = field(default_factory=dict)


def check_snapshots(p, native, ids, instructions, lifted, *, first):
    model = native.model
    count = 0
    for b, block in lifted.items():
        entries = p.read_tree(p.get(block + 0x78, "Q")[0])
        expected = model.first[b].snapshots
        assert entries.keys() == {instructions[b, i] for i in expected}
        for i, values in expected.items():
            site = b, i
            call = instructions[site]
            snapshot = entries[call]
            assert p.get(call + 0x80, "B") == p.get(snapshot + 0x178, "B") == (1,)
            slots = p.operand_slots(snapshot)
            pointers = tuple(p.get(s, "Q")[0] for s in slots)
            assert tuple(ids[n] for n in pointers) == values, site
            if first:
                native.snapshots[site] = pointers
                predicted = list(values)
                for r, value in model.calls[site].outputs.items():
                    predicted[r] = value
                assert tuple(ids[n] for n in native.post_calls[call]) == tuple(predicted)
            else:
                assert pointers == native.snapshots[site]
                for slot, value in zip(slots, pointers, strict=True):
                    assert slot in p.uses(value)
            count += len(slots)
    return count


def check_lift_phase(p, state, pc):
    model = state.model
    owners = p.read_tree(p.get(state.abstract, "Q")[0])
    walk = tuple(model.first)
    assert p.list_blocks(state.abstract + 0x18, state.blocks) == walk
    lifted = {b: owners[state.blocks[b]] for b in walk}
    if pc in (SWEEP, SETTLED):
        state.sweep_exits.append({b: p.read_vector(v + 0x40) for b, v in lifted.items()})
        if pc == SWEEP:
            return
        passes = tuple(tuple(b for b in walk if prev[b] != after[b])
                       for prev, after in zip(state.sweep_exits[:-1], state.sweep_exits[1:], strict=True))
        assert passes == model.passes
    first = pc == FIRST_SWEEP_END
    report, ids, instructions = check_register_state(p, state.blocks, model.parents, model.rows, model.decoded,
                                                   model.first if first else model.settled, lifted,
                                                   first=None if first else model.first, passes=model.passes,
                                                   external_ids=state.external_ids)
    report["snapshot_slots"] = check_snapshots(p, state, ids, instructions, lifted, first=first)
    state.report["first" if first else "settled"] = report
    state.ids = ids


class LinkedComparison:
    def __init__(self, p, caller, helper):
        self.p, self.caller, self.helper = p, caller, helper
        self.functions = {}
        self.current = None
        for pc in (START_LIFT, FIRST_SWEEP_END, SWEEP, SETTLED, CALL_APPLIED):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def finish(self):
        state = self.current
        model, p = state.model, self.p
        state.report["outputs"] = check_outputs(p, state.abstract, state.blocks, model.edges, model.settled, state.ids)
        if model is self.helper:
            effect = resolved_call(model.rva, model.outputs, model.first[0].entry)
            outputs = p.read_vector(state.abstract + 0xB8)
            return {outputs[r]: value for r, value in effect.outputs.items()}
        return {}

    def observe(self, machine, pc, size, _):
        p = self.p
        if pc == START_LIFT:
            owner = machine.reg_read(reg.UC_X86_REG_R8)
            model = self.helper if owner == p.helper else self.caller
            assert (not self.functions and model is self.helper) or (list(self.functions) == [self.helper.rva] and owner == p.function)
            external = self.finish() if self.current is not None else {}
            state = NativeFunction(model, machine.reg_read(reg.UC_X86_REG_RCX), p.pointer_vector(owner + 0x3E0), external)
            self.functions[model.rva] = self.current = state
            return
        state = self.current
        if pc == CALL_APPLIED:
            block = machine.reg_read(reg.UC_X86_REG_R12)
            calls = p.read_tree(p.get(block + 0x78, "Q")[0])
            call, = calls.keys() - state.post_calls.keys()
            state.post_calls[call] = p.read_vector(block + 0x40)
            return
        check_lift_phase(p, state, pc)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    tables, decoder = llvm_lift_tables(tool), NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    variants, totals = {}, Counter()
    original = SOURCE.read_text()
    consecutive = "    call twice\n    call twice\n"
    assert original.count(consecutive) == 1
    intervening = original.replace(consecutive, "    call twice\n    vaddss %xmm0, %xmm0, %xmm0\n    call twice\n")
    for name, code in (("original", original), ("intervening_write", intervening)):
        work = directory / name
        work.mkdir()
        source = work / "reads.S"
        source.write_text(code)
        raw, image, rvas, sizes = link(work, source=source, modes=MODES)

        def graph(symbol):
            return decode_graph(tool, decoder, cs, image, rvas[symbol], sizes[symbol])

        helper_graph = graph("twice")
        helper = predict_function(helper_graph, rvas["twice"], tables, {})
        effect = resolved_call(helper.rva, helper.outputs, helper.first[0].entry)
        for mode in MODES:
            caller_graph = graph(mode)
            caller = predict_function(caller_graph, rvas[mode], tables, {helper.rva: effect})
            p = CompiledSiblings(vendor)
            initialize_terminal_trap(p, vendor)
            comparison = LinkedComparison(p, caller, helper)
            p.run_linked(caller_graph, helper_graph, rvas, mode, until=FILTER, instruction_limit=16_000_000)
            comparison.finish()
            native = comparison.functions[caller.rva]
            sites = []
            r12 = p.register_ids["R12"]
            for (b, i), call in caller.calls.items():
                snapshot = caller.first[b].snapshots[i]
                assert all(r12 not in (*o.additional, o.primary) for j, o in caller.decoded[b] if j < i)
                sites.append(dict(block=b, ordinal=i, address=caller_graph.blocks[b][i].address,
                                  saved_vector_inputs=[snapshot[r] for r in sorted(call.outputs)],
                                  outputs={p.names[r]: value for r, value in call.outputs.items()},
                                  saved_r12=snapshot[r12], recovered_r12=caller.settled[b].entry[r12]))
            second, last = sites[1:]
            if name == "intervening_write":
                b, i = second["block"], second["ordinal"] - 1
                assert caller.rows[b][i].opcode == "VADDSSrr_Int"
                assert second["saved_vector_inputs"][0] == Value("instruction", b, i)
            else:
                assert second["saved_vector_inputs"] == list(effect.outputs.values())
            assert last["saved_vector_inputs"] == list(effect.outputs.values())
            variants[name + "_" + mode] = dict(pe_sha256=digest(raw), helper=comparison.functions[helper.rva].report,
                                                caller=native.report, calls=sites)
            totals.update(callers=1, calls=len(sites), snapshot_slots=native.report["settled"]["snapshot_slots"],
                          post_call_registers=sum(map(len, native.post_calls.values())),
                          retained_preloop_r12=sum(s["saved_r12"] != s["recovered_r12"] for s in sites),
                          caller_read_links=native.report["settled"]["counts"]["operand_links"],
                          caller_outputs=native.report["outputs"]["registers"])
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
