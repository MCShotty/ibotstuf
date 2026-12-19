"""Compare the ordered loop-output check, its stopping instruction and its induction exemption on linked PE code."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, function_value
from ibot.reference.vector_loop_outputs import check_loop_outputs
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_result_consumers import ConsumerProbe, GateComparison, model_pair, variant_sources
from .audit_intel_vectorizer_loop_outputs import CHECK
from .audit_intel_vectorizer_terminal_consumers import COLLECT, pointer_set
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


VISIT_VALUE = 0x340BD0


def fixture_updates(caller, head):
    """Locate the zero-based unit induction in these compiled fixtures before running the native driver."""
    updates = set()
    for r, incoming in caller.settled[head].merges.items():
        if len(incoming) != 2 or not all(isinstance(v, Value) and v.kind == "instruction" for v in incoming):
            continue
        outside, inside = sorted(incoming, key=lambda v: v.block == head)
        if outside.block == head or inside.block != head:
            continue
        zero, step = caller.rows[outside.block][outside.index], caller.rows[head][inside.index]
        if zero.opcode not in ("XOR32rr", "XOR64rr") or not zero.operands[0] == zero.operands[1] == zero.operands[2]:
            continue
        if step.opcode in ("ADD32ri8", "ADD64ri8") and step.operands[2] == (2, 1):
            if Value("merge", head, r) in caller.settled[head].reads[inside.index]:
                updates.add(function_value(caller.rva, inside))
    assert len(updates) == 1
    return updates


class OutputTrace:
    def __init__(self, p, caller, helper, graph):
        self.p, self.caller = p, caller
        self.comparison = GateComparison(p, caller, helper, graph)
        self.loop = self.module = 0
        self.members, self.updates, self.visits = (), set(), []
        for pc in (CHECK, VISIT_VALUE):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p = self.p
        ids = self.comparison.ids
        if pc == CHECK:
            self.loop = machine.reg_read(reg.UC_X86_REG_RDX)
            self.module = machine.reg_read(reg.UC_X86_REG_R8)
            blocks = self.comparison.lifts.functions[self.caller.rva].blocks
            self.members = tuple(blocks.index(b) for b in p.read_vector(self.loop + 0x20))
            updates = pointer_set(p, machine.reg_read(reg.UC_X86_REG_R9))
            self.updates = {ids[node] for node in updates}
            self.visits.clear()
            self.comparison.observations.clear()
        else:
            node, = p.get(machine.reg_read(reg.UC_X86_REG_RDI), "Q")
            producer = ids[node]
            assert producer.function == self.caller.rva
            if producer.source.kind == "instruction":
                self.visits.append((producer.source.block, producer.source.index))
            else:
                assert producer.source.kind == "merge"

    def verify(self, result, members, updates, verdict):
        comp, f = self.comparison, self.caller
        assert self.members == members and self.updates == updates
        assert (bool(verdict), tuple(self.p.used_outputs)) == (result.admitted, result.counts)
        assert tuple((kind, root) for kind, root, _ in comp.observations) == result.checks
        visit_order = [(b, i) for b in members for i, _ in f.decoded[b]]
        if result.rejected_at is not None:
            visit_order = visit_order[:visit_order.index(result.rejected_at) + 1]
        assert self.visits == visit_order and comp.pending is None
        rejected = None
        if result.rejected_at is not None:
            b, i = result.rejected_at
            rejected = comp.location(function_value(f.rva, Value("instruction", b, i)))
        return dict(admitted=result.admitted, counts=result.counts, instruction_visits=len(visit_order),
                    rejected_at=rejected, ordered_checks=[dict(check=kind, source=comp.location(root))
                                                          for kind, root in result.checks])

    def outside_reads(self, root):
        p, comp = self.p, self.comparison
        ptr, = (n for n, value in comp.ids.items() if value == root)
        target = p.empty_set()
        p.call(COLLECT, ((reg.UC_X86_REG_RCX, self.module), (reg.UC_X86_REG_RDX, target),
                         (reg.UC_X86_REG_R8, ptr)), count=500_000)
        actual = {comp.ids[n] for n in pointer_set(p, target)}
        assert actual == terminal_consumers(root, comp.graph.values)
        return sorted((comp.location(x) for x in actual if x.source.block not in self.members), key=lambda x: x["rva"])


def modify_caller(asm, before_calls, after_loop):
    source = asm.read_text()
    call, exit_row = "    call twice\n", "    addq $40, %rsp\n"
    assert source.count(call) == 3 and source.count(exit_row) == 1
    source = source.replace(call, before_calls + call, 1)
    asm.write_text(source.replace(exit_row, after_loop + exit_row))


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    decoder, tables = NativeX86Decoder(vendor), llvm_lift_tables(tool)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    variations = (
        ("original", "", "", "", ""),
        ("live_before_first_call", "", "", "    movq %rsi, %r10\n", "    movq %r10, %r9\n"),
        ("live_integer", "", "", "", "    movl %r11d, %r10d\n"),
        ("live_float", "", "", "", "    vmovaps %xmm5, %xmm2\n"),
        ("overwritten_integer", "", "", "", "    movl %esi, %r11d\n    movl %r11d, %r10d\n"),
        ("live_counter", "", "", "", "    movq %r12, %r10\n"),
        ("live_counter_low32", "", "", "", "    movl %r12d, %r10d\n"),
        ("live_compare_flags", "", "", "", "    setne %r10b\n"),
        ("live_call_result", "", "outside_xmm0", "", ""),
        ("three_call_results", "eax", "inside_rax", "", ""),
    )
    totals, cases = Counter(), {}
    for name, helper_reg, call_read, before, after in variations:
        work = directory / name
        work.mkdir()
        asm, kernel = variant_sources(work, helper_reg, False, call_read)
        modify_caller(asm, before, after)
        raw, image, rvas, sizes = link(work, source=asm, kernel_source=kernel, modes=("indexed_base",))
        helper_pe, caller_pe, helper, caller, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
        members = tuple(b for b, incoming in enumerate(caller.parents) if b in incoming)
        head, = members
        calls = {(b, i): row.direct_target() for b, body in enumerate(caller_pe.blocks) for i, row in enumerate(body)
                 if row.instruction.opcode == "CALL64pcrel32"}
        updates = fixture_updates(caller, head)
        predicted = check_loop_outputs(graph, caller.rva, members, caller.decoded, calls, updates)
        without_updates = check_loop_outputs(graph, caller.rva, members, caller.decoded, calls, ())
        p = ConsumerProbe(vendor)
        trace = OutputTrace(p, caller, helper, graph)
        selected = p.inspect(caller_pe, helper_pe, rvas)
        trace.comparison.lifts.finish()
        assert p.results[:2] == [("memory_bases", 1), ("counter_uses", 1)] and p.results[2][0] == "loop_outputs"
        standard = trace.verify(predicted, members, updates, p.results[2][1])
        assert selected["filter_exit"] == ("surviving_loops" if predicted.admitted else "no_remaining_loops")
        with_empty = p.run_output_check(trace.loop, trace.module, p.empty_set())
        empty = trace.verify(without_updates, members, set(), with_empty)
        update, = updates
        cases[name] = dict(pe_sha256=digest(raw), update=trace.comparison.location(update),
                           driver=standard, empty_update_set=empty)
        if name in ("live_counter", "live_counter_low32", "live_compare_flags"):
            root = update
            if name == "live_compare_flags":
                i, = (i for i, op in caller.decoded[head] if caller.rows[head][i].opcode == "CMP64rr" and not op.primary)
                root = function_value(caller.rva, Value("instruction", head, i))
            outside = trace.outside_reads(root)
            assert len(outside) == 1
            cases[name]["outside_use"] = dict(producer=trace.comparison.location(root), consumer=outside[0])
        totals.update(images=1, driver_admitted=int(predicted.admitted), driver_rejected=int(not predicted.admitted),
                      changed_verdicts=int(predicted.admitted != without_updates.admitted))
        for result in (standard, empty):
            totals.update(checks=1, instruction_visits=result["instruction_visits"],
                          consumer_queries=len(result["ordered_checks"]), numerical_counts=len(result["counts"]))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
