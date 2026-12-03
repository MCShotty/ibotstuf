"""Predict all four vectorizer filter returns for indexed numerical loops with an unchanged RIP-relative helper."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_callee_selection import MAY_LOAD, MAY_STORE
from ibot.reference.vector_carried_values import check_carried_values, defined_in_loop
from ibot.reference.vector_counter_uses import exit_comparisons
from ibot.reference.vector_induction import InductionFunction, definition_leaves
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, function_value
from ibot.reference.vector_loop_filter import filter_selected_loop
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_counter_publication import PublishedCounters, address_registers
from .audit_intel_vector_induction_roots import memory_stores
from .audit_intel_vector_loop_output_trace import OutputTrace
from .audit_intel_vector_result_consumers import ConsumerProbe, model_pair, variant_sources
from .audit_intel_vectorizer_loop_filter import GATES, PHI_LEAVES, PHI_USES
from .audit_intel_vectorizer_terminal_consumers import pointer_set
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder, instruction_flags


CARRIED = next(pc for pc, name in GATES.items() if name == "carried_phis")


class CarriedComparison:
    def __init__(self, p, comparison, functions, graph):
        self.p, self.comparison, self.functions, self.graph = p, comparison, functions, graph
        self.loop = 0
        self.queries = []
        for pc in (CARRIED, PHI_LEAVES, PHI_LEAVES + 5, PHI_USES, PHI_USES + 5):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p, ids = self.p, self.comparison.ids
        if pc == CARRIED:
            self.loop, self.module = machine.reg_read(reg.UC_X86_REG_RDX), machine.reg_read(reg.UC_X86_REG_R8)
            self.counters = {ids[v] for v in pointer_set(p, machine.reg_read(reg.UC_X86_REG_R9))}
            self.queries = []
        elif pc in (PHI_LEAVES, PHI_USES):
            self.root = ids[machine.reg_read(reg.UC_X86_REG_R8)]
            self.target = machine.reg_read(reg.UC_X86_REG_RDX)
            assert not pointer_set(p, self.target)
        else:
            leaves = pc == PHI_LEAVES + 5
            values = definition_leaves(self.root, self.functions) if leaves else terminal_consumers(self.root, self.graph.values)
            assert {ids[v] for v in pointer_set(p, self.target)} == values
            self.queries.append(("definitions" if leaves else "uses", self.root))

    def verify(self, counters, prediction, verdict):
        assert self.counters == counters and tuple(self.queries) == prediction.queries
        assert verdict == (prediction.rejected is not None)
        return dict(rejected_register=None if prediction.rejected is None else self.p.names[prediction.rejected.source.index],
                    queries=[(kind, self.p.names[v.source.index]) for kind, v in self.queries])

    def repeat_without_counters(self, predicted):
        p = self.p
        verdict = p.call(CARRIED, ((reg.UC_X86_REG_RCX, 0), (reg.UC_X86_REG_RDX, self.loop),
                                  (reg.UC_X86_REG_R8, self.module), (reg.UC_X86_REG_R9, p.empty_set())), count=700_000)
        return self.verify(set(), predicted, verdict & 255)


def predict_selected_loop(hp, fp, h, f, graph, image, cs, registers, opcodes, flags, *, members=None):
    functions = {m.rva: InductionFunction(m.settled, m.rows, memory_stores(pe, image, cs)) for m, pe in ((h, hp), (f, fp))}
    bases, indices, branches = address_registers(f, fp, image, cs, registers)
    hbases, hindices, _ = address_registers(h, hp, image, cs, registers)
    rip = function_value(h.rva, Value("entry", -1, registers["RIP"]))

    def accesses_memory(model, user):
        value = user.source
        return flags[model.rows[value.block][value.index].opcode] & (MAY_LOAD | MAY_STORE)

    callee_accesses = {user for user in hbases if accesses_memory(h, user)}
    assert len(callee_accesses) == len(hp.loads) == 16
    assert all(hbases[user] == rip and user not in hindices for user in callee_accesses)
    if members is None:
        head, = (b for b, parents in enumerate(f.parents) if b in parents)
        members = (head,)
    base_ok = all(not defined_in_loop(v, f.rva, members) for user, base in bases.items()
                  if user.source.block in members and accesses_memory(f, user) for v in definition_leaves(base, functions))
    compares = exit_comparisons(f.rva, members, f.edges, functions[f.rva], branches, opcodes)
    calls = {(b, i): row.direct_target() for b, group in enumerate(fp.blocks) for i, row in enumerate(group)
             if row.instruction.opcode == "CALL64pcrel32"}
    decision = filter_selected_loop(f.rva, members, functions, graph, invariant_bases=base_ok, opcode_ids=opcodes,
                                    indices=indices, comparisons=compares, bodies=f.decoded, calls=calls)
    return members, functions, compares, decision


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor, tables = pefile.PE(data=data, fast_load=True), llvm_lift_tables(tool)
    opcodes = {name: i for i, name in enumerate(tables[1])}
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    registers = {name: tables[0][int(number)] for number, name in (line.split() for line in names)}
    flags = instruction_flags(tool)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    init, inc = "    movl $0, %r9d\n", "    addq $1, %r9\n"
    overwrite, copy = "    movq %rsi, %r9\n", "    movq %r9, %r10\n"
    variants = (("original", "", "", ""), ("loop_defined_base", "", "    movq (%r12,%rbx), %r10\n", ""),
                ("copied_counter", "", "    movq %r12, %r10\n", ""), ("escaped_callee_result", "", "", "outside_xmm0"),
                ("unrecognized_add", init, inc, ""), ("unused_merge", init, overwrite, ""),
                ("copy_before_overwrite", init, copy + overwrite, ""),
                ("copy_after_overwrite", init, overwrite + copy, ""),
                ("recognized_second", "    xorl %r9d, %r9d\n", inc, ""),
                ("two_unrecognized", init + "    movl $0, %r10d\n", inc + "    addq $1, %r10\n", ""))
    cases, totals = {}, Counter()
    for name, initial, body, placement in variants:
        work = directory / name
        work.mkdir()
        asm, kernel = variant_sources(work, "", False, placement)
        code = asm.read_text()
        clear, step = "    xorq %r12, %r12\n", "    addq $1, %r12\n"
        assert code.count(clear) == code.count(step) == 1
        asm.write_text(code.replace(clear, clear + initial).replace(step, body + step))
        raw, image, rvas, sizes = link(work, source=asm, kernel_source=kernel, modes=("indexed_base",))
        hp, fp, h, f, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
        members, functions, compares, decision = predict_selected_loop(hp, fp, h, f, graph, image, cs, registers, opcodes, flags)
        survives, returns = decision.survives, list(decision.returns)
        counters, out, last = decision.counters, decision.outputs, decision.carried
        p = ConsumerProbe(vendor)
        trace = OutputTrace(p, f, h, graph)
        if counters is not None:
            PublishedCounters(p, trace, counters, functions, graph, compares)
        carried = CarriedComparison(p, trace.comparison, functions, graph)
        native = p.inspect(fp, hp, rvas)
        trace.comparison.lifts.finish()
        assert native["selected"] and p.results == returns
        assert native["filter_exit"] == ("surviving_loops" if survives else "no_remaining_loops")
        case = dict(pe_sha256=digest(raw), helper_sha256=digest(image.get_data(h.rva, sizes["twice"])),
                    returns=returns, survived=survives)
        if trace.loop:
            trace.verify(out, members, counters.updates, int(out.admitted))
        if carried.loop:
            case["driver_carried"] = carried.verify(counters.counters, last, returns[-1][1])
            empty = check_carried_values(f.rva, members, functions, graph, ())
            case["without_counters"] = carried.repeat_without_counters(empty)
            totals.update(carried_driver_checks=1, isolated_carried_checks=1,
                          carried_queries=len(last.queries) + len(empty.queries),
                          changed_carried_results=int((last.rejected is None) != (empty.rejected is None)))
        cases[name] = case
        totals.update(images=1, survived=int(survives), removed=int(not survives), gate_returns=len(returns))
    assert len({v["helper_sha256"] for v in cases.values()}) == 1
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
