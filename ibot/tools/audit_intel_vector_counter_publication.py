"""Compare counter-use decisions and both published register sets on linked two-counter numerical loops."""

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

from ibot.reference.vector_counter_uses import check_counter_uses, exit_comparisons
from ibot.reference.vector_induction import InductionFunction
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, function_value
from ibot.reference.vector_loop_outputs import check_loop_outputs
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_induction_roots import memory_stores
from .audit_intel_vector_loop_output_trace import OutputTrace
from .audit_intel_vector_result_consumers import ConsumerProbe, model_pair, variant_sources
from .audit_intel_vectorizer_induction_uses import CHECK
from .audit_intel_vectorizer_loop_filter import GATES
from .audit_intel_vectorizer_terminal_consumers import pointer_set
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


COLLECT, COLLECTED = 0x341B18, 0x341B1D
BAD_USE, EMPTY_OR_BAD, BAD_COMPARE = 0x341D5A, 0x341DAB, 0x3421C5
COMPARED, RETURNED = 0x34216C, 0x347AC1
MEMORY_BASES = next(pc for pc, name in GATES.items() if name == "memory_bases")


def address_registers(model, pe, image, cs, registers):
    bases, indices, branches = {}, {}, set()
    for b, body in enumerate(pe.blocks):
        for i, operands in model.decoded[b]:
            row = body[i]
            ins, = cs.disasm(image.get_data(row.address, row.size), row.address)
            if ins.group(capstone.CS_GRP_JUMP):
                branches.add((b, i))
            for op in ins.operands:
                if op.type != capstone.CS_OP_MEM:
                    continue
                reads = model.settled[b].reads[i]
                user = function_value(model.rva, Value("instruction", b, i))
                for reg_id, values in ((op.mem.base, bases), (op.mem.index, indices)):
                    if reg_id:
                        number = registers[ins.reg_name(reg_id).upper()]
                        producers = {function_value(model.rva, v) for r, v in zip(operands.reads, reads, strict=True)
                                     if r == number}
                        values[user], = producers
    return bases, indices, branches


class PublishedCounters:
    def __init__(self, p, trace, prediction, functions, graph, comparisons):
        self.p, self.trace, self.prediction = p, trace, prediction
        self.functions, self.graph, self.comparisons = functions, graph, comparisons
        self.walks, self.compared, self.published = [], [], None
        self.reason = "accepted"
        for pc in (MEMORY_BASES, CHECK, COLLECT, COLLECTED, BAD_USE, EMPTY_OR_BAD, BAD_COMPARE, COMPARED, RETURNED):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p, comp = self.p, self.trace.comparison
        if pc == MEMORY_BASES:
            self.loop, self.module = machine.reg_read(reg.UC_X86_REG_RDX), machine.reg_read(reg.UC_X86_REG_R8)
        elif pc == CHECK:
            self.sinks = machine.reg_read(reg.UC_X86_REG_R9), p.get(machine.reg_read(reg.UC_X86_REG_RSP) + 0x28, "Q")[0]
            assert all(not pointer_set(p, target) for target in self.sinks)
        elif pc == COLLECT:
            self.root = comp.ids[machine.reg_read(reg.UC_X86_REG_R8)]
            self.target = machine.reg_read(reg.UC_X86_REG_RDX)
        elif pc == COLLECTED:
            users = {comp.ids[v] for v in pointer_set(p, self.target)}
            assert users == terminal_consumers(self.root, self.graph.values)
            self.walks.append(dict(register=p.names[self.root.source.index],
                                   readers=sorted((comp.location(v) for v in users), key=lambda x: (x["function"], x["rva"]))))
        elif pc == COMPARED:
            compare, update = (comp.ids[n] for n in p.compares[-1])
            assert compare in self.comparisons
            source = compare.source
            reads = self.functions[compare.function].blocks[source.block].reads[source.index]
            matched = update in (function_value(compare.function, v) for v in reads)
            assert machine.reg_read(reg.UC_X86_REG_AL) == matched
            self.compared.append(dict(compare=comp.location(compare), update=comp.location(update), matched=matched))
        elif pc == BAD_USE:
            self.reason = "counter_read"
        elif pc == EMPTY_OR_BAD:
            if self.reason == "accepted":
                self.reason = "no_counter"
        elif pc == BAD_COMPARE:
            self.reason = "exit_compare"
        else:
            self.verify(machine.reg_read(reg.UC_X86_REG_AL))

    def verify(self, verdict):
        p, comp, decision = self.p, self.trace.comparison, self.prediction
        assert verdict == decision.admitted and self.reason == decision.reason
        roots, updates = ({comp.ids[n] for n in pointer_set(p, target)} for target in self.sinks)
        assert (roots, updates) == (decision.counters, decision.updates)
        self.published = dict(counters=sorted(p.names[r.source.index] for r in roots),
                              updates=sorted((comp.location(v) for v in updates), key=lambda x: x["rva"]))

    def check_isolated(self):
        p = self.p
        roots, updates = p.empty_set(), p.empty_set()
        p.put(p.stack_pointer + 0x28, "Q", updates)
        verdict = p.call(CHECK, ((reg.UC_X86_REG_RCX, 0), (reg.UC_X86_REG_RDX, self.loop),
                                 (reg.UC_X86_REG_R8, self.module), (reg.UC_X86_REG_R9, roots)), count=1_000_000)
        self.verify(verdict & 255)


def write_loop(asm, use, compare, *, clear=True, after_updates=False):
    initial, step, condition = "    xorq %r12, %r12\n", "    addq $1, %r12\n", "    cmpq %rsi, %r12\n"
    code = asm.read_text()
    assert all(code.count(fragment) == 1 for fragment in (initial, step, condition))
    zeros = initial + "    xorq %r9, %r9\n" if clear else "    movl $0, %r12d\n    movl $0, %r9d\n"
    advance = "    addq $1, %r9\n" + step
    body = advance + use if after_updates else use + advance
    asm.write_text(code.replace(initial, zeros).replace(step, body).replace(condition, compare))


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor, tables = pefile.PE(data=data, fast_load=True), llvm_lift_tables(tool)
    opcodes = {name: i for i, name in enumerate(tables[1])}
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    registers = {name: tables[0][int(number)] for number, name in (line.split() for line in names)}
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    first, second = "    cmpq %rsi, %r12\n", "    cmpq %rsi, %r9\n"
    neither, test = "    cmpq %rsi, %rbx\n", "    testl %r10d, %r10d\n"
    index = "    movl (%rbx,%r9,4), %r10d\n"
    copy_first, copy_second = "    movq %r12, %r10\n", "    movq %r9, %r10\n"
    variants = (("compare_first", "", first), ("compare_second", "", second), ("compare_neither", "", neither),
                ("second_index", index, first), ("second_index_twice", index * 2, first),
                ("copy_first", copy_first, first), ("copy_second", copy_second, first),
                ("copy_both", copy_first + copy_second, first), ("copy_after_updates", copy_second, first),
                ("store_second", "    movq %r9, (%rdi,%r12,8)\n", first),
                ("second_index_and_store_data", "    movq %r9, (%rdi,%r9,8)\n", first),
                ("test_only", "", test), ("matched_cmp_then_test", "", second + test),
                ("unmatched_cmp_then_test", "", neither + test), ("no_recognized_counter", "", first),
                ("other_update_reads_base", "", first), ("ordinary_read_of_base", "    movq (%r12,%rbx), %r10\n", first))
    cases, totals = {}, Counter()
    for name, use, compare in variants:
        work = directory / name
        work.mkdir()
        asm, kernel = variant_sources(work, "", False, "")
        write_loop(asm, use, compare, clear=name != "no_recognized_counter", after_updates=name == "copy_after_updates")
        isolated = name in ("other_update_reads_base", "ordinary_read_of_base")
        if name == "other_update_reads_base":
            code, marker = asm.read_text(), "    addq $1, %r9\n"
            assert code.count(marker) == 1
            asm.write_text(code.replace(marker, "    addq (%r12,%rbx), %r9\n"))
        raw, image, rvas, sizes = link(work, source=asm, kernel_source=kernel, modes=("indexed_base",))
        hp, fp, h, f, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
        functions = {m.rva: InductionFunction(m.settled, m.rows, memory_stores(pe, image, cs))
                     for m, pe in ((h, hp), (f, fp))}
        _, indices, branches = address_registers(f, fp, image, cs, registers)
        _, helper_indices, _ = address_registers(h, hp, image, cs, registers)
        indices.update(helper_indices)
        members = tuple(b for b, parents in enumerate(f.parents) if b in parents)
        compares = exit_comparisons(f.rva, members, f.edges, functions[f.rva], branches, opcodes)
        decision = check_counter_uses(f.rva, members, functions, graph, opcodes, indices, compares)
        targets = {(b, i): row.direct_target() for b, body in enumerate(fp.blocks) for i, row in enumerate(body)
                   if row.instruction.opcode == "CALL64pcrel32"}
        output = check_loop_outputs(graph, f.rva, members, f.decoded, targets, decision.updates) if decision.admitted else None
        p = ConsumerProbe(vendor)
        trace = OutputTrace(p, f, h, graph)
        published = PublishedCounters(p, trace, decision, functions, graph, compares)
        record = p.inspect(fp, hp, rvas)
        trace.comparison.lifts.finish()
        assert record["selected"]
        if isolated:
            assert p.results == [("memory_bases", 0)] and published.published is None
            published.check_isolated()
        else:
            assert p.results[:2] == [("memory_bases", 1), ("counter_uses", int(decision.admitted))]
            assert bool(trace.loop) == decision.admitted
        assert published.published is not None
        if trace.loop:
            assert p.results[2][0] == "loop_outputs"
            trace.verify(output, members, decision.updates, p.results[2][1])
        cases[name] = dict(image_sha256=digest(raw), counter_check="isolated" if isolated else "driver",
                           reason=decision.reason, gate_returns=p.results,
                           counter_walks=published.walks, exit_compare_checks=published.compared, published=published.published)
        totals.update(images=1, driver_checks=int(not isolated), isolated_checks=int(isolated),
                      admitted=int(decision.admitted), rejected=int(not decision.admitted),
                      published_counters=len(decision.counters), published_updates=len(decision.updates),
                      counter_use_queries=len(published.walks), compare_operand_checks=len(published.compared))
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
