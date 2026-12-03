"""Identify induction initializers and updates from decoded code, then compare the original classifier and driver."""

import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_induction import InductionFunction, definition_leaves, recognize_induction
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_lift_values import Value, function_value
from ibot.reference.vector_loop_outputs import check_loop_outputs
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_call_snapshots import predict_rows
from .audit_intel_vector_lift_values import check_register_state
from .audit_intel_vector_loop_output_trace import OutputTrace
from .audit_intel_vector_result_consumers import ConsumerProbe, model_pair, variant_sources
from .audit_intel_vectorizer_induction import INDUCTION, REGISTER_WIDTHS, VectorizerInductionProbe
from .audit_intel_vectorizer_loop_filter import FILTER
from .audit_intel_vectorizer_terminal_consumers import pointer_set
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import RETURN
from .llvm19_mc import build_encoder


COLLECT_LEAVES, LEAVES_READY = 0x34147E, 0x341483
OTHER_HEADER, DECIDED = 0x34142C, 0x3416C7


class ClassifierComparison:
    def __init__(self, p, opcode_ids):
        self.p, self.opcodes = p, opcode_ids
        self.cases = []
        self.pending = None
        for pc in (INDUCTION, COLLECT_LEAVES, LEAVES_READY, OTHER_HEADER, DECIDED):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def prepare(self, functions, ids, blocks):
        self.functions, self.ids, self.blocks = functions, ids, blocks
        self.cases.clear()

    def observe(self, machine, pc, size, data):
        p = self.p
        if pc == INDUCTION:
            assert self.pending is None
            root = self.ids[machine.reg_read(reg.UC_X86_REG_R8)]
            loop = machine.reg_read(reg.UC_X86_REG_RDX)
            members = tuple(self.blocks.index(b) for b in p.read_vector(loop + 0x20))
            output, = p.get(machine.reg_read(reg.UC_X86_REG_RSP) + 0x28, "Q")
            before = p.get(output, "Q")[0] if output else None
            result = recognize_induction(root, root.function, members, self.functions, self.opcodes)
            self.pending = root, output, before, result
            self.leaves = None
        elif pc == COLLECT_LEAVES:
            self.leaf_set = machine.reg_read(reg.UC_X86_REG_RDX)
        elif pc == LEAVES_READY:
            root = self.pending[0]
            self.leaves = definition_leaves(root, self.functions)
            actual = {self.ids[n] for n in pointer_set(p, self.leaf_set)}
            assert actual == self.leaves, (root, self.leaves, actual)
        else:
            root, output, before, result = self.pending
            verdict = machine.reg_read(reg.UC_X86_REG_AL if pc == OTHER_HEADER else reg.UC_X86_REG_DIL)
            assert bool(verdict) == (result is not None), (root, result, verdict)
            if output:
                after, = p.get(output, "Q")
                if result is None:
                    assert before == after
                else:
                    assert self.ids[after] == result.update
            self.cases.append(dict(root=root, leaves_verified=self.leaves is not None,
                                   leaves=sorted(self.leaves, key=repr) if self.leaves is not None else [],
                                   recognized=result))
            self.pending = None


class Controlled(VectorizerInductionProbe):
    def __init__(self, vendor, tables, opcodes):
        super().__init__(vendor)
        self.tables = tables
        self.comparison = ClassifierComparison(self, opcodes)

    def prepare_decoded_blocks(self, edges, parents, bodies):
        self.edges, self.parents = edges, parents
        return super().prepare_decoded_blocks(edges, parents, bodies)

    def run_native_lift(self, function, module, context, end=RETURN):
        start, count = self.get(function + 0x3E0, "QI")
        blocks = self.get(start, f"{count}Q")
        rows = [self.read_block_code(block) for block in blocks]
        model = predict_rows(0x100, self.edges, self.parents, rows, self.tables, {})
        abstract = super().run_native_lift(function, module, context, end=end)
        owners = self.read_tree(self.get(abstract, "Q")[0])
        lifted = {b: owners[blocks[b]] for b in model.settled}
        _, ids, _ = check_register_state(self, blocks, self.parents, rows, model.decoded, model.settled, lifted)
        # Every update in these controls has a register destination, including memory-source ADD.
        self.comparison.prepare({model.rva: InductionFunction(model.settled, rows, ())},
                                {n: function_value(model.rva, v) for n, v in ids.items()}, blocks)
        return abstract


def control_cases(vendor, tables, opcodes):
    p, totals, outcomes = Controlled(vendor, tables, opcodes), Counter(), []
    starts = ("zero_xor", "nonzero_xor", "move_zero", "move_register")
    steps = ("increment", "add_negative", "add_zero", "add_positive", "add_register", "subtract", "overwritten", "add_memory")
    for width, start, step, length in product(REGISTER_WIDTHS, starts, steps, (1, 2)):
        p.recurrence(width, start, step, length)
        row, = p.comparison.cases
        assert row["leaves_verified"] and len(row["leaves"]) == 2
        outcomes.append((width, start, step, length, row["recognized"]))
        totals.update(classifications=1, recognized=int(row["recognized"] is not None), leaf_memberships=2)
    return dict(totals=dict(totals), outcomes_sha256=digest(json.dumps(outcomes, separators=(",", ":")).encode()),
                positive_forms=[dict(width=w, initialization=i, update=s, blocks=n, producers=found)
                                for w, i, s, n, found in outcomes if found is not None])


def memory_stores(graph, image, cs):
    stores = set()
    for b, body in enumerate(graph.blocks):
        for i, row in enumerate(body):
            ins, = cs.disasm(image.get_data(row.address, row.size), row.address)
            if any(op.type == capstone.CS_OP_MEM and op.access & capstone.CS_AC_WRITE for op in ins.operands):
                stores.add((b, i))
    return stores


def linked_case(vendor, tool, decoder, cs, tables, opcodes, work, start, update):
    work.mkdir()
    asm, kernel = variant_sources(work, "", False, "")
    code = asm.read_text()
    clear, step = "    xorq %r12, %r12\n", "    addq $1, %r12\n"
    assert code.count(clear) == code.count(step) == 1
    asm.write_text(code.replace(clear, start + "\n").replace(step, update + "\n"))
    raw, image, rvas, sizes = link(work, source=asm, kernel_source=kernel, modes=("indexed_base",))
    helper_pe, caller_pe, h, f, graph = model_pair(tool, decoder, cs, tables, image, rvas, sizes)
    functions = {m.rva: InductionFunction(m.settled, m.rows, memory_stores(pe, image, cs))
                 for m, pe in ((h, helper_pe), (f, caller_pe))}
    members = tuple(b for b, parents in enumerate(f.parents) if b in parents)
    head, = members
    updates = set()
    for r in f.settled[head].merges:
        result = recognize_induction(function_value(f.rva, Value("merge", head, r)), f.rva, members, functions, opcodes)
        if result is not None:
            updates.add(result.update)
    calls = {(b, i): row.direct_target() for b, body in enumerate(caller_pe.blocks) for i, row in enumerate(body)
             if row.instruction.opcode == "CALL64pcrel32"}
    output = check_loop_outputs(graph, f.rva, members, f.decoded, calls, updates)
    p = ConsumerProbe(vendor)
    trace = OutputTrace(p, f, h, graph)
    comparison = ClassifierComparison(p, opcodes)
    # The driver allocates the caller's blocks during prepare, before the first classifier invocation.
    def prepare(machine, pc, size, data):
        state = trace.comparison.lifts.functions[f.rva]
        comparison.prepare(functions, trace.comparison.ids, state.blocks)
    p.machine.hook_add(UC_HOOK_CODE, prepare, begin=FILTER, end=FILTER)
    record = p.inspect(caller_pe, helper_pe, rvas)
    trace.comparison.lifts.finish()
    assert record["selected"] and comparison.cases and comparison.pending is None
    measured = {c["recognized"].update for c in comparison.cases if c["recognized"] is not None}
    assert measured == updates
    observed_output = None
    if trace.loop:
        assert p.results[2][0] == "loop_outputs"
        verified = trace.verify(output, members, updates, p.results[2][1])
        observed_output = dict(admitted=verified["admitted"], counts=verified["counts"])
    return dict(image_sha256=digest(raw), start=start.strip(), step=update.strip(), classifiers=comparison.cases,
                recognized=[trace.comparison.location(v) for v in sorted(updates, key=repr)],
                gate_returns=p.results, output=observed_output)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor, tables = pefile.PE(data=data, fast_load=True), llvm_lift_tables(tool)
    opcodes = {name: i for i, name in enumerate(tables[1])}
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    zero, step = "    xorq %r12, %r12", "    addq $1, %r12"
    variants = (("source", zero, step), ("low32_xor", "    xorl %r12d, %r12d", step),
                ("move_zero", "    movl $0, %r12d", step), ("increment", zero, "    incq %r12"),
                ("add_two", zero, "    addq $2, %r12"), ("subtract_minus_one", zero, "    subq $-1, %r12"),
                ("add_register", zero + "\n    movl $1, %r9d", "    addq %r9, %r12"),
                ("add_memory", zero, "    addq (%rbx), %r12"))
    cases = {name: linked_case(vendor, tool, decoder, cs, tables, opcodes, directory / name, start, update)
             for name, start, update in variants}
    controls = control_cases(vendor, tables, opcodes)
    return dict(sha256=REFERENCE_SHA256, totals=dict(images=len(cases),
                linked_classifications=sum(len(s["classifiers"]) for s in cases.values()),
                linked_updates=sum(len(s["recognized"]) for s in cases.values()),
                linked_output_checks=sum(s["output"] is not None for s in cases.values()), **controls["totals"]),
                linked=cases, controls=controls)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
