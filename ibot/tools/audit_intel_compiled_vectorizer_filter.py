"""Follow the selected numerical PE kernels through Intel's register lift and loop filters."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_memory_bases import invariant_base, reaching_base_writes
from .audit_intel_compiled_vectorizer_admission import compile_image, decode_graph, digest
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee import CONSTANTS, VectorizerCalleeProbe
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_driver_prefix import DONE
from .audit_intel_vectorizer_loop_filter import EMPTY, SURVIVORS
from .audit_intel_vectorizer_signature_driver import VectorizerSignatureDriverProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64, RETURN
from .llvm19_mc import build_encoder


def profile(graph, *heads):
    visits, edges = Counter(), Counter()
    for trip_count, calls in ((0, 4_000), (3, 36_000)):
        block, iterations = 0, dict.fromkeys(heads, 0)
        while True:
            visits[block] += calls
            targets = graph.successors[block]
            if not targets:
                break
            if len(targets) == 1:
                target, = targets
            else:
                branch = graph.blocks[block][-1]
                assert branch.direct_target() == graph.blocks[targets[0]][0].address
                if block in iterations:
                    iterations[block] += 1
                    assert targets[0] == block and branch.instruction.operands[-1] == (2, 5)
                    taken = iterations[block] < trip_count
                else:
                    assert block == 0 and branch.instruction.operands[-1] == (2, 4)
                    taken = trip_count == 0
                target = targets[0 if taken else 1]
            edges[block, target] += calls
            block = target
        assert all(n == trip_count for n in iterations.values())
    return visits, edges


def check_source_definitions(trace, graph, image, cs):
    decoded = [[next(cs.disasm(image.get_data(r.address, r.size), r.address)) for r in group] for group in graph.blocks]
    positions = {r.address: (b, i) for b, group in enumerate(decoded) for i, r in enumerate(group)}
    head, _ = positions[trace["loop_rva"]]
    for access in trace["memory_accesses"]:
        block, index = positions[access["rva"]]
        instruction = decoded[block][index]
        operand, = (op for op in instruction.operands if op.type == capstone.x86.X86_OP_MEM)
        base = instruction.reg_name(operand.mem.base)
        full, low, partial = {"rbx": ("rbx", "ebx", {"bh", "bl", "bx"}),
                              "rdi": ("rdi", "edi", {"dil", "di"})}[base]
        writers = []
        for group in decoded:
            indexes = []
            for i, row in enumerate(group):
                defined = {row.reg_name(r) for r in row.regs_access()[1]}
                assert defined.isdisjoint(partial)
                if defined.intersection((full, low)):
                    indexes.append(i)
            writers.append(indexes)
        sites = reaching_base_writes(graph.predecessors, writers, block, index)
        assert None not in sites
        addresses = {decoded[b][i].address for b, i in sites}
        assert addresses == {s["rva"] for s in access["base_definitions"]}
        access["base_register"] = base
        access["source_definitions"] = []
        for rva in sorted(addresses):
            b, i = positions[rva]
            row = decoded[b][i]
            access["source_definitions"].append(dict(rva=rva, instruction=f"{row.mnemonic} {row.op_str}"))
        access["invariant"] = invariant_base(sites, {head})
    if trace["selected"]:
        assert trace["gates"][0] == "memory_bases" and trace["memory_accesses"]
        assert trace["base_results"] == [int(all(a["invariant"] for a in trace["memory_accesses"]))]
    else:
        assert not trace["gates"] and not trace["memory_accesses"] and trace["filter_exit"] == "module_visit_done"


class CompiledFilter(VectorizerSignatureDriverProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.inspect_base, begin=0x340369, end=0x340369)
        self.machine.hook_add(UC_HOOK_CODE, self.base_verdict, begin=0x347a4a, end=0x347a4a)

    def inspect_base(self, machine, ip, size, data):
        lifted = machine.reg_read(reg.UC_X86_REG_RBX)
        raw, = self.get(lifted + 0x38, "Q")
        _, _, address, _ = self.instruction(raw)
        self.memory_rows.append(address)

    def base_verdict(self, machine, ip, size, data):
        self.base_results.append(machine.reg_read(reg.UC_X86_REG_EAX) & 255)

    def prepare(self, caller, helper, rvas):
        head, = (i for i, preds in enumerate(caller.predecessors) if i in preds)
        visits, edges = profile(caller, head)
        owner, blocks = CompiledFilter.prepare_with_profile(self, caller, helper, rvas, {head}, visits, edges)
        return owner, blocks, head

    def prepare_with_profile(self, caller, helper, rvas, heads, visits, edges):
        caller_cfg = caller.successors, caller.predecessors, caller.blocks[0][0].address
        if len(helper.blocks) == 1:
            owner, blocks, symbol, leaf = self.prepare_caller_and_leaf(*caller_cfg)
            leaves = (leaf,)
        else:
            owner, blocks, symbol, leaves = self.prepare_function_pair(*caller_cfg, helper.successors, helper.predecessors)
        symbols = VectorizerCalleeProbe.put_data_symbols(self, {"offsets": rvas["offsets"]} if "offsets" in rvas else {})
        def data_reference(target):
            return self.symbolic_reference(symbols["offsets"], target - rvas["offsets"])
        labels = {body[0].address: self.get(block + 0x70, "Q")[0] for body, block in zip(helper.blocks, leaves, strict=True)}
        for block, body in zip(leaves, helper.blocks, strict=True):
            callee_rows = []
            for source in body:
                row = source.instruction
                operands = helper.bind_data(source, data_reference)
                target = source.direct_target()
                if target in labels:
                    operands[0] = (SYMBOL, self.symbolic_reference(labels[target], 0))
                callee_rows.append(Row(row.opcode, source.address, tuple(operands), row.flags))
            self.write_block_code(block, callee_rows, 0)
        labels = {body[0].address: self.get(block + 0x70, "Q")[0] for body, block in zip(caller.blocks, blocks, strict=True)}
        code = []
        for body in caller.blocks:
            rows = []
            for source in body:
                row, target = source.instruction, source.direct_target()
                operands = list(row.operands)
                if target is not None:
                    if row.opcode == "CALL64pcrel32":
                        assert target == rvas["twice"]
                        label = symbol
                    else:
                        label = labels[target]
                    operands[0] = (SYMBOL, self.symbolic_reference(label, 0))
                rows.append(Row(row.opcode, source.address, tuple(operands), row.flags))
            code.append(rows)
        self.write_profiled_blocks(owner, blocks, code, caller.successors, heads)
        for i, block in enumerate(blocks):
            self.put(block + 0x98, "Q", visits[i])
            scores, = self.get(block + 0x38, "Q")
            for j, target in enumerate(caller.successors[i]):
                self.put(scores + j * 16, "2Q", edges[i, target], 0)
        return owner, blocks

    def inspect(self, caller, helper, rvas):
        self.lift_order, self.memory_rows, self.base_results = [], [], []
        for history in (self.gates, self.phis, self.compares, self.moves, self.dependencies):
            history.clear()
        self.load = "VMOVSSrm"
        owner, blocks, head = self.prepare(caller, helper, rvas)
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        module, _, _ = self.setup_native_module(self.context, self.stack_pointer, state=state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, DONE, count=4_000_000)
        pc = self.machine.reg_read(reg.UC_X86_REG_RIP)
        assert pc in (EMPTY, SURVIVORS, DONE) and not self.locked, hex(pc)
        selected = self.get(state + 0x18, "Q")[0]
        assert self.lift_order == ([self.helper, owner] if selected else [])
        assert set(self.read_tree(self.get(module, "Q")[0])) == set(self.lift_order)
        constants = self.read_vector(self.context + 8)
        assert constants == (tuple(helper.loads.values()) if selected else ())
        assert self.get(output, "Q") == (MASK64,)
        rows = {r.address: r.instruction for group in caller.blocks for r in group}
        checked = []
        for address, leaves in zip(self.memory_rows, self.dependencies, strict=True):
            sources = []
            for value in sorted(leaves):
                location = self.leaf_location(value, blocks)
                if location == "entry":
                    sources.append(dict(entry=True))
                else:
                    raw, = self.get(value + 0x38, "Q")
                    opcode, _, rva, _ = self.instruction(raw)
                    assert rva in rows and rows[rva].opcode == opcode
                    sources.append(dict(rva=rva, opcode=opcode, inside_loop=location == head))
            checked.append(dict(rva=address, opcode=rows[address].opcode, base_definitions=sources))
        return dict(selected=bool(selected), loop_rva=caller.blocks[head][0].address,
                    gates=[gate for _, gate in self.gates], base_results=self.base_results,
                    memory_accesses=checked, lifted_functions=len(self.lift_order),
                    filter_exit={EMPTY: "no_remaining_loops", SURVIVORS: "surviving_loops", DONE: "module_visit_done"}[pc])


def audit(dll, work, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    previous = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/compiled-vectorizer-admission.json"
    images = json.loads(previous.read_text())
    assert images["sha256"] == REFERENCE_SHA256
    vendor = pefile.PE(data=data, fast_load=True)
    p, intel = CompiledFilter(vendor), NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    results = []
    for omit, auto in ((False, False), (True, False), (False, True)):
        raw, image, rvas, sizes = compile_image(work, 16, omit, auto)
        prior, = (item for item in images["images"] if item["pe_sha256"] == digest(raw))
        caller, helper = (decode_graph(tool, intel, cs, image, rvas[name], sizes[name]) for name in ("signature_control", "twice"))
        trace = p.inspect(caller, helper, rvas)
        assert trace["selected"] == bool(prior["callers"]["signature_control"]["selected"])
        check_source_definitions(trace, caller, image, cs)
        if trace["selected"]:
            assert trace["gates"] == ["memory_bases"] and trace["base_results"] == [0]
            assert len(trace["memory_accesses"]) == 1 and trace["filter_exit"] == "no_remaining_loops"
        results.append(dict(omit_divide=omit, compiler_vectorization=auto, pe_sha256=digest(raw), **trace))
    return dict(sha256=REFERENCE_SHA256, supplied_calls=40_000, supplied_zero_trip_calls=4_000,
                remaining_calls_trip_count=3, cases=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        result = audit(args.dll, work, build_encoder(work))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
