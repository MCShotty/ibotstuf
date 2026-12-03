"""Replay register saves for a typed latch count and verify the emitted loop paths."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN_INVALID, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, Uc
from unicorn import x86_const as x86

from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore_loop import encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_latch_count_types import VectorizerLatchCountProbe
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_vectorizer_lowering_branches import REPAIR, VectorizerLoweringBranchProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


PREDECESSORS, PUSH, POP = 0x851F90, 0x3A5150, 0x3A52F0
RANGES = {
    "check_predecessors_of_the_save_interval": (0x851F74, 0x851F96),
    "emit_saves_for_an_incoming_path": (0x8523F0, 0x85240F),
    "restore_at_the_existing_block": (0x852760, 0x852780),
    "restore_in_a_new_target_block": (0x852D02, 0x852D21),
}
METHODS = {0x1BA4F78: 0x3A5050, 0x1BA5090: 0x3A7150, 0x1BA50A8: 0x3A7260, 0x1D9EE58: 0x278590}
SAMPLE_COUNTS = (1, 7, 8, 9, 15, 16, 17, 32, 33)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x851F8D, "cmp", "r15, r9"), (PREDECESSORS, "je", "0x8520f0"),
        (0x852409, "call", "qword ptr [rax + 0x1f0]"),
        (0x85277A, "call", "qword ptr [rax + 0x1f8]"), (0x852D1B, "call", "qword ptr [rax + 0x1f8]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, builder_methods=METHODS, fixtures=[
        "latch-tested loops with and without a separate entry predecessor",
        "explicit i64 type at the virtual source boundary from the prior typed control",
        "native register assignment, save and restore generation, branch repair, and instruction emission",
        "standalone AVX load semantics supplied to Unicorn for the single packed load in each graph",
    ])


def balanced_stack(graph):
    states, pending = {0: ()}, [0]
    while pending:
        block = pending.pop()
        stack = list(states[block])
        _, rows, outgoing, _ = graph[block]
        for row in rows:
            if row.opcode == "PUSH64r":
                stack.append(row.operands[0])
            elif row.opcode == "POP64r" and (not stack or stack.pop() != row.operands[0]):
                return False
        if not outgoing:
            assert rows and rows[-1].opcode == "RET64"
            if stack:
                return False
        for target, _, _ in outgoing:
            if target in states:
                if states[target] != tuple(stack):
                    return False
            else:
                states[target] = tuple(stack)
                pending.append(target)
    return True


class VectorizerPreheaderSaveProbe(VectorizerLatchCountProbe, VectorizerLoweringBranchProbe):
    heap_size = 0x200000

    def __init__(self, image):
        super().__init__(image)
        move_slot = 0x1BA4FE0
        move = image.get_qword_at_rva(move_slot) - image.OPTIONAL_HEADER.ImageBase
        assert move == 0x3A64A0
        map_ranges(self.machine, image, ((move, 0x3A6514), (0x3B2730, 0x3B2A03)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(move_slot, "Q", move)
        for slot, target in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", target)
        for site, handler in ((PREDECESSORS, self.record_predecessors), (PUSH, self.record_stack_op), (POP, self.record_stack_op)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def prepare_plan_loop(self, operand, condition, taken_exit, size, step, shape, *, entry_rows=(), exit_rows=()):
        shape = "entry_predecessor" if self.has_entry else shape
        return super().prepare_plan_loop(operand, condition, taken_exit, size, step, shape,
                                         entry_rows=entry_rows, exit_rows=exit_rows or (Row("RET64", 0x220),))

    def record_predecessors(self, uc, address, size, data):
        block = uc.reg_read(x86.UC_X86_REG_RDX)
        if block == self.preheader:
            self.preheader_predecessors.append(self.get(block + 0x20, "I")[0])

    def record_stack_op(self, uc, address, size, data):
        stack = uc.reg_read(x86.UC_X86_REG_RSP)
        caller, = self.get(stack, "Q")
        register = uc.reg_read(x86.UC_X86_REG_R8) & 0xFFFF
        self.stack_ops.append(("save" if address == PUSH else "restore", caller, self.names[register]))

    def repair_branches(self, function):
        target = self.reserve(0x40)
        self.put(target + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", target)
        self.call(REPAIR, ((x86.UC_X86_REG_RCX, function),), count=100_000)

    def check_saves(self, bound, taken_exit, has_entry):
        self.has_entry = has_entry
        self.preheader_predecessors, self.stack_ops = [], []
        function, _, source_blocks, _ = self.run_latch_scaffold(bound, taken_exit, True)
        self.preheader = source_blocks[int(has_entry)]
        assert len(self.builder_calls) == 2 and self.builder_calls[1]["fixture_type_bits"] == 64
        self.finish_latch_scaffold()
        self.machine.ctl_flush_tb()
        self.machine.emu_start(SCAFFOLD_RETURN, RETURN, count=4_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
        assert self.machine.reg_read(x86.UC_X86_REG_RAX) & 255 == 1 and not self.locked
        assert self.preheader_predecessors == [int(has_entry)]
        saved = ("RCX", "RDI", "RDX", "RSI", bound)
        saves = [("save", 0x85240F, reg) for reg in saved] if has_entry else []
        restores = [("restore", site, reg) for site in (0x852D21, 0x852780) for reg in reversed(saved)]
        assert self.stack_ops == [*saves, *restores], (bound, taken_exit, has_entry, self.stack_ops)
        self.repair_branches(function)
        blocks = self.pointer_vector(function + 0x3E0)
        assert len(blocks) == 9 + int(has_entry) and blocks == self.pointer_vector(function + 0x410)
        graph = self.describe_graph(blocks, ())
        assert balanced_stack(graph) == has_entry
        witness = dict(bound_register=bound, taken_exit=taken_exit, preheader_predecessors=int(has_entry),
                       saves_and_restores=self.stack_ops.copy(), balanced=has_entry)
        return graph, witness


def execute_load_loop(count, layout, decoded, blocks):
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    code, data, stack, returned = 0x40000, 0x41000, 0x42800, 0x43000
    cpu.mem_map(code, 0x4000)
    cpu.mem_write(code, b"\x90" * 0x1000)
    cpu.mem_write(data, bytes(range(256)) * 16)
    cpu.mem_write(stack, returned.to_bytes(8, "little"))
    for offset, block in zip(layout, blocks, strict=True):
        if block:
            cpu.mem_write(code + offset, block)
    cpu.reg_write(x86.UC_X86_REG_RCX, data)
    cpu.reg_write(x86.UC_X86_REG_RDX, count)
    cpu.reg_write(x86.UC_X86_REG_RSP, stack)
    reads = []
    packed, = (ins for rows in decoded for ins in rows if ins.mnemonic == "vmovdqu")
    dst, src = packed.operands
    assert (dst.type, src.type, src.size, src.mem.segment, src.mem.scale) == (X86_OP_REG, X86_OP_MEM, 32, 0, 4)
    destination, base, index = (getattr(x86, "UC_X86_REG_" + packed.reg_name(reg).upper())
                                for reg in (dst.reg, src.mem.base, src.mem.index))

    def scalar_read(uc, access, address, size, value, user_data):
        reads.append((address - data, size))

    def packed_read(uc, user_data):
        pc = uc.reg_read(x86.UC_X86_REG_RIP)
        if pc != code + packed.address:
            return False
        address = uc.reg_read(base) + 4 * uc.reg_read(index) + src.mem.disp
        value = uc.mem_read(address, 32)
        reads.append((address - data, 32))
        uc.reg_write(destination, int.from_bytes(value, "little"))
        uc.reg_write(x86.UC_X86_REG_RIP, pc + packed.size)
        return True

    cpu.hook_add(UC_HOOK_MEM_READ, scalar_read, begin=data, end=data + 0xFFF)
    cpu.hook_add(UC_HOOK_INSN_INVALID, packed_read)
    cpu.emu_start(code, returned, count=2000)
    assert cpu.reg_read(x86.UC_X86_REG_RIP) == returned and cpu.reg_read(x86.UC_X86_REG_RSP) == stack + 8
    assert cpu.reg_read(x86.UC_X86_REG_RAX) == count
    rounded = count // 8 * 8 if count > 8 else 0
    expected = [*((4 * i, 32) for i in range(0, rounded, 8)), *((4 * i, 4) for i in range(rounded, count))]
    assert reads == expected, (count, reads, expected)
    return dict(count=count, packed_loads=rounded // 8, scalar_loads=count - rounded, returned_counter=count)


def compare(probe):
    totals, witnesses = Counter(), []
    emitter = EmissionProbe(probe.image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    for bound, taken_exit, has_entry in product(("R10", "R8"), (False, True), (False, True)):
        graph, witness = probe.check_saves(bound, taken_exit, has_entry)
        totals.update(cases=1, balanced_graphs=has_entry)
        if has_entry:
            layout, decoded, blocks = encode_graph(graph, emitter, decoder, probe.opcodes)
            witness["execution"] = [execute_load_loop(count, layout, decoded, blocks) for count in SAMPLE_COUNTS]
            witness["emitted_blocks"] = [(offset, block.hex()) for offset, block in zip(layout, blocks, strict=True)]
            totals.update(executed_graphs=1, execution_cases=len(SAMPLE_COUNTS))
        witnesses.append(witness)
    return dict(totals=dict(totals), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerPreheaderSaveProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
