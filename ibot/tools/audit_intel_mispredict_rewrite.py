"""Replay Intel's application of a lowered branch conversion to the CFG."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.mispredict import RegionRewrite, rewrite_region_head
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_aggressive_index import ADD64rr, RAX, RCX, RDX
from .audit_intel_icp_call_cfg import RANGES as CFG_RANGES
from .audit_intel_icp_index_fetch import IndexFetchProbe, RANGES as VECTOR_RANGES
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_mispredict_admission import REWRITE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


FUNCTION, CONTEXT, MANAGER, REGION, ENTRY, LANDING, LOWERED, BLOCK_BASE = (
    0x5180000 + offset for offset in (0, 0x500, 0xA00, 0xB00, 0xC00, 0xD00, 0xE00, 0x1000)
)
X86_CONDITIONAL, DESCRIPTOR = 0x39A080, 0x2DB630
RANGES = {
    "apply_lowered_region": (REWRITE, 0x36A581),
    "resolve_region_context": (0x859DA0, 0x859DAC),
    "last_non_pseudo_instruction": (0x2C4550, 0x2C45D7),
    "is_conditional_branch": (X86_CONDITIONAL, 0x39A08B),
    "descriptor_is_conditional_branch": (DESCRIPTOR, 0x2DB653),
    **{name: CFG_RANGES[name] for name in ("append_successor", "clear_successors")},
    **{name: VECTOR_RANGES[name] for name in ("update_instruction_count", "move_remaining_instructions")},
    "append_instruction_with_growth": (0x2AF3F0, 0x2AF580),
}
OPCODES = {"JCC_1": 0x797, "JMP_1": 0x7AB, "ADD64rr": ADD64rr, "NOOP": 0xB04,
           "CFI_INSTRUCTION": 3, "EH_LABEL": 4}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in ((VTABLE, 0x20, X86_CONDITIONAL), (ANALYSIS_VTABLE, 0x20, DESCRIPTOR)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x36A438, "call", "0x2c4a40"), (0x36A445, "call", "0x2c4550"), (0x36A477, "call", "qword ptr [rax + 0x20]"),
        (0x36A49B, "call", "0x2c5d20"), (0x36A4AB, "call", "0x2af220"),
        (0x36A4EC, "call", "0x2c5d20"), (0x36A525, "call", "0x28f1e0"), (0x36A537, "call", "0x2af3f0"),
        (0x36A553, "cmp", "rax, -1"), (0x36A557, "cmovne", "rbp, rax"), (0x36A55B, "xor", "r9d, r9d"),
        (0x36A57C, "jmp", "0x2c4710"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded region head and pre-lowered instructions",
                                                "entry and exit links, profile counts and runtime allocation"])


class MispredictRewriteProbe(IndexFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        inherited = {
            "is_conditional_branch", "descriptor_is_conditional_branch", "update_instruction_count",
            "move_remaining_instructions", "append_instruction_with_growth",
        }
        map_ranges(self.machine, image, tuple(span for name, span in RANGES.items() if name not in inherited),
                   UC_PROT_READ | UC_PROT_EXEC)
        for name in ("is_conditional_branch", "descriptor_is_conditional_branch"):
            start, end = RANGES[name]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(FUNCTION, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x20, "Q", X86_CONDITIONAL)
        self.put(ANALYSIS_VTABLE + 0x20, "Q", DESCRIPTOR)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(MANAGER + 0x60, "Q", FUNCTION)
        self.put(REGION + 0x30, "2Q", ENTRY, LANDING)
        self.put(ENTRY + 0x40, "Q", MANAGER)
        for name, opcode in OPCODES.items():
            assert self.opcode_name(opcode) == name

    def seed_code(self, rows, spare):
        operands = tuple(self.reserve(16 * len(inst.operands)) if inst.operands else 0 for inst in rows)
        capacity = len(rows) + spare
        begin = self.reserve(32 * capacity) if capacity else 0
        for i, (inst, storage) in enumerate(zip(rows, operands, strict=True)):
            address = begin + 32 * i
            self.put_instruction(address, storage or address + 32, OPCODES[inst.opcode], inst.flags,
                                 inst.location, inst.operands)
        return begin, begin + 32 * len(rows), begin + 32 * capacity

    def seed_vector(self, header, fmt, rows, spare):
        width = struct.calcsize("<" + fmt)
        capacity = len(rows) + spare
        address = self.reserve(width * capacity) if capacity else header + 0x10
        for i, row in enumerate(rows):
            self.put(address + i * width, fmt, *row)
        self.put(header, "QII", address, len(rows), capacity)

    def rewrite_region(self, head, lowered, old_targets, landing, execution_count, spare, predecessor_spare):
        blocks = tuple(BLOCK_BASE + 0x180 * i for i in range(5))
        source, other = blocks[0], blocks[-1]
        self.heap_cursor, self.allocations = HEAP, {}
        self.put(ENTRY, "Q", source)
        self.put(LANDING, "Q", blocks[landing])
        for address in blocks:
            self.put(address + 0x68, "Q", FUNCTION)
        self.put(source, "3Q", *self.seed_code(head, spare))
        self.put(source + 0x98, "Q", execution_count)
        self.put(source + 0xA8, "I", sum(row.opcode in PSEUDOS for row in head))
        code, _, _ = self.seed_code(lowered, 0)
        self.put(LOWERED, "QII", code, len(lowered), len(lowered))
        self.seed_vector(source + 0x28, "Q", tuple((blocks[i],) for i in old_targets), 0)
        self.seed_vector(source + 0x38, "2Q", tuple((100 + 3 * i, 7 + i) for i in range(len(old_targets))), 0)
        for i, address in enumerate(blocks[1:4], 1):
            predecessors = ((other,), *((source,) for dest in old_targets if dest == i))
            self.seed_vector(address + 0x18, "Q", predecessors, predecessor_spare)
        self.seed_vector(source + 0x18, "Q", ((other,),), 0)
        self.call(REWRITE, ((UC_X86_REG_RCX, REGION), (UC_X86_REG_RDX, LOWERED)), count=35_000)
        dest, count = self.get(source + 0x28, "QI")
        assert count == 1 and self.get(dest, "Q") == (blocks[landing],)
        for address in blocks[:4]:
            expected = (other, source) if address == blocks[landing] else (other,)
            predecessors, length = self.get(address + 0x18, "QI")
            assert self.get(predecessors, f"{length}Q") == expected
        weights, count = self.get(source + 0x38, "QI")
        assert count == 1 and self.get(source + 0x98, "Q") == (execution_count,)
        start, end, cap = self.get(source, "3Q")
        assert start <= end <= cap and (end - start) % 32 == 0
        rows = tuple(Instruction(*self.instruction(address)) for address in range(start, end, 32))
        assert self.get(source + 0xA8, "I") == (sum(row.opcode in PSEUDOS for row in rows),)
        copy = tuple(Instruction(*self.instruction(code + 32 * i)) for i in range(len(lowered)))
        assert copy == lowered
        return RegionRewrite(rows, *self.get(weights, "2Q"))


PSEUDOS = {"CFI_INSTRUCTION", "EH_LABEL"}
FORMS = {
    "A": ("ADD64rr", ((REGISTER, RAX), (REGISTER, RCX), (REGISTER, RDX))),
    "B": ("JCC_1", ((SYMBOL, 0x12340), (IMMEDIATE, 6))),
    "J": ("JMP_1", ((SYMBOL, 0x12840),)),
    "N": ("NOOP", ()),
    "C": ("CFI_INSTRUCTION", ((IMMEDIATE, 7),)),
    "L": ("EH_LABEL", ((SYMBOL, 0x23450),)),
}


def rows(pattern, start):
    return tuple(Instruction(FORMS[token][0], 0x24 + i, start + i * 11, FORMS[token][1])
                 for i, token in enumerate(pattern))


def compare(image):
    probe = MispredictRewriteProbe(image)
    digest = hashlib.sha256()
    totals = dict(rewrites=0, removed_branches=0, copied_instructions=0, recovered_exit_edges=0,
                  zero_count_for_unknown=0, old_successor_edges=0)
    graph_shapes = (((1, 2), 3), ((1, 2), 1), ((2, 1), 2), ((1, 1), 1), ((1,), 3), ((), 3))
    for shape, output, graph, count, spare in product(
        ("", "B", "ABC", "BLCC", "CACBCL", "JCL", "NCAA", "CCL", "BACJ", "BAN"), ("", "A", "ANC", "ACANAL"),
        graph_shapes, (0, 17, 1000, 1 << 63, UNKNOWN_COUNT), (0, 8),
    ):
        head, lowered = rows(shape, 0x10A0), rows(output, 0x20A0)
        old_targets, landing = graph
        real = next((i for i in range(len(head) - 1, -1, -1) if head[i].opcode not in PSEUDOS), None)
        branch = real if real is not None and head[real].opcode == "JCC_1" else None
        actual = probe.rewrite_region(head, lowered, old_targets, landing, count, spare, spare // 4)
        expected = rewrite_region_head(head, lowered, branch, count)
        assert actual == expected, (head, lowered, old_targets, landing, count, spare, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["rewrites"] += 1
        totals["removed_branches"] += branch is not None
        totals["copied_instructions"] += len(lowered)
        totals["recovered_exit_edges"] += 1
        totals["zero_count_for_unknown"] += count == UNKNOWN_COUNT
        totals["old_successor_edges"] += len(old_targets)
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
