"""Replay the native de-vectorization gate for one-sided conditional branches."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import DEFAULT_BLOCK_THRESHOLD, one_sided_branch_index
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_jump_cfg import LOOKUP_EDGE
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vector_pairs import VectorPairProbe
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, DESCRIPTORS, INST, OPCODE_COUNT, VTABLE, map_ranges


GATE, THRESHOLD = 0x392D50, 0x220B9A0
CONDITIONAL_BRANCH, CONDITIONAL_DESCRIPTOR = 0x39A080, 0x2DB630
METHODS = ((VTABLE, 0x20, CONDITIONAL_BRANCH), (ANALYSIS_VTABLE, 0x20, CONDITIONAL_DESCRIPTOR))
REPLAY_RANGES = {
    "admit_one_sided_branch": (GATE, 0x392E02),
    "builder_conditional_branch": (CONDITIONAL_BRANCH, 0x39A08B),
    "conditional_instruction_descriptor": (CONDITIONAL_DESCRIPTOR, 0x2DB653),
    "look_up_successor_profile": LOOKUP_EDGE,
}
RANGES = {
    **REPLAY_RANGES,
    "initialize_devector_block_threshold": (0x215A9B, 0x215AE5),
    "gate_before_zero_definition_motion": (0x3915D0, 0x3915E7),
    "gate_before_dominator_branch_rewrite": (0x391850, 0x391872),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for table, slot, method in METHODS:
        target, = struct.unpack("<Q", read_rva(image, table + slot, 8))
        assert target == image.OPTIONAL_HEADER.ImageBase + method
    option = image.get_string_at_rva(rip_target(instructions[0x215A9B], 1)).decode("ascii")
    assert option == "de-vector-bb-ec-threshold"
    assert rip_target(instructions[0x215ADB], 0) == rip_target(instructions[0x392D6A], 1) == THRESHOLD
    assert instructions[0x215ADB].operands[1].imm == DEFAULT_BLOCK_THRESHOLD
    for address, mnemonic, operands in (
        (0x3915DE, "call", "0x392d50"), (0x391853, "cmp", "qword ptr [rdi + 0x98], 0"),
        (0x391865, "call", "0x392d50"),
        (0x392D76, "cmp", "qword ptr [rcx + 0x98], rax"), (0x392D7D, "jb", "0x392de5"),
        (0x392D9D, "call", "qword ptr [rax + 0x20]"), (0x392DAE, "call", "0x2c4300"),
        (0x392DC1, "call", "0x2c4300"), (0x392DC6, "mov", "rcx, qword ptr [rax]"),
        (0x2DB644, "and", "eax, 0xd00"), (0x2DB649, "cmp", "rax, 0x400"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(address), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS, option=dict(name=option, rva=THRESHOLD, default=DEFAULT_BLOCK_THRESHOLD),
                fixtures=["decoded blocks and two successor profile records", "instruction descriptor and allocation state"])


class DevectorBranchProbe(VectorPairProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(REPLAY_RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        for site, callback in ((0x392D90, self.note_instruction), (LOOKUP_EDGE[0], self.note_profile)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def conditional_opcodes(self):
        conditional = []
        for index in range(OPCODE_COUNT):
            self.put(INST, "I", index)
            observed = self.call(CONDITIONAL_BRANCH, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST))) & 0xFF
            flags, = self.get(DESCRIPTORS - index * 32 + 0x10, "I")
            assert observed == int((flags & 0xD00) == 0x400), index
            if observed:
                conditional.append(self.opcode_name(index))
        return conditional

    def note_instruction(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RBX)
        self.scanned.append((pointer - self.code) // 32)

    def note_profile(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.source
        self.looked_up.append(self.targets.index(uc.reg_read(UC_X86_REG_RDX)))

    def branch_gate(self, rows, count, edges, misses, threshold):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.scanned, self.looked_up = [], []
        context, self.source, successors, profile = (self.reserve(size) for size in (0x480, 0xD0, 16, 32))
        self.targets = tuple(self.reserve(0xD0) for _ in edges)
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(self.source + 0x98, "Q", count)
        self.put(self.source + 0x28, "Q2IQ2I", successors, 2, 2, profile, 2, 2)
        self.put(successors, "2Q", *self.targets)
        self.put(profile, "4Q", edges[0], misses[0], edges[1], misses[1])
        self.write_block_code(self.source, rows, 0)
        self.code, = self.get(self.source, "Q")
        self.put(THRESHOLD, "I", threshold)
        admitted = self.call(GATE, ((UC_X86_REG_RCX, self.source), (UC_X86_REG_RDX, context)), count=3000) & 0xFF
        assert admitted in (0, 1)
        assert self.get(profile, "4Q") == (edges[0], misses[0], edges[1], misses[1])
        return admitted


def compare(image):
    probe = DevectorBranchProbe(image)
    conditional = probe.conditional_opcodes()
    assert len(conditional) == 18
    symbol = (SYMBOL, EXPRESSION)
    flag = (IMMEDIATE, 4)
    rax = (REGISTER, probe.registers.index("RAX"))
    comparison = Row("CMP64ri8", 0x4400, (rax, (IMMEDIATE, 5)))
    branch = Row("JCC_1", 0x4401, (symbol, flag))
    controls = {
        "empty": (), "compare": (comparison,), "unconditional": (Row("JMP_1", 0x4400, (symbol,)),),
        "short_conditional": (branch,), "compare_and_long": (comparison, Row("JCC_4", 0x4401, (symbol, flag))),
        "count_branch": (Row("JRCXZ", 0x4400, (symbol,)),), "loop": (Row("LOOP", 0x4400, (symbol,)),),
        "call": (Row("CALL64r", 0x4400, (rax,)),), "return": (Row("RET64", 0x4400),),
    }
    counts = (0, 1, 9_999, 10_000, 10_001, 0xFFFFFFFF, 1 << 32, 1 << 63, UNKNOWN_COUNT)
    pairs = ((0, 0), (0, 1), (1, 0), (1, 1), (0, UNKNOWN_COUNT), (UNKNOWN_COUNT, 0),
             (UNKNOWN_COUNT, UNKNOWN_COUNT), (1 << 32, 0), (0, 1 << 63))
    thresholds = (0, 1, DEFAULT_BLOCK_THRESHOLD, 0xFFFFFFFF)
    totals, samples = Counter(), []
    for (name, rows), count, edges, threshold, misses in product(
        controls.items(), counts, pairs, thresholds, ((0, 0), (99, UNKNOWN_COUNT)),
    ):
        flags = tuple(row.opcode in conditional for row in rows)
        chosen = one_sided_branch_index(count, flags, edges, threshold)
        scanned = (chosen + 1 if chosen is not None else len(rows)) if count >= threshold else 0
        profiles = sum(flags[:scanned])
        assert probe.branch_gate(rows, count, edges, misses, threshold) == (chosen is not None)
        assert probe.scanned == list(range(scanned)) and probe.looked_up == [0, 1] * profiles
        totals.update(cases=1, admitted=chosen is not None, instructions_scanned=scanned, profile_lookups=2 * profiles,
                      unknown_source_admitted=count == UNKNOWN_COUNT and chosen is not None,
                      unknown_edge_admitted=UNKNOWN_COUNT in edges and chosen is not None)
        if name == "short_conditional" and misses == (0, 0) and threshold == DEFAULT_BLOCK_THRESHOLD and count in (9999, 10_000):
            samples.append(dict(block_count=count, edge_counts=edges, admitted=chosen is not None))
    return dict(totals=dict(totals), conditional_opcodes_checked=OPCODE_COUNT, conditional_opcodes=conditional, examples=samples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
