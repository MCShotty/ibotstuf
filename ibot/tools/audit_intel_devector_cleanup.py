"""Replay the original cleanup of dead zero definitions, compares, and branch rows."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R15, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import CleanupFacts, DEFAULT_BLOCK_THRESHOLD, dead_instruction_indices
from ibot.reference.x86_shortening import Instruction
from .audit_intel_devector_branch_gate import THRESHOLD
from .audit_intel_devector_merging import BEFORE_ZERO_COMBINATION, DevectorMergeProbe, graph_fixture
from .audit_intel_icp_aggressive_index import NATIVE as REGISTER_CODE
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_pass import RANGES as LOG_RANGES
from .audit_intel_ntstore import RANGES as COMPARE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vector_recipes import RANGES as RECIPE_RANGES
from .audit_intel_x86_shortening import DESCRIPTORS, VTABLE, map_ranges


CLEANUP, SORT, READ_REMOVALS, ERASE, BEFORE_REANALYSIS = 0x393410, 0x394360, 0x393BEE, 0x393D6E, 0x39192B
METHODS = ((0x160, 0x39BD30), (0x2C0, 0x3A6FD0), (0x380, 0x39DBA0), (0x6A8, 0x310910), (0x738, 0x3A2ED0))
RANGES = {
    "run_cleanup_after_pruning_and_merging": (BEFORE_ZERO_COMBINATION, BEFORE_REANALYSIS),
    "scan_and_remove_dead_instruction_rows": (CLEANUP, 0x393EAB),
    "sort_removal_indices": (SORT, 0x394768),
    "choose_sort_pivot": (0x3949D0, 0x394B20),
    "check_mov_mnemonic_prefix": (0x3A6FD0, 0x3A7014),
    "check_writes_flags": (0x39DBA0, 0x39DBB0),
    "check_writes_register": REGISTER_CODE["register_descriptor_method"],
    "x86_register_definitions": REGISTER_CODE["register_definitions"],
    "x86_super_register_query": REGISTER_CODE["super_register_query"],
    "first_explicit_def": RECIPE_RANGES["first_explicit_def"],
    "write_unsigned_row_index": (0x2C0110, 0x2C012F),
}
LOG_DATA = ((0x1FA8AF0, 0x1FA8B1E), (0x1EE305C, 0x1EE3060), (0x1FABC70, 0x1FABC79))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, rva in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + rva
    assert rip_target(instructions[0x393473], 1) == THRESHOLD
    for site, mnemonic, operands in (
        (0x391926, "call", "0x393410"), (0x39347E, "cmp", "qword ptr [rcx + 0x98], rax"),
        (0x39354E, "cmp", "ax, word ptr [rsp + 0xe0]"), (0x393589, "call", "qword ptr [rax + 0x738]"),
        (0x3935AF, "jne", "0x393623"), (0x3935FF, "jne", "0x3938a8"),
        (0x39363D, "call", "qword ptr [rax + 0x2c0]"), (0x3938D9, "call", "qword ptr [rax + 0x160]"),
        (0x393903, "call", "qword ptr [rax + 0x380]"), (0x393A6C, "call", "qword ptr [rax + 0x5d8]"),
        (0x393A93, "cmp", "qword ptr [rcx + 0x70], rax"), (READ_REMOVALS, "call", "0x394360"),
        (0x393D72, "call", "0x2af220"), (0x393DBD, "jmp", "0x3934a0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    assert [image.get_string_at_rva(start) for start, _ in LOG_DATA] == [
        b"IBOT-INFO: DeVector removed dead instruction: ", b"'s ", b"th inst \n",
    ]
    return dict(ranges=ranges, builder_methods=METHODS, minimum_block_count=DEFAULT_BLOCK_THRESHOLD,
                fixtures=["decoded instruction vectors, CFG successor lists, and block counts",
                          "assembler register metadata and writable diagnostics stream", "runtime allocation and string length"])


class DevectorCleanupProbe(DevectorMergeProbe):
    stop_site = BEFORE_REANALYSIS

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (
            *RANGES.values(), (BEFORE_REANALYSIS, BEFORE_REANALYSIS + 5),
            *(LOG_RANGES[name] for name in ("write_unsigned_number", "format_unsigned_number", "format_short_unsigned_number",
                                           "write_summary_text", "append_summary_data")),
            *(COMPARE_RANGES[name] for name in ("skip_compare_or_test", "compare_predicate", "test_predicate")),
        ), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, LOG_DATA, UC_PROT_READ, reuse_pages=True)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        self.machine.hook_add(UC_HOOK_CODE, self.removal_plan, begin=READ_REMOVALS, end=READ_REMOVALS)
        self.machine.hook_add(UC_HOOK_CODE, self.note_removal, begin=ERASE, end=ERASE)

    def removal_plan(self, uc, address, size, data):
        begin, end = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        if begin != end:
            self.plans.append(self.get(begin, f"{(end - begin) // 4}I"))

    def note_removal(self, uc, address, size, data):
        block = uc.reg_read(UC_X86_REG_R15)
        row = uc.reg_read(UC_X86_REG_R8)
        self.removals.append((self.block_id(block), (row - self.get(block, "Q")[0]) // 32, self.instruction(row)[2]))

    def cleanup(self, rows, count, successors, *, names, spare):
        self.plans, self.removals = [], []
        self.blocks, stream, log = self.prepare_graph(
            (count, 0, 0), (rows, (Row("RET64", 0x7000),), (Row("RET64", 0x7001),)),
            (tuple((dst, 100, 7) for dst in successors), (), ()), named_symbols=names, spare=spare,
        )
        self.call(CLEANUP, ((UC_X86_REG_RCX, self.function), (UC_X86_REG_RDX, self.context)), count=350_000)
        self.log = bytes(self.machine.mem_read(log, self.get(stream + 0x20, "Q")[0] - log))
        return self.state_after_merging(self.blocks)[0][0][3]

    def sort_indices(self, values):
        self.heap_cursor, self.allocations = self.heap_base, {}
        stored = self.reserve(max(4, len(values) * 4))
        if values:
            self.put(stored, f"{len(values)}I", *values)
        begin, end = stored, stored + 4 * len(values)
        self.call(SORT, ((UC_X86_REG_RCX, begin), (UC_X86_REG_RDX, end), (UC_X86_REG_R8, len(values))), count=100_000)
        return self.get(stored, f"{len(values)}I")

    def first_definition(self, row):
        start = DESCRIPTORS - 32 * self.opcodes[row.opcode]
        num_defs, = self.get(start + 4, "B")
        return next((value for kind, value in row.operands[:num_defs] if kind == REGISTER), 0)

    def facts(self, row):
        if row.opcode in ("CMP64ri8", "TEST64ri32"):
            return CleanupFacts(compare_or_test=True, writes_flags=True, first_definition=self.first_definition(row))
        if row.opcode.startswith(("JCC", "JMP")):
            return CleanupFacts(branch=True, branch_target=row.operands[0][1])
        return CleanupFacts(first_definition=self.first_definition(row), writes_flags=row.opcode in ("ADD64ri8", "XOR32rr"))


def examples(probe):
    rax, eax, rcx, rdx, rbp = map(probe.reg, ("RAX", "EAX", "RCX", "RDX", "RBP"))
    ymm0, ymm1, ymm2, xmm0, xmm2 = map(probe.reg, ("YMM0", "YMM1", "YMM2", "XMM0", "XMM2"))
    imm = IMMEDIATE, 0
    move = Row("MOV64ri32", 0, (rax, imm))
    move32 = Row("MOV32ri", 0, (eax, imm))
    xor = Row("XOR32rr", 0, (eax,) * 3)
    vxor = Row("VXORPSYrr", 0, (ymm0, ymm2, ymm2))
    late_vxor = Row("VXORPSYrr", 0, (ymm1, ymm2, ymm2))
    use = Row("MOV64rr", 0, (rdx, rax))
    kill = Row("MOV64ri32", 0, (rax, (IMMEDIATE, 7)))
    kill32 = Row("MOV32ri", 0, (eax, (IMMEDIATE, 3)))
    noop = Row("NOOP", 0)
    one = IMMEDIATE, 1
    compare = Row("CMP64ri8", 0, (rcx, one))
    test = Row("TEST64ri32", 0, (rcx, one))
    add = Row("ADD64ri8", 0, (rbp, rbp, one))
    jump = Row("JMP_1", 0, ((SYMBOL, 2),))
    branch = Row("JCC_1", 0, ((SYMBOL, 2), (IMMEDIATE, 5)))
    ret = Row("RET64", 0)
    return {
        "two_movs": (move, move, ret),
        "two_xors": (xor, xor, ret),
        "different_register_widths": (move, move32, ret),
        "intervening_use": (move, use, move, ret),
        "intervening_def_then_use": (move, kill, use, move, ret),
        "intervening_alias_def_then_use": (move, kill32, use, move, ret),
        "use_before_intervening_def": (move, use, kill, move, ret),
        "xor_then_mov": (xor, move32, ret),
        "mov_then_xor": (move32, xor, ret),
        "vector_zero_with_alias_use": (vxor, Row("VMOVAPSrr", 0, (xmm0, xmm2)), late_vxor, ret),
        "vector_zero_with_destination_use": (vxor, Row("VMOVAPSYrr", 0, (ymm1, ymm0)), late_vxor, ret),
        "three_identical_movs": (move, move, move, noop, ret),
        "overwritten_cmp": (compare, add, ret),
        "overwritten_test": (test, add, ret),
        "flag_preserving_move": (compare, use, ret),
        "compare_before_conditional": (compare, branch, ret),
        "interior_jump": (jump, noop, ret),
        "terminal_jump": (noop, jump),
        "exposed_compare_pair": (compare, jump, add, ret),
        "multiple_removal_kinds": (compare, add, xor, xor, jump, noop, ret),
    }


def model(probe, rows, count, successors):
    output = list(rows)
    removed = []
    while count >= DEFAULT_BLOCK_THRESHOLD:
        instructions = tuple(Instruction(row.opcode, row.flags, row.location, row.operands) for row in output)
        plan = dead_instruction_indices(instructions, [probe.facts(row) for row in output], set(successors), probe.aliases)
        if not plan:
            break
        for index in plan:
            removed.append((0, index, output.pop(index).location))
    return tuple(output), removed


def compare(image):
    probe = DevectorCleanupProbe(image)
    totals, samples = Counter(), []
    assert probe.registers[0x1C] == "EFLAGS"
    for size, style in product((0, 1, 2, 7, 32, 33, 41, 72, 101), ("asc", "desc", "repeated", "scrambled")):
        values = {"asc": tuple(range(size)), "desc": tuple(reversed(range(size))),
                  "repeated": tuple(i % 11 for i in range(size)),
                  "scrambled": tuple((0xAA9B2FE3 * i) & 0xFFFFFFFF for i in range(size))}[style]
        assert probe.sort_indices(values) == tuple(sorted(values, reverse=True)), (size, style)
        totals.update(sorts=1, sorted_values=len(values))
    for (name, rows), count, successors, names, spare in product(
        examples(probe).items(), (0, 9_999, 10_000, 35_000, UNKNOWN_COUNT), ((1,), (1, 2)), (False, True), (0, 5),
    ):
        numbered = tuple(row._replace(location=0x4000 + 0x10 * i) for i, row in enumerate(rows))
        expected, removals = model(probe, numbered, count, successors)
        actual = probe.cleanup(numbered, count, successors, names=names, spare=spare)
        case = (name, count, successors, names, spare)
        assert (actual, probe.removals) == (expected, removals), (case, actual, expected, probe.removals, removals, probe.plans)
        expected_log = "".join(f"IBOT-INFO: DeVector removed dead instruction: {'bb0' if names else ''}'s {i}th inst \n"
                               for _, i, _ in removals)
        assert probe.log == expected_log.encode("ascii"), (case, probe.log, expected_log)
        repeated = sum(len(plan) - len(set(plan)) for plan in probe.plans)
        totals.update(blocks=1, changed=bool(removals), removals=len(removals), rounds=len(probe.plans),
                      repeated_removal_indices=repeated)
        if count == 10_000 and successors == (1,) and not names and not spare:
            samples.append(dict(case=name, removal_plans=probe.plans, removal_order=removals,
                                retained_opcodes=[row.opcode for row in actual]))
    links = ((2,), (4,), (3,), (1, 4), ())
    counts, rows, edges = graph_fixture(probe, links, extreme_counts=False)
    for head_count in (9_999, 10_000, UNKNOWN_COUNT):
        probe.plans, probe.removals = [], []
        final, _, retired = probe.from_post_pruning((head_count, *counts[1:]), rows, edges, tuple(range(len(rows))),
                                                    dict.fromkeys(range(len(rows)), 7), 0, None, 0)
        expected = (*rows[0], *rows[2]) if head_count == 9_999 else (rows[0][0], *rows[2])
        assert probe.merges == [(0, 2)] and retired == (2,) and final[0][3] == expected
        totals.update(integrated_merges=1, retired_label_jumps_removed=len(probe.removals))
    return dict(totals=dict(totals), examples=samples)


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
