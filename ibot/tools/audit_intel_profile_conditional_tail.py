"""Replay profile-guided outlining of a conditional tail into its own CFG block."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import U64_MAX
from .audit_intel_application_presets import HEAP
from .audit_intel_icp_builders import EXPRESSION_HELPER, VTABLE
from .audit_intel_icp_block_materialization import RANGES as MATERIALIZATION_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL, VECTOR_CODE
from .audit_intel_icp_profile_attachment import RANGES as ANNOTATION_RANGES
from .audit_intel_icp_source_rewrite import RANGES as OFFSET_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profile_count_initialization import ONE
from .audit_intel_profile_fall_through import CTC_NAME, CTC_TAG, RANGES as FALL_THROUGH_RANGES
from .audit_intel_profile_nop_flow import CFI, NopFlowProbe
from .audit_intel_x86_shortening import map_ranges


ENTRY, ADOPT_BLOCKS = 0x2A6630, 0x2A6BB6
LABEL, LABEL_NAME, MIS_NAME = 0x287AB0, 0x1EE2198, 0x1EF7A48
ALLOCATE, RELEASE, REALLOCATE = 0x170A900, 0x1708BA0, 0x170B620
METHODS = ((0xB0, 0x3AE4D0), (0x5D8, 0x3A2B20), (0x6C8, 0x3A2340), (0x818, 0x3ADF90),
           (0x8F8, 0x39A340), (0x950, 0x3AE3C0))
RANGES = {
    "outline_conditional_tail_before_adoption": (ENTRY, ADOPT_BLOCKS),
    "find_cfi_state_at_source": (0x2C45E0, 0x2C470D),
    "create_tail_call_instruction": (0x3AE4D0, 0x3AE57A),
    "select_tail_call_instruction_form": (0x3ADF90, 0x3ADFA7),
    "add_tail_call_annotation": (0x30E2D0, 0x30E2E1),
    "read_branch_target_symbol": (0x3A2B20, 0x3A2B94),
    "convert_unconditional_tail_opcode": (0x3A2340, 0x3A23AD),
    "test_cfi_opcode": (0x39A340, 0x39A347),
    "replace_original_branch_target": (0x3AE3C0, 0x3AE3F8),
    "account_for_adopted_instruction": (0x2C5D20, 0x2C5D5D),
    "remove_matching_annotation_operand": (0x310FA0, 0x311036),
    "remove_original_offset": (0x30EC50, 0x30ECD2),
    "remove_conditional_tail_marker": (0x30EA90, 0x30EB12),
    "add_successor_and_predecessor": (0x2C4710, 0x2C47F3),
    "swap_two_successors_and_profiles": (0x2C4340, 0x2C4373),
    "queue_block_for_adoption": (0x2AF820, 0x2AF9E4),
    "find_or_insert_label_map": (0x292AD0, 0x292BAD),
    "lookup_block_symbol": (0x27F030, 0x27F120),
    **{name: FALL_THROUGH_RANGES[name] for name in (
        "find_last_non_pseudo_instruction", "read_conditional_tail_marker", "get_registered_annotation_name",
        "return_registered_annotation_name", "lookup_annotation_name_with_lock", "read_scalar_annotation_payload",
    )},
    **{name: OFFSET_RANGES[name] for name in ("read_optional_offset", "write_instruction_offset")},
    "attach_annotation_operand": ANNOTATION_RANGES["attach_annotation_operand"],
    **{name: VECTOR_CODE[name] for name in ("allocate_vector_storage", "grow_operand_storage",
                                          "copy_and_destroy_operand_storage", "append_copied_instruction")},
    **{name: MATERIALIZATION_RANGES[name] for name in ("move_instruction_storage", "move_instruction_range",
                                                     "release_instruction_range")},
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + method,)
    for rva, name in ((LABEL_NAME, b"TC"), (CTC_NAME, b"CTCTakenCount"), (MIS_NAME, b"CTCMispredCount")):
        assert image.get_string_at_rva(rva) == name
    for site, operands in (
        (0x2A66F2, hex(0x30E990)), (0x2A6817, "qword ptr [rax + 0x5d8]"), (0x2A6851, "r10, qword ptr [rdx + 0x818]"),
        (0x2A68AD, hex(0x30EC50)), (0x2A6AB5, hex(0x2C4710)), (0x2A6ABA, "qword ptr [rdi + 0x98], rbx"),
        (0x2A6AFA, "qword ptr [rax + 0x950]"), (0x2A6B31, hex(0x2C4340)), (0x2A6B47, hex(0x30EA90)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ConditionalTailProbe(NopFlowProbe):
    builder_table_size = 0x958

    def __init__(self, image):
        super().__init__(image)
        callbacks = {LABEL: self.make_label, EXPRESSION_HELPER: self.make_expression,
                     ALLOCATE: self.allocate, RELEASE: self.release_memory, REALLOCATE: self.reallocate}
        map_ranges(self.machine, image, (*RANGES.values(), (ADOPT_BLOCKS, ADOPT_BLOCKS + 1),
                   *((addr, addr + 1) for addr in callbacks)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CTC_NAME, CTC_NAME + 14), (MIS_NAME, MIS_NAME + 16),
                   (LABEL_NAME, LABEL_NAME + 3), (ONE, ONE + 4)), UC_PROT_READ, reuse_pages=True)
        for address, callback in callbacks.items():
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def make_label(self, vm, address, size, data):
        request = vm.reg_read(UC_X86_REG_RDX)
        assert vm.reg_read(UC_X86_REG_RCX) == self.mc_context
        assert self.get(request, "Q") == (LABEL_NAME,) and self.get(request + 0x20, "H") == (0x103,)
        self.labels.append(self.reserve(0x28))
        vm.reg_write(UC_X86_REG_RAX, self.labels[-1])

    def new_expression(self, symbol):
        expression = self.reserve(0x20)
        self.put(expression, "B7x2Q", 2, 0, symbol)
        return expression

    def make_expression(self, vm, address, size, data):
        vm.reg_write(UC_X86_REG_RAX, self.new_expression(vm.reg_read(UC_X86_REG_RCX)))

    def release_memory(self, vm, address, size, data):
        self.allocations.pop(vm.reg_read(UC_X86_REG_RCX))

    def reallocate(self, vm, address, size, data):
        pointer, size = vm.reg_read(UC_X86_REG_RCX), vm.reg_read(UC_X86_REG_RDX)
        output = self.reserve(size)
        self.machine.mem_write(output, bytes(self.machine.mem_read(pointer, min(size, self.allocations.pop(pointer)))))
        vm.reg_write(UC_X86_REG_RAX, output)

    def normalized(self, address):
        op, flags, location, operands, count, cap = self.get(address, "IIQQII")
        assert count <= cap and flags == 0
        rows = [self.get(operands + i * 16, "B7xQ") for i in range(count)]
        return op, [(kind, self.get(value + 0x10, "Q")[0] if kind == SYMBOL else value) for kind, value in rows]

    def setup_tail_fixture(self, quality, func_count):
        self.heap, self.allocations, self.locked, self.labels = HEAP, {}, False, []
        function, context = self.reserve(0x430), self.reserve(0x3F0)
        self.mc_context = self.reserve(0x40)
        self.seed_builder(context, False)
        self.seed_annotation_names(((CTC_NAME, b"CTCTakenCount", CTC_TAG), (MIS_NAME, b"CTCMispredCount", 0x76)))
        table, = self.get(self.builder, "Q")
        for slot, method in METHODS:
            self.put(table + slot, "Q", method)
        self.put(context + 0x360, "Q", self.mc_context)
        self.put(function + 0xA0, "Q", context)
        self.put(function + 0x1A8, "QI", func_count, quality)
        labels = self.reserve(16 * 16)
        self.put(labels, "32Q", *((0xFFFFFFFFFFFFF000, 0) * 16))
        self.put(function + 0x2A8, "QIII", labels, 0, 0, 16)
        return function

    def seed_source(self, block, symbol, form, offset, taken, misses, pseudo):
        operands = [(SYMBOL, self.new_expression(symbol)), (IMMEDIATE, 4), (MARKER, 0)]
        if form == "conditional_tail":
            operands.append((IMMEDIATE, (5 << 56) | 0x1234))
        if offset is not None:
            operands.append((IMMEDIATE, (6 << 56) | offset))
        for tag, count in ((CTC_TAG, taken), (0x76, misses)):
            if count is not None:
                owner = self.reserve(16)
                self.put(owner + 8, "Q", count)
                operands.append((IMMEDIATE, (tag << 56) | owner))
        code, ops = self.reserve(64 if pseudo else 32), self.reserve(16 * len(operands))
        self.put(block, "2Q", code, code + (64 if pseudo else 32))
        self.put(code, "IIQQII", 0x797, 0, 0, ops, len(operands), len(operands))
        for index, operand in enumerate(operands):
            self.put(ops + 16 * index, "B7xQ", *operand)
        if pseudo:
            self.put(code + 32, "I", CFI)
        return code

    def outline(self, form, quality, func_count, offset, taken, misses, has_fallthrough, pseudo):
        function = self.setup_tail_fixture(quality, func_count)
        initial, other, layout = self.reserve(0xD0), self.reserve(0xD0), self.reserve(16)
        self.put(function + 0x3E0, "QII", layout, 2, 2)
        self.put(layout, "2Q", initial, other)
        self.put(initial + 0x68, "Q", function)
        self.put(initial + 0x80, "I", 0x18)
        self.put(initial + 0xAC, "I", 41)
        self.put(other + 0x68, "Q", function)
        successors, profiles = self.reserve(16), self.reserve(32)
        self.put(initial + 0x28, "QIIQII", successors, has_fallthrough, 2, profiles, has_fallthrough, 2)
        if has_fallthrough:
            self.put(successors, "Q", other)
            self.put(profiles, "2Q", 53, 7)
        symbol = 0x5400100
        code = self.seed_source(initial, symbol, form, offset, taken, misses, pseudo)
        before = self.normalized(code)
        vm = self.machine
        vm.reg_write(UC_X86_REG_RCX, function)
        vm.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        vm.emu_start(ENTRY, ADOPT_BLOCKS, count=50000)
        assert vm.reg_read(UC_X86_REG_RIP) == ADOPT_BLOCKS and not self.locked
        pending, end = self.get(vm.reg_read(UC_X86_REG_RSP) + 0x40, "2Q")
        updated = self.normalized(code)
        count, = self.get(initial + 0x30, "I")
        edge_words = [self.get(profiles + 16 * index, "2Q") for index in range(count)]
        if form != "conditional_tail":
            assert end == pending and self.labels == [] and updated == before
            assert edge_words == ([(53, 7)] if has_fallthrough else [])
            return None
        assert end == pending + 8 and len(self.labels) == 1
        block, = self.get(pending, "Q")
        valid = quality == 0x3F800000 and func_count != U64_MAX
        expected_count, expected_miss = (taken or 0, misses or 0) if valid else (U64_MAX, U64_MAX)
        assert edge_words == [(expected_count, expected_miss), *([(53, 7)] if has_fallthrough else [])]
        assert self.get(successors, "Q") == (block,)
        assert self.get(block + 0x68, "2Q") == (function, self.labels[0])
        preds, n = self.get(block + 0x18, "QI")
        assert n == 1 and self.get(preds, "Q") == (initial,)
        assert self.get(block + 0x80, "I") == (0x18,) and self.get(block + 0xAC, "I") == (41,)
        assert self.get(block + 0x98, "Q") == (expected_count,)
        assert updated == (0x797, [(SYMBOL, self.labels[0]), *[row for row in before[1][1:]
                                                             if row[1] >> 56 not in (5, 6)]])
        begin, finish = self.get(block, "2Q")
        assert finish == begin + 32
        expected = [(SYMBOL, symbol), (MARKER, 0), (IMMEDIATE, (4 << 56) | 1)]
        if offset is not None:
            expected.append((IMMEDIATE, (6 << 56) | offset))
        assert self.normalized(begin) == (0x7AD, expected)
        return dict(count=expected_count, miss=expected_miss, source_offset=offset, block_offset=0x18)


def compare(image):
    probe = ConditionalTailProbe(image)
    totals = dict(cases=0, outlined=0, original_branches=0)
    witnesses = []
    for form, quality, count, offset, (taken, misses), fallthrough, pseudo in product(
        ("branch", "conditional_tail"), (0x3F800000, 0x3F000000, 0x7FC00000), (73, U64_MAX),
        (None, 0, 0x1234), ((None, None), (17, None), (None, 3), (37, 18), (U64_MAX, U64_MAX)), (0, 1), (False, True),
    ):
        result = probe.outline(form, quality, count, offset, taken, misses, fallthrough, pseudo)
        totals["cases"] += 1
        totals["outlined" if result else "original_branches"] += 1
        if offset == 0x1234 and pseudo and result and fallthrough:
            witnesses.append(dict(quality_bits=quality, function_count=count, input_counts=(taken, misses), final=result))
    return dict(**totals, witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded conditional branches and metadata", "temporary labels, MC expressions and allocation"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
