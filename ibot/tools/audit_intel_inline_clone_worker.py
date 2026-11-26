"""Replay Intel's clone worker for single-block x86 callees."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_false_dep_callee_admission import RANGES as CALLEE_RANGES
from .audit_intel_hfsort_layout import SUPPORT as HFSORT_SUPPORT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_inline_candidates import METHODS as CANDIDATE_METHODS, RANGES as CANDIDATE_RANGES
from .audit_intel_inline_traversal import ALLOCATION_FREE, CLONE
from .audit_intel_mispredict_admission import RANGES as LAST_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_exception_refresh import RANGES as REFRESH_RANGES
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, map_ranges


STACK, SAVE_TRANSFER_PROFILE, ALIGNED_ALLOCATE = 0x59B0000, 0x2208C10, 0x281280
RANGES = {
    "clone_and_insert_callee": (CLONE, 0x3670BA),
    "record_cloned_callee": HFSORT_SUPPORT["mark_output_cluster_seen"],
    "locate_entry_block": (0x2C5210, 0x2C529B),
    "register_clone_block": (0x35FA10, 0x35FB1B),
    "erase_original_call_instruction": (0x2AF220, 0x2AF303),
    "account_for_pseudo_instruction": (0x2C5D20, 0x2C5D5D),
    "allocate_clone_map_buckets": (0x2F1070, 0x2F113D),
    "insert_clone_mapping": (0x34AF40, 0x34B181),
    "shift_instruction_slot": (0x2AD2C0, 0x2AD3AD),
    "replace_instruction_slot": (0x28F3D0, 0x28F462),
    "handle_inlined_instruction_annotations": (0x368580, 0x3689C9),
    "strip_nonpersistent_annotations": (0x3689F0, 0x368C57),
    "destroy_vector": (0x275A50, 0x275ABC),
    "inline_instruction_profile_option": (0x212288, 0x2122CF),
    **{name: CALLEE_RANGES[name] for name in ("find_non_returning_block", "grow_non_returning_set")},
    **{name: CANDIDATE_RANGES[name] for name in ("is_return", "descriptor_is_return", "is_call_or_tail_call",
                                                "is_native_call", "has_tail_call_annotation")},
    "x86_is_pseudo": LAST_RANGES["x86_is_pseudo"],
    "refresh_owned_blocks": REFRESH_RANGES["assign_owned_ordinals_and_refresh_exception_metadata"],
}
METHODS = CANDIDATE_METHODS[:5]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    option = image.get_string_at_rva(rip_target(instructions[0x212288], 1)).decode("ascii")
    assert instructions[0x2122C8].operands[1].imm == 0
    assert rip_target(instructions[0x2122C8], 0) == rip_target(instructions[0x3685A5], 0) == SAVE_TRANSFER_PROFILE
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x3663B1, "call", "0x35fa10"), (0x36643B, "call", "0x2af220"), (0x366825, "call", "0x28f1e0"),
        (0x366835, "call", "qword ptr [rax + 0x68]"), (0x366943, "cmp", "byte ptr [rbp + 0xe0], 0"),
        (0x366970, "call", "qword ptr [rax + 0xe8]"), (0x366BE0, "call", "0x2c5fc0"),
        (0x366BEF, "call", "0x368580"), (0x366F84, "call", "0x298f60"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, builder_methods=METHODS, instruction_profile_option=dict(name=option, default=False),
                fixtures=["decoded caller and single-block callee", "original counts and vector capacity",
                          "temporary object storage and runtime allocation and copy"])


class Row(NamedTuple):
    opcode: str
    location: int
    operands: tuple[tuple[int, int], ...] = ()
    flags: int = 0


class NativeInlineClone:
    def install_native_clone(self, image):
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1753EF8, 0x1753EFC),), UC_PROT_READ, reuse_pages=True)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        region = SAVE_TRANSFER_PROFILE & -0x1000
        if not any(start <= region <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(region, 0x1000, UC_PROT_READ)
        self.put(SAVE_TRANSFER_PROFILE, "B", 0)
        for address, callback in ((ALIGNED_ALLOCATE, self.allocate), (ALLOCATION_FREE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def prepare_seen_callees(self, pass_state):
        sentinel, buckets = self.reserve(0x18), self.reserve(0x80)
        self.put(sentinel, "2Q", sentinel, sentinel)
        self.put(buckets, "16Q", *([sentinel] * 16))
        self.put(pass_state + 0x128, "f4x7Q", 1.0, sentinel, 0, buckets, buckets + 0x80, buckets + 0x80, 7, 8)
        return sentinel

    def write_block_code(self, block, instructions, spare):
        capacity = len(instructions) + spare
        # A separate operand allocation must differ from the inline address
        # at the end of every 32-byte instruction slot.
        code = self.reserve(32 * capacity + 16) if capacity else 0
        self.put(block, "3Q", code, code + 32 * len(instructions), code + 32 * capacity)
        for i, row in enumerate(instructions):
            operands = self.reserve(16 * len(row.operands)) if row.operands else 0
            self.put_instruction(code + 32 * i, operands, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        return code

    def read_block_code(self, block):
        begin, end = self.get(block, "2Q")
        rows = []
        for instruction in range(begin, end, 32):
            opcode, flags, location, operands = self.instruction(instruction)
            rows.append(Row(opcode, location, operands, flags))
        return tuple(rows)


class InlineCloneProbe(NativeInlineClone, IndexVectorProbe):
    stack_pointer = STACK + 0x7808

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.install_native_clone(image)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}

    def clone(self, before, body, after, *, caller_count, entry_count, tail, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        context, caller, callee, host, source, pass_state, result, registry = (
            self.reserve(size) for size in (0x480, 0x500, 0x500, 0x100, 0x100, 0x170, 16, 0x40)
        )
        self.put(context + 0x3E8, "Q", BUILDER)
        for function, block, count in ((caller, host, 200), (callee, source, entry_count)):
            self.put(function + 0xA0, "Q", context)
            self.put(function + 0x1A8, "Qf", count, 1.0)
            owned = self.reserve(8)
            self.put(owned, "Q", block)
            self.put(function + 0x3E0, "Q2I", owned, 1, 1)
            self.put(block + 0x68, "Q", function)
        self.put(host + 0x98, "Q", caller_count)
        self.put(source + 0x98, "Q", entry_count)
        self.put(host + 0xA0, "I", 0xFFFFFFFF)
        self.put(host + 0xA8, "I", sum(row.opcode == "CFI_INSTRUCTION" for row in (*before, *after)))
        sentinel = self.prepare_seen_callees(pass_state)
        self.put(registry + 0x18, "Q", registry + 0x28)
        symbol, expression = self.reserve(0x30), self.reserve(0x20)
        self.put(expression, "B7xQQ", 2, 0, symbol)
        args = ((SYMBOL, expression),)
        if tail:
            args += ((MARKER, 0), (IMMEDIATE, (4 << 56) | 1))
        call = Row("JMP_4" if tail else "CALL64pcrel32", 0xAD0, args)
        old_code = self.write_block_code(host, (*before, call, *after), spare)
        self.write_block_code(source, body, 0)
        saved_source, = self.get(source, "Q")
        original_source_size = self.allocations[saved_source]
        removed_operands, = self.get(old_code + 32 * len(before) + 0x10, "Q")
        self.put(self.stack_pointer + 0x28, "2Q", callee, registry)
        returned = self.call(CLONE, ((UC_X86_REG_RCX, pass_state), (UC_X86_REG_RDX, result),
                                     (UC_X86_REG_R8, host), (UC_X86_REG_R9, old_code + 32 * len(before))),
                             count=300_000)
        assert returned == result, (hex(returned), hex(result))
        assert removed_operands not in self.allocations, (before, body, after, tail, spare)
        resumed, cursor = self.get(result, "2Q")
        assert resumed == host and self.get(host + 0xA0, "I") == (0,)
        assert self.get(host + 0x98, "Q") == (0 if caller_count == UNKNOWN_COUNT else caller_count,)
        assert self.get(callee + 0x1A8, "Q") == (entry_count,)
        assert self.get(source, "Q") == (saved_source,) and self.read_block_code(source) == body
        assert self.allocations[saved_source] == original_source_size
        collection, size, capacity = self.get(registry + 0x18, "Q2I")
        assert size == 1 and capacity >= size and self.get(collection, "Q") == (host,)
        assert self.get(pass_state + 0x138, "Q") == (1,)
        first, last = self.get(sentinel, "2Q")
        assert first == last and self.get(first, "3Q") == (sentinel, sentinel, callee)
        code, end, limit = self.get(host, "3Q")
        assert 0 <= end - code <= limit - code and code <= cursor <= end
        return self.read_block_code(host), (cursor - code) // 32, code != old_code, self.get(host + 0xA8, "I")[0]


def compare(image):
    probe = InlineCloneProbe(image)
    rax, rcx, rdx = ((REGISTER, reg) for reg in (0x33, 0x36, 0x38))
    nop = Row("NOOP", 0x123, (), 0x12)
    move = Row("MOV64rr", 0x124, (rax, rcx), 0x21)
    add = Row("ADD64rr", 0x125, (rax, rax, rdx))
    pseudo = Row("CFI_INSTRUCTION", 0x126, ((IMMEDIATE, 0),))
    ret = Row("RET64", 0x127)
    prefix = (Row("NOOP", 0x100),)
    suffix = (Row("MOV64rr", 0x500, (rcx, rax)), Row("RET64", 0x501))
    suffix_with_pseudo = (Row("CFI_INSTRUCTION", 0x502, ((IMMEDIATE, 1),)), *suffix)
    bodies = ((ret,), (nop, ret), (pseudo, move, ret), (nop, add, pseudo, move, ret), (move, nop))
    totals, witnesses = Counter(), []
    for body, before, after, caller_count, entry_count, tail, spare in product(
        bodies, ((), prefix), ((), suffix, suffix_with_pseudo), (UNKNOWN_COUNT, 9), (0, 30), (False, True), (0, 8),
    ):
        if tail and after:
            continue
        actual, cursor, grew, pseudo_count = probe.clone(before, body, after, caller_count=caller_count,
                                                        entry_count=entry_count, tail=tail, spare=spare)
        copied = tuple(row for row in body if row.opcode != "CFI_INSTRUCTION" and (tail or row.opcode != "RET64"))
        caller_pseudos = sum(row.opcode == "CFI_INSTRUCTION" for row in (*before, *after))
        assert (actual, cursor, pseudo_count) == ((*before, *copied, *after), len(before) + len(copied), caller_pseudos), (
            before, body, after, tail, spare, actual, cursor,
        )
        totals.update(cases=1, copied_instructions=len(copied), removed_returns=sum(row.opcode == "RET64" for row in body) if not tail else 0,
                      skipped_pseudos=sum(row.opcode == "CFI_INSTRUCTION" for row in body), grew_instruction_vector=int(grew),
                      retained_caller_suffix=len(after))
        if body == bodies[3] and before and caller_count == 9 and entry_count == 30:
            witnesses.append(dict(tail=tail, spare_slots=spare, instruction_vector_grew=grew, returned_slot=cursor,
                                  locations=[row.location for row in actual], opcodes=[row.opcode for row in actual]))
    return dict(comparisons=dict(totals), clone_witnesses=witnesses)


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
