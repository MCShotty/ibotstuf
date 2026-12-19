"""Replay Intel's CallProfile annotation lookup and promotion candidate collection."""

import argparse
from dataclasses import astuple
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import CallProfileEntry, TargetProfile, call_promotion_candidates, frequency_prefix
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


COLLECT, SORTED, HASH_NAME = 0x352D50, 0x35334D, 0x32ED20
ORIGINAL_CALLS, COOKIE = 0x2207DD0, 0x215BEC0
NAME, HASH_SECRET = 0x1F4BD98, 0x1BF79B0
CANDIDATE_SIZE = 0x48
RANGES = {
    "collect_candidates": (COLLECT, 0x35339D),
    "jump_table_address_annotation": (0x30E7D0, 0x30E83B),
    "locate_jump_table": (0x29BE50, 0x29BF34),
    "get_profile_annotation": (0x35F320, 0x35F4B1),
    "annotation_name_hash": (HASH_NAME, 0x32ED44),
    "hash_string_bytes": (0x56F4D0, 0x56FAE6),
    "lookup_string_by_hash": (0x32EAE0, 0x32EB95),
    "check_annotation_tag": (0x310A10, 0x310A6D),
    "compare_string_bytes": (0x172C660, 0x172C71E),
    "append_call_candidate": (0x3601D0, 0x3603B3),
    "allocate_vector_storage": (0x273FC0, 0x27402C),
    "move_candidate_range": (0x361120, 0x3611A8),
    "replace_candidate_storage": (0x35F230, 0x35F31C),
    "release_candidate_storage": (0x361080, 0x36111D),
    "release_index_storage": (0x275A50, 0x275AA5),
    "compact_candidate_range": (0x35FEB0, 0x35FFCD),
    "sort_small_range": (0x3603C0, 0x360824),
    "sort_large_range": (0x360830, 0x360933),
    "sort_large_range_with_buffer": (0x361500, 0x361690),
    "merge_candidate_ranges": (0x361690, 0x36192D),
    "merge_smaller_left_range": (0x3637C0, 0x363A6F),
    "merge_smaller_right_range": (0x363A70, 0x363DA9),
    "merge_without_buffer": (0x363DB0, 0x364008),
    "merge_candidate_buffer": (0x362B60, 0x362BF5),
    "merge_initial_buffer": (0x363340, 0x3634CF),
    "move_sorted_range": (0x3634D0, 0x363552),
    "merge_buffered_runs": (0x363560, 0x3637B8),
    "move_into_candidate_buffer": (0x3613E0, 0x3614FE),
    "move_index_storage": (0x352C70, 0x352D46),
    "filter_original_targets": (0x35F4C0, 0x35F65E),
    "check_stack_pages": (0x5509F0, 0x550A3E),
    "check_cookie": (0x3BAB10, 0x3BAB25),
}
READ_ONLY = ((NAME, NAME + 12), (HASH_SECRET, HASH_SECRET + 0xC0), (COOKIE, COOKIE + 8))
SHIMS = {"allocate": (0x3BA2AC, 0x3BA2E8), "release": (0x3BA304, 0x3BA2FC),
         "lock": (0x3B5EB8,), "unlock": (0x3B5EC8,)}
DATA, STACK, HEAP = 0x4000000, 0x4100000, 0x4200000
HEAP_CAPACITY = 0x40000
ENTRY_SP, RETURN = STACK + 0x3808, STACK + 0x3A00
TLS, FUNCTION, BC, BUILDER, SOURCE, OPERANDS, JUMP_TREE, SYMBOL, VECTOR, PROFILE_OWNER, PROFILE_ROWS = (
    DATA + offset for offset in (0, 0x100, 0x600, 0xB00, 0xD00, 0xD40, 0xE00, 0xE80, 0xF00, 0x1000, 0x1200)
)
NAME_TABLE, NAME_ENTRY, NAME_KEY = DATA + 0x3000, DATA + 0x3100, DATA + 0x3200
BLOCK = DATA + 0xF40
CALL_PROFILE_TAG = 0x72
CALLER_SYMBOL = DATA + 0xE88


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {
        **RANGES, "original_calls_initializer": (0x211B18, 0x211B5F),
    })
    assert rip_target(instructions[0x353142], 1) == NAME
    assert image.get_string_at_rva(NAME) == b"CallProfile"
    assert image.get_string_at_rva(rip_target(instructions[0x211B18], 1)) == b"icp-for-original-call"
    assert rip_target(instructions[SORTED], 0) == rip_target(instructions[0x211B58], 0) == ORIGINAL_CALLS
    assert instructions[0x211B58].operands[1].imm == 0
    for site, mnemonic, operands in (
        (0x352DCA, "mov", "qword ptr [rbp - 0x70], rax"),
        (0x353164, "call", "0x35f320"), (0x353173, "mov", "rax, qword ptr [rsp + 0x70]"),
        (0x3531D9, "mov", "qword ptr [rbp - 0x48], r12"), (0x353231, "call", "0x3601d0"),
        (0x35327A, "cmp", "rdi, 0x20"), (0x353338, "call", "0x360830"),
        (0x35335B, "call", "0x35f4c0"), (0x360464, "cmp", "r8, qword ptr [rbp + 0x28]"),
        (0x36048A, "cmp", "r13, qword ptr [rbp + 0x20]"),
        (0x360495, "cmp", "r12, qword ptr [rbp + 0x18]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    constants = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                 for start, end in READ_ONLY}
    return dict(ranges=ranges, constants=constants, default_original_calls=False, services=SHIMS,
                synthetic_inputs=["decoded call", "annotation name map and payload", "function and symbol records"])


class CallCandidateProbe:
    code_ranges = RANGES

    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(self.machine, image, self.code_ranges.values(), UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, READ_ONLY, UC_PROT_READ)
        for address, size in ((DATA, 0x4000), (STACK, 0x4000), (HEAP, HEAP_CAPACITY), (ORIGINAL_CALLS & -0x1000, 0x1000)):
            self.machine.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(0x3B5000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for name, group in SHIMS.items():
            for address in group:
                self.machine.mem_write(address, b"\xc3")
                self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.note_sorted, begin=SORTED, end=SORTED)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)
        self.put(TLS + 0x10, "Q", STACK)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(FUNCTION + 0xA0, "Q", BC)
        self.put(FUNCTION + 0x30, "Q", SYMBOL)
        self.put(FUNCTION + 0x3A8, "Q", JUMP_TREE)
        self.put(JUMP_TREE, "QQQB", JUMP_TREE, JUMP_TREE, JUMP_TREE, 0)
        self.put(JUMP_TREE + 0x19, "B", 1)
        self.put(NAME_KEY, "QQ", NAME, 11)
        self.put(NAME_ENTRY, "QI4x11s", 11, CALL_PROFILE_TAG, b"CallProfile")
        self.name_hash = self.invoke(HASH_NAME, NAME_KEY) & 0xFFFFFFFF
        slot = self.name_hash % 8
        self.put(NAME_TABLE + 8 * slot, "Q", NAME_ENTRY)
        self.put(NAME_TABLE + 8 * 9 + 4 * slot, "I", self.name_hash)

    def put(self, address, fmt, *values):
        self.machine.mem_write(address, struct.pack("<" + fmt, *values))

    def get(self, address, fmt):
        layout = struct.Struct("<" + fmt)
        return layout.unpack(self.machine.mem_read(address, layout.size))

    def invoke(self, entry, *args, instruction_limit=350_000):
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, ENTRY_SP)
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            self.machine.reg_write(register, value)
        self.machine.emu_start(entry, RETURN, count=instruction_limit)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN, hex(entry)
        return self.machine.reg_read(UC_X86_REG_RAX)

    def allocate(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(length))

    def reserve(self, length):
        pointer = self.cursor
        assert 0 < length < 0x8000 and pointer + length < HEAP + HEAP_CAPACITY
        self.cursor = (pointer + length + 15) & -16
        self.allocations[pointer] = length
        self.machine.mem_write(pointer, bytes(length))
        return pointer

    def release(self, uc, address, size, data):
        address = uc.reg_read(UC_X86_REG_RCX)
        if address:
            del self.allocations[address]

    def copy_bytes(self, uc, address, size, data):
        destination, source, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert count < 0x8000
        if count:
            uc.mem_write(destination, bytes(uc.mem_read(source, count)))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198
        self.locked = False

    def candidate_records(self):
        begin, end, limit = self.get(VECTOR, "3Q")
        assert begin <= end <= limit and (end - begin) % CANDIDATE_SIZE == 0
        return tuple(self.get(target, "9Q") for target in range(begin, end, CANDIDATE_SIZE))

    def candidates(self):
        result = []
        for caller, unused, symbol, address, misses, count, lo, hi, cap in self.candidate_records():
            assert (caller, unused, lo, hi, cap) == (CALLER_SYMBOL, 0, 0, 0, 0)
            result.append(CallProfileEntry(symbol, address, count, misses))
        return tuple(result)

    def note_sorted(self, uc, address, size, data):
        assert self.sorted_candidates is None
        self.sorted_candidates = self.candidates()

    def collect(self, entries, annotation, original_calls, *, caller_symbol=True):
        self.put(ORIGINAL_CALLS, "B", original_calls)
        self.put(SYMBOL, "Q", CALLER_SYMBOL if caller_symbol else 0)
        registered = annotation != "unregistered"
        self.put(BUILDER + 0x70, "Q4I", NAME_TABLE, 8, int(registered), 0, 16)
        self.put(NAME_TABLE + 8 * (self.name_hash % 8), "Q", NAME_ENTRY if registered else 0)
        operands = [(REGISTER, 0x33), (MARKER, 0), (IMMEDIATE, 3 << 56 | 0x1234)]
        self.put(PROFILE_OWNER + 8, "QI", PROFILE_ROWS, len(entries))
        if annotation in ("profile", "unregistered"):
            operands.append((IMMEDIATE, CALL_PROFILE_TAG << 56 | PROFILE_OWNER))
        self.put(SOURCE, "IIQQII", 0x455, 0, 0x1234, OPERANDS, len(operands), len(operands))
        for i, operand in enumerate(operands):
            self.put(OPERANDS + 16 * i, "B7xQ", *operand)
        for i, row in enumerate(entries):
            self.put(PROFILE_ROWS + 32 * i, "4Q", *astuple(row))
        self.run_collection()
        assert self.sorted_candidates is not None
        begin, = self.get(VECTOR, "Q")
        expected_count = int(bool(self.sorted_candidates))
        assert len(self.allocations) == expected_count
        if begin and begin not in self.allocations:
            assert self.get(begin - 8, "Q")[0] in self.allocations
        return self.candidates(), self.sorted_candidates

    def run_collection(self):
        self.cursor, self.allocations = HEAP, {}
        self.sorted_candidates, self.locked = None, False
        assert self.invoke(COLLECT, 0, VECTOR, BLOCK, SOURCE) == VECTOR
        assert not self.locked


def compare(image):
    probe = CallCandidateProbe(image)
    examples = {
        "empty": (),
        "single": (CallProfileEntry(10, 0, 100, 6),),
        "mixed": tuple(CallProfileEntry(*row) for row in (
            (10, 500, 100, 9), (0, 100, 110, 0), (0, 80, 100, 9), (20, 90, 100, 9),
            (0, 70, 100, 9), (10, 300, 100, 9), (20, 0, 100, 11), (0, 0, 900, 99),
        )),
        "raw_profile_words": (
            CallProfileEntry(10, 0, 1 << 63, 0), CallProfileEntry(20, 0, 0, UNKNOWN_COUNT),
            CallProfileEntry(30, 0, UNKNOWN_COUNT, 0), CallProfileEntry(40, 0, 1 << 63, UNKNOWN_COUNT),
        ),
        "numeric_only": (CallProfileEntry(0, 80, 100, 9), CallProfileEntry(0, 30, 20, 0)),
    }
    totals = dict(annotation_admission=0, small_sort=0, large_sort=0, rows_compared=0)
    samples = {}
    for annotation, original_calls, caller_symbol in product(
        ("unregistered", "absent", "profile"), (False, True), (False, True),
    ):
        entries = examples["mixed"]
        admitted = entries if annotation == "profile" and caller_symbol else ()
        final, before_filter = probe.collect(entries, annotation, original_calls, caller_symbol=caller_symbol)
        assert final == call_promotion_candidates(admitted, original_calls=original_calls)
        assert before_filter == call_promotion_candidates(admitted, original_calls=True)
        totals["annotation_admission"] += 1

    for name, entries in examples.items():
        for original_calls in (False, True):
            final, before_filter = probe.collect(entries, "profile", original_calls)
            assert final == call_promotion_candidates(entries, original_calls=original_calls), name
            assert before_filter == call_promotion_candidates(entries, original_calls=True), name
            totals["small_sort"] += 1
            totals["rows_compared"] += len(before_filter)
            if name == "mixed":
                samples[f"mixed_original_calls_{int(original_calls)}"] = [astuple(row) for row in final]

    for length, reverse, original_calls in product((31, 32, 33, 65, 112, 113, 121), (False, True), (False, True)):
        rows = tuple(CallProfileEntry(200 + i if i % 3 else 0, 100 + i % 5, 100 + i % 9, i % 4)
                     for i in range(length))
        if reverse:
            rows = tuple(reversed(rows))
        final, before_filter = probe.collect(rows, "profile", original_calls)
        assert final == call_promotion_candidates(rows, original_calls=original_calls), (length, reverse, original_calls)
        assert before_filter == call_promotion_candidates(rows, original_calls=True)
        totals["large_sort" if length > 32 else "small_sort"] += 1
        totals["rows_compared"] += len(before_filter)
    selector = TargetSelectorProbe(image)
    rows = (CallProfileEntry(10, 0, 70, 7), CallProfileEntry(20, 0, 30, 5), CallProfileEntry(0, 100, 150, 11))
    for original_calls in (False, True):
        final, _ = probe.collect(rows, "profile", original_calls)
        targets = tuple(TargetProfile(row.count, row.misses) for row in final)
        count = sum(target.count for target in targets)
        selected = selector.frequency(targets, count, len(targets), 30, 50, True)
        assert selected == frequency_prefix(targets, count, len(targets), 30, 50)
        assert (count, selected.length) == ((250, 1) if original_calls else (100, 2))
        samples[f"prefix_original_calls_{int(original_calls)}"] = dict(
            site_count=count, prefix_length=selected.length, misses=selected.misses,
        )
    return dict(**totals, prefix_handoffs=2, samples=samples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
