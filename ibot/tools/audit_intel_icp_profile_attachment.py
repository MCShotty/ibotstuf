"""Replay Intel's hardware-profile attachment to an indirect call."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import CallProfileEntry, call_promotion_candidates
from .audit_intel_icp_call_candidates import (
    BC, BLOCK, BUILDER, CALLER_SYMBOL, CALL_PROFILE_TAG, COLLECT, HEAP, NAME_ENTRY, NAME_TABLE, OPERANDS,
    ORIGINAL_CALLS, RANGES as COLLECT_RANGES, SOURCE, STACK, SYMBOL, VECTOR, CallCandidateProbe,
)
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, VECTOR_CODE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


ATTACH, NEXT = 0x170902, 0x1707A0
PROFILE_NAME = 0x1ED553F
OWNER_TABLE = 0x1EC7748
RANGES = {
    "enter_call_profile_attachment": (ATTACH, 0x170983),
    "create_owner_and_append_profile": (0x170B3B, 0x1718E5),
    "find_existing_annotation_owner": (0x1727B0, 0x172948),
    "attach_annotation_operand": (0x172C00, 0x172EF0),
    "grow_profile_storage": VECTOR_CODE["grow_operand_storage"],
    "resolve_symbol_to_function": (0x2FFC00, 0x2FFD28),
}
SHIMS = {
    "intern_name": (0x16D9A0,), "get_allocator": (0x172950,), "allocate": (0x170A900,), "resize": (0x170B620,),
    "release": (0x1708BA0,), "copy_bytes": (0x172C760, 0x203AD0),
}
FIXTURES = 0x4800000
CONTROLLER, BRANCH, ADDRESSES, COUNTS, CONTEXT_POINTER, DATA_TREE, HW_MAP, HW_TREE, DATA_OBJECTS, FUNCTIONS, SYMBOL_MAP = (
    FIXTURES + offset for offset in (0, 0x400, 0x600, 0x900, 0xB00, 0xC00, 0xD80, 0xE00, 0x1000, 0x1400, 0x2000)
)
ALLOCATOR, OWNER_LIST, OWNER_BUCKETS, OWNER = (FIXTURES + offset for offset in (0x2400, 0x2500, 0x2600, 0x2800))
SP = STACK + 0x2B00
FRAME = SP + 0x80
FIRST, SECOND, EXCLUDED, UNKNOWN = (0x140011000, 0x140013000, 0x140017000, 0x140019000)
FIRST_SYMBOL, SECOND_SYMBOL = 0x4900100, 0x4900200
FIRST_ALIAS, SECOND_ALIAS, FLAGGED_ALIAS, MISSING_ALIAS = 0x4901100, 0x4901200, 0x4901300, 0x4901400
HARDWARE_ROWS = (
    (FIRST, 90), (UNKNOWN, 35), (SECOND, 100), (FIRST, 0), (EXCLUDED, 12), (0, 200),
    (SECOND, UNKNOWN_COUNT), (FIRST + 1, 31), (FIRST, 110),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x170913], 1) == PROFILE_NAME
    assert image.get_string_at_rva(PROFILE_NAME) == b"CallProfile"
    assert rip_target(instructions[0x170BE7], 1) == OWNER_TABLE
    for site, mnemonic, operands in (
        (0x17094B, "je", "0x170b3b"), (0x170960, "call", "0x1727b0"), (0x17096F, "mov", "rax, qword ptr [rbp + 0x10]"),
        (0x170B92, "add", "qword ptr [rax + 0x58], 0x98"), (0x171319, "inc", "qword ptr [r15 + 0x78]"),
        (0x17138D, "call", "0x172c00"), (0x1714D4, "mov", "qword ptr [r8 + rdx + 8], r15"),
        (0x17154D, "call", "0x2ffc00"), (0x17155A, "cmp", "byte ptr [rax + 0xf9], 0"),
        (0x171733, "mov", "qword ptr [r9 + r8 + 8], 0"), (0x171741, "mov", "qword ptr [r9 + r8 + 0x18], 0"),
        (0x1717C2, "call", "0x2813c0"), (0x171850, "call", "0x2813c0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, services=SHIMS,
                synthetic_inputs=["matched hardware branch record", "decoded transfer", "address and symbol maps",
                                  "annotation name and ready allocator arena", "runtime allocation and synchronization"])


class ProfileAttachmentProbe(CallCandidateProbe):
    code_ranges = {**COLLECT_RANGES, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(FIXTURES, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, ((PROFILE_NAME, PROFILE_NAME + 12),), UC_PROT_READ)
        for page in (0x16D000, 0x1708000, 0x170A000, 0x170B000, 0x203000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for name, sites in SHIMS.items():
            for site in sites:
                self.machine.mem_write(site, b"\xc3")
                self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=site, end=site)
        self.put(CONTEXT_POINTER, "Q", BC)
        self.put(CONTROLLER + 0x258, "Q", HW_MAP)
        self.put(HW_MAP, "Q", HW_TREE)
        self.put(BC + 0x2D8, "Q", DATA_TREE)
        self.put(BC + 0x2F0, "QQQQQQ", SYMBOL_MAP, 3, SYMBOL_MAP + 0x20, 0, 0, 0)
        self.put(BC + 0x318, "Q", 0)
        self.put(BUILDER + 0x70, "Q4I", NAME_TABLE, 8, 1, 0, 16)
        self.put(SYMBOL, "Q", CALLER_SYMBOL)
        self.seed_symbols()

    def seed_symbols(self):
        associations = (
            (FIRST, FIRST_SYMBOL, FIRST_ALIAS, (MISSING_ALIAS, FLAGGED_ALIAS, FIRST_ALIAS)),
            (SECOND, SECOND_SYMBOL, SECOND_ALIAS, (SECOND_ALIAS,)),
            (EXCLUDED, 0, FLAGGED_ALIAS, (FLAGGED_ALIAS,)),
        )
        data_nodes = []
        nodes = [SYMBOL_MAP + 0x40 + i * 0x20 for i in range(len(associations))]
        self.put(SYMBOL_MAP + 0x20, "QQ", nodes[-1], nodes[0])
        for i, (address, symbol, alias, aliases) in enumerate(associations):
            function, data = FUNCTIONS + 0x300 * i, DATA_OBJECTS + 0x80 * i
            self.put(function + 0x60, "Q", address)
            self.put(function + 0x30, "QI", function + 0x100, 1)
            self.put(function + 0x100, "Q", symbol)
            self.put(function + 0xF9, "B", int(not symbol))
            self.put(data + 0x10, "QQ", data + 0x30, data + 0x30 + 8 * len(aliases))
            self.put(data + 0x30, f"{len(aliases)}Q", *aliases)
            data_nodes.append((address, data))
            following = nodes[i + 1] if i + 1 < len(nodes) else SYMBOL_MAP
            self.put(nodes[i] + 8, "QQQ", following, alias, function)
        put_address_tree(self, DATA_TREE, data_nodes)
        put_address_tree(self, HW_TREE, ((FIRST, 1), (SECOND, 2)))

    def intern_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        assert self.get(uc.reg_read(UC_X86_REG_RDX), "QQ") == (PROFILE_NAME, 11)
        assert self.get(NAME_ENTRY + 8, "I") == (CALL_PROFILE_TAG,)
        uc.reg_write(UC_X86_REG_RAX, CALL_PROFILE_TAG)

    def get_allocator(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (BUILDER, 0)
        uc.reg_write(UC_X86_REG_RAX, ALLOCATOR)

    def resize(self, uc, address, size, data):
        old, length = uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)
        pointer = self.reserve(length)
        if old:
            data = uc.mem_read(old, min(length, self.allocations.pop(old)))
            uc.mem_write(pointer, bytes(data))
        uc.reg_write(UC_X86_REG_RAX, pointer)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) in (BUILDER + 0x198, BC + 0x328)
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) in (BUILDER + 0x198, BC + 0x328)
        self.locked = False

    def reset_attachment(self):
        self.cursor, self.allocations, self.locked = HEAP, {}, False
        self.machine.mem_write(ALLOCATOR, bytes(0x500))
        self.put(ALLOCATOR + 8, "QQ", OWNER, OWNER + 0x200)
        self.put(ALLOCATOR + 0x68, "f4x7Q", 1.0, OWNER_LIST, 0, OWNER_BUCKETS, OWNER_BUCKETS + 0x80,
                 OWNER_BUCKETS + 0x80, 7, 8)
        self.put(OWNER_LIST, "QQ", OWNER_LIST, OWNER_LIST)
        self.put(OWNER_BUCKETS, "16Q", *((OWNER_LIST,) * 16))
        self.put(SOURCE, "IIQQII", 0x455, 0, 0x1234, OPERANDS, 1, 8)
        self.put(OPERANDS, "B7xQ", REGISTER, 0x33)
        self.put(FRAME + 0xB8, "Q", CONTROLLER)
        self.put(FRAME + 0xD0, "QQ", BRANCH, CONTEXT_POINTER)
        self.put(BRANCH + 0x30, "Q", ADDRESSES)
        self.put(BRANCH + 0x48, "Q", COUNTS)

    def append_profile(self, hardware_rows):
        addresses, counts = zip(*hardware_rows)
        length = len(addresses)
        self.put(ADDRESSES, f"{length}Q", *addresses)
        self.put(COUNTS, f"{length}Q", *counts)
        self.put(BRANCH + 0x38, "Q", ADDRESSES + 8 * length)
        self.put(FRAME - 0x18, "Q", length)
        for reg, value in ((UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_RSI, SOURCE)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(ATTACH, NEXT, count=150_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == NEXT and not self.locked
        assert self.get(ALLOCATOR + 0x58, "Q") == (0x98,)
        assert self.get(ALLOCATOR + 0x78, "Q") == (1,)
        tail, = self.get(OWNER_LIST, "Q")
        assert self.get(tail + 0x10, "Q") == (OWNER,)
        assert self.get(OWNER, "Q") == (OWNER_TABLE,)
        assert self.get(SOURCE + 0x18, "I") == (3,)
        assert self.get(OPERANDS + 16, "B7xQ") == (MARKER, 0)
        assert self.get(OPERANDS + 32, "B7xQ") == (IMMEDIATE, (CALL_PROFILE_TAG << 56) | OWNER)
        begin, size, capacity = self.get(OWNER + 8, "QII")
        assert size <= capacity and (begin == OWNER + 0x18) == (capacity == 4)
        return tuple(CallProfileEntry(*self.get(begin + i * 32, "4Q")) for i in range(size)), capacity

    def collect_attached(self, original_calls):
        self.sorted_candidates = None
        self.put(ORIGINAL_CALLS, "B", original_calls)
        assert self.invoke(COLLECT, 0, VECTOR, BLOCK, SOURCE) == VECTOR
        assert self.sorted_candidates is not None and not self.locked
        return self.candidates()


def expected_profile(inputs):
    symbols = {FIRST: FIRST_SYMBOL, SECOND: SECOND_SYMBOL}
    return tuple(CallProfileEntry(symbols.get(pc, 0), 0 if pc in symbols else pc, count, 0) for pc, count in inputs)


def compare(image):
    probe = ProfileAttachmentProbe(image)
    totals = dict(creation=0, append_existing=0, rows_compared=0, grown_profiles=0, candidate_handoffs=0)
    sample = {}
    for first, extra in product((1, 4, 5, 9, 19), (0, 1, 5, 14)):
        inputs = tuple(HARDWARE_ROWS[i % len(HARDWARE_ROWS)] for i in range(first + extra))
        probe.reset_attachment()
        actual, capacity = probe.append_profile(inputs[:first])
        assert actual == expected_profile(inputs[:first])
        totals["creation"] += 1
        totals["rows_compared"] += len(actual)
        if extra:
            actual, capacity = probe.append_profile(inputs[first:])
            assert actual == expected_profile(inputs)
            totals["append_existing"] += 1
            totals["rows_compared"] += len(actual)
        totals["grown_profiles"] += int(capacity > 4)
        for original_calls in (False, True):
            candidates = probe.collect_attached(original_calls)
            assert candidates == call_promotion_candidates(actual, original_calls=original_calls)
            totals["candidate_handoffs"] += 1
            if (first, extra) == (9, 0):
                sample[f"original_calls_{int(original_calls)}"] = [
                    (row.symbol, row.address, row.count, row.misses) for row in candidates
                ]
    return dict(**totals, samples=sample)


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
