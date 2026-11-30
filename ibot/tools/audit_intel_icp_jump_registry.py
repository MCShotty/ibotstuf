"""Replay Intel's jump-table reuse, creation, and registration dispatch."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_R13, UC_X86_REG_R14,
)

from .audit_intel_icp_jump_validation import (
    BC, DATA, ENTRY_SP, FUNCTION, RETURN, SECTION, STACK, TABLE, JumpTableValidationProbe, encode,
)
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


LOOKUP, REGISTER, CREATOR = 0x291720, 0x2FA8E0, 0x577070
GENERATE_NAME, REGISTER_NAME = 0x2FBDE0, 0x2FE780
DRIVER, REGISTERED, INCOMPATIBLE, FINISHED = 0x29813D, 0x2981CC, 0x29779D, 0x29846F
CONSTANT = 0x1753750
RANGES = {
    "lookup_jump_table": (LOOKUP, 0x291804),
    "reuse_or_register": (REGISTER, 0x2FAF93),
    "choose_registration_mode": (DRIVER, REGISTERED),
    "construct_jump_table": (CREATOR, 0x57726D),
    "construct_data": (0x7D16E0, 0x7D17F4),
    "append_parent": (0x2F6C40, 0x2F6C86),
    "create_label_map": (0x2F6B40, 0x2F6C40),
    "register_address": (0x3048E0, 0x3049F5),
    "insert_tree_node": (0x283AD0, 0x283D2B),
    "destroy_tree_subrange": (0x2AEF20, 0x2AEF75),
}
SUPPORT = {
    "build_label_tree": (0x3065A0, 0x306792),
    "copy_label_tree": (0x34CAC0, 0x34CBEF),
    "reject_mode": (INCOMPATIBLE, 0x2977A4),
    "return_unknown": (FINISHED, 0x298483),
}
INHERITED_CODE = ("lookup_jump_table", "reuse_or_register", "register_address")
DRIVER_FRAME, DRIVER_SP = STACK + 0x2100, STACK + 0x1F80
FIXTURES = 0x1600000
REGISTRY, LOCAL, ORIGINAL_LOCAL, LABEL_TREE, OLD_TABLE, REFERRER, OWNER_POINTERS, DATA_NAME, NAME_ENTRY = (
    FIXTURES + offset for offset in (0, 0x100, 0x200, 0x300, 0x500, 0x900, 0xE00, 0xF00, 0x1000)
)
DATA_SYMBOL, GENERATED_SYMBOL = FIXTURES + 0x1108, FIXTURES + 0x1188
OLD_LABEL, OTHER_LABEL = FIXTURES + 0x1208, FIXTURES + 0x1288
GENERATED_NAME = b"JUMP_TABLE/0"


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x2FABB3], 1) == CONSTANT
    for site, mnemonic, operands in (
        (0x2917DC, "cmovb", "r9, rcx"), (0x2917E0, "imul", "r9, qword ptr [r8 + 0x70]"),
        (0x2FAA27, "cmp", "dword ptr [rdi + 8], 1"),
        (0x2FAC29, "mov", "byte ptr [rcx + 0x109], 1"),
        (0x2FAC37, "mov", "byte ptr [rcx + 0x109], 1"),
        (0x2FAD43, "mov", "esi, 4"), (0x2FAD51, "mov", "esi, dword ptr [rax + 8]"),
        (0x2FAD6A, "call", "0x2fbde0"), (0x2FADA0, "call", "0x2fe780"),
        (0x2FAE5F, "call", "0x577070"), (0x2FAF2A, "call", "0x3048e0"),
        (0x2FAF42, "call", "0x3048e0"), (0x29817C, "call", "0x2fe350"),
        (0x29818C, "cmp", "al, 2"), (0x29819B, "je", "0x29779d"), (0x2981C7, "call", "0x2fa8e0"),
    ):
        ins = instructions[site]
        assert (ins.mnemonic, ins.op_str) == (mnemonic, operands), hex(site)
    for site, value in (
        (0x2FACFC, b"SYMBOLat"), (0x2FAD12, b"DATA"), (0x2FAD1B, b"at"),
        (0x2FAD29, b"HOLE"), (0x2FAD32, b"at"),
    ):
        imm = instructions[site].operands[-1].imm
        assert imm.to_bytes(len(value), "little") == value
    mapped = {
        name: hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
        for name, (start, end) in SUPPORT.items()
    }
    return dict(ranges=ranges, support=mapped, synthetic_name_services=(GENERATE_NAME, REGISTER_NAME))


class JumpRegistryProbe(JumpTableValidationProbe):
    def __init__(self, image):
        super().__init__(image)
        new_code = tuple(span for role, span in RANGES.items() if role not in INHERITED_CODE)
        map_ranges(self.machine, image, (*new_code, *SUPPORT.values()), UC_PROT_READ | UC_PROT_EXEC)
        for role in INHERITED_CODE:
            begin, end = RANGES[role]
            self.machine.mem_write(begin, read_rva(image, begin, end - begin))
        map_ranges(self.machine, image, ((CONSTANT, CONSTANT + 16),), UC_PROT_READ)
        self.machine.mem_map(FIXTURES, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((GENERATE_NAME, self.generate_name), (REGISTER_NAME, self.register_name)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address in (REGISTERED, INCOMPATIBLE, FINISHED):
            self.machine.hook_add(UC_HOOK_CODE, self.end_driver, begin=address, end=address)

    def end_driver(self, uc, address, size, data):
        uc.emu_stop()

    def generate_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BC
        assert uc.reg_read(UC_X86_REG_R8) == self.owner and uc.reg_read(UC_X86_REG_R9) == TABLE
        result = uc.reg_read(UC_X86_REG_RDX)
        self.put(result, "16sQQ", GENERATED_NAME, len(GENERATED_NAME), 15)
        self.name_calls += 1
        uc.reg_write(UC_X86_REG_RAX, result)

    def register_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BC and uc.reg_read(UC_X86_REG_R8) == TABLE
        assert uc.reg_read(UC_X86_REG_R9) == 0
        string, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        assert bytes(uc.mem_read(string, length)) == GENERATED_NAME
        width, flags = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "H6xI")
        assert flags == 0
        self.name_alignments.append(width)
        uc.reg_write(UC_X86_REG_RAX, GENERATED_SYMBOL)

    def setup(self, raw=b"", data_name=None, **metadata):
        self.machine.mem_write(FIXTURES, bytes(0x2000))
        self.owner = self.prepare(raw or b"\0", data_extent=len(raw) if data_name is not None else None, **metadata)
        self.name_alignments = []
        self.name_calls = 0
        self.put(BC + 0xE8, "QQ", REGISTRY, 0)
        self.put(self.owner + 0x3A8, "QQ", ORIGINAL_LOCAL, 0)
        self.put(REFERRER + 0x3A8, "QQ", LOCAL, 0)
        self.put(REFERRER + 0xA0, "Q", BC)
        for registry in (REGISTRY, ORIGINAL_LOCAL, LOCAL):
            put_address_tree(self, registry, ())
        if data_name is not None:
            self.put(DATA + 0x10, "Q", DATA_NAME)
            self.put(DATA_NAME, "Q", DATA_SYMBOL)
            self.put(DATA_SYMBOL + 8, "B", 1)
            self.put(DATA_SYMBOL - 8, "Q", NAME_ENTRY)
            self.put(NAME_ENTRY, "Q", len(data_name))
            self.machine.mem_write(NAME_ENTRY + 0x18, data_name + b"\0")

    def seed_table(self, *, kind, width, raw_count, symbol_count, two_owners=False):
        put_address_tree(self, REGISTRY, ((TABLE, OLD_TABLE),))
        self.put(BC + 0xF0, "Q", 1)
        put_address_tree(self, ORIGINAL_LOCAL, ((TABLE, OLD_TABLE),))
        self.put(self.owner + 0x3B0, "Q", 1)
        self.put(OLD_TABLE + 0x70, "QQB", width, width, kind)
        self.put(OLD_TABLE + 0x88, "6Q", FIXTURES, FIXTURES + raw_count * 8, FIXTURES + raw_count * 8,
                 FIXTURES, FIXTURES + symbol_count * 8, FIXTURES + symbol_count * 8)
        self.put(OLD_TABLE + 0xB8, "QQ", LABEL_TREE, 2)
        put_address_tree(self, LABEL_TREE, ((0, OLD_LABEL), (8, OTHER_LABEL)))
        self.put(OLD_TABLE + 0xE8, "QII", OWNER_POINTERS, 2 if two_owners else 1, 4)
        self.put(OWNER_POINTERS, "QQ", self.owner, REFERRER)
        if two_owners:
            put_address_tree(self, LOCAL, ((TABLE, OLD_TABLE),))
            self.put(REFERRER + 0x3B0, "Q", 1)

    def invoke(self, entry, rcx, rdx, r8=0, r9=0):
        self.put(ENTRY_SP, "Q", RETURN)
        for reg, value in (
            (UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, rcx), (UC_X86_REG_RDX, rdx),
            (UC_X86_REG_R8, r8), (UC_X86_REG_R9, r9),
        ):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(entry, RETURN, count=30000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        return self.machine.reg_read(UC_X86_REG_RAX)

    def dispatch(self, *, pic, bias):
        self.put(DRIVER_SP + 0x70, "Q", TABLE)
        self.put(DRIVER_FRAME + 0xC0, "B", 3 if pic else 0)
        for reg, value in (
            (UC_X86_REG_RSP, DRIVER_SP), (UC_X86_REG_RBP, DRIVER_FRAME), (UC_X86_REG_RCX, BC),
            (UC_X86_REG_R13, self.owner), (UC_X86_REG_R14, BC),
            (UC_X86_REG_RSI, 3 if pic else 0), (UC_X86_REG_RDI, bias & ((1 << 64) - 1)),
        ):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(DRIVER, 0, count=30000)
        return self.machine.reg_read(UC_X86_REG_RIP), self.machine.reg_read(UC_X86_REG_RAX)

    def check_new_registration(self, pic, symbol):
        width = 4 if pic else 8
        table = self.invoke(LOOKUP, BC, TABLE)
        assert table and self.allocations[table] == 0x100
        assert self.get(table + 0x28, "QQQ") == (SECTION, TABLE, 0)
        assert self.get(table + 0x40, "H") == (width,)
        assert self.get(table + 0x70, "QQBB") == (width, width, int(pic), 0)
        assert self.get(table + 0x88, "6Q") == (0,) * 6
        first_name, end, capacity = self.get(table + 0x10, "QQQ")
        assert end == capacity == first_name + 8 and self.get(first_name, "Q") == (symbol,)
        label_header, count = self.get(table + 0xB8, "QQ")
        label_node, = self.get(label_header + 8, "Q")
        assert count == 1 and self.get(label_node + 0x20, "QQ") == (0, symbol)
        assert self.get(table + 0xE8, "QII") == (table + 0xF8, 1, 1)
        assert self.get(table + 0xF8, "Q") == (self.owner,)
        for container, head in ((BC + 0xE8, REGISTRY), (self.owner + 0x3A8, ORIGINAL_LOCAL)):
            assert self.get(container, "QQ") == (head, 1)
            node, = self.get(head + 8, "Q")
            assert self.get(node + 0x20, "QQ") == (TABLE, table)
        assert self.invoke(LOOKUP, BC, TABLE + 1) == 0


def compare(probe):
    counts = dict(containment=0, reuse=0, new_registration=0, dispatch=0)
    for (raw_count, symbol_count), width in product(((0, 0), (2, 0), (0, 3), (3, 1), (1, 4)), (4, 8)):
        probe.setup()
        probe.seed_table(kind=int(width == 4), width=width, raw_count=raw_count, symbol_count=symbol_count)
        length = max(raw_count, symbol_count) * width
        for offset in sorted({-1, 0, 1, length - 1, length, length + 1}):
            expected = OLD_TABLE if offset == 0 or 0 < offset < length else 0
            assert probe.invoke(LOOKUP, BC, TABLE + offset) == expected
            counts["containment"] += 1

    for same_owner, two_owners, inside, pic in product((False, True), repeat=4):
        probe.setup()
        width = 4 if pic else 8
        probe.seed_table(kind=int(pic), width=width, raw_count=4, symbol_count=3, two_owners=two_owners)
        function = probe.owner if same_owner else REFERRER
        address = TABLE + (width * 2 if inside else 0)
        assert probe.invoke(REGISTER, BC, function, address, int(pic)) == OLD_LABEL
        added = not same_owner and not two_owners
        expected_owners = 2 if added or two_owners else 1
        assert probe.get(OLD_TABLE + 0xE8, "QII") == (OWNER_POINTERS, expected_owners, 4)
        assert probe.get(OWNER_POINTERS, "Q" * expected_owners) == (probe.owner, REFERRER)[:expected_owners]
        assert probe.get(probe.owner + 0x109, "B") == probe.get(REFERRER + 0x109, "B") == (int(added),)
        if added:
            entry, = probe.get(LOCAL + 8, "Q")
            assert probe.get(REFERRER + 0x3B0, "Q") == (1,)
            assert probe.get(entry + 0x20, "QQ") == (address, OLD_TABLE)
        assert probe.name_calls == 0 and not probe.scans
        counts["reuse"] += 1

    data_names = (None, b"switch_base", b"SYMBOLat01", b"DATAat01", b"HOLEat01", b"DATA")
    for pic, name in product((False, True), data_names):
        probe.setup(data_name=name)
        generated = name is None or name.startswith((b"SYMBOLat", b"DATAat", b"HOLEat"))
        symbol = GENERATED_SYMBOL if generated else DATA_SYMBOL
        assert probe.invoke(REGISTER, BC, probe.owner, TABLE, int(pic)) == symbol
        assert probe.name_calls == int(generated)
        assert probe.name_alignments == ([4 if pic else 8] if generated else [])
        probe.check_new_registration(pic, symbol)
        owned = probe.allocations.copy()
        assert probe.invoke(REGISTER, BC, probe.owner, TABLE, int(pic)) == symbol
        assert probe.allocations == owned and probe.name_calls == int(generated)
        counts["new_registration"] += 1

    values = (FUNCTION + 8, FUNCTION + 16)
    for requested_pic, table_type, existing in product((False, True), (None, False, True), (False, True)):
        if table_type is None and existing:
            continue
        bias = -32 if requested_pic else 0
        raw = b"" if table_type is None else b"".join(
            struct.pack("<i" if table_type else "<Q", value) for value in encode(values, table_type, bias))
        probe.setup(raw, data_name=b"dispatch_base")
        if existing:
            probe.seed_table(kind=int(table_type), width=4 if table_type else 8, raw_count=2, symbol_count=0)
        stop, returned = probe.dispatch(pic=requested_pic, bias=bias)
        if table_type is None:
            assert stop == (INCOMPATIBLE if requested_pic else FINISHED)
            if not requested_pic:
                assert returned & 0xFF == 1
        elif requested_pic != table_type:
            assert stop == INCOMPATIBLE
        else:
            assert (stop, returned) == (REGISTERED, OLD_LABEL if existing else DATA_SYMBOL)
            if not existing:
                probe.check_new_registration(requested_pic, DATA_SYMBOL)
        if existing:
            assert not probe.scans
        counts["dispatch"] += 1
    return counts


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpRegistryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
