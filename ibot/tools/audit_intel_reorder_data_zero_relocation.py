"""Replay Intel's synthetic relocation when a reordered section has no records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
)

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reorder_data_placement import ITEMS, UINT32_MAX
from .audit_intel_reorder_data_rank import SECTION_BASE
from .audit_intel_reorder_data_writer import ReorderDataWriterProbe, SOURCE_BYTES
from .audit_intel_x86_shortening import map_ranges


ARCHITECTURE, ZERO_NAME, REGISTER_ZERO = 0x22189A8, 0x1EDFF00, 0x2FE780
MALLOC_ZERO, STRLEN = 0x1706DC0, 0x172D390
RANGES = {
    "emit_zero_symbol_relocation_at_end_of_data": (0x3B3CD9, 0x3B3D7B),
    "select_absolute_relocation_type": (0x572AE0, 0x572AFD),
    "insert_synthesized_relocation": (0x3B3E60, 0x3B3F4F),
    "register_data_symbol": (REGISTER_ZERO, 0x2FEB06),
    "intern_mc_symbol": (0x288100, 0x288535),
}
SUPPORT = (
    (0x2FF940, 0x2FFA34), (0x7D16E0, 0x7D17F4), (0x2F9C40, 0x2F9F04), (0x2FA2B0, 0x2FA704),
    (0x281BD0, 0x281CFE), (0x28CDA0, 0x28CF2A), (0x32E850, 0x32EAD0), (0x55D920, 0x55D9D0),
    (0x2C2000, 0x2C3000), (0x275A50, 0x275AA5), (0x2AD3D0, 0x2AD430),
)
ARCHITECTURES = {0: 1, 3: 0x101, 0x1C: 2, 0x26: 1}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x3B3CE9], 1) == ZERO_NAME and image.get_string_at_rva(ZERO_NAME) == b"Zero"
    assert rip_target(instructions[0x572AE0], 1) == ARCHITECTURE
    for site, mnemonic, operands in (
        (0x3B3CD9, "cmp", "qword ptr [r12 + 0x78], 0"), (0x3B3D0F, "call", "0x2fe780"),
        (0x3B3D17, "call", "0x572ae0"), (0x3B3D4C, "mov", "eax, 0xdeadbeef"),
        (0x3B3D5D, "call", "0x3b3e60"), (0x3B3D62, "mov", "r8d, 8"),
        (0x3B3D74, "call", "0x2c0590"), (0x2FE7CF, "call", "0x288100"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["COFF MC context and address-zero section descriptor",
                                         "native count-ranked placement with an empty retained relocation tree",
                                         "runtime allocation and byte movement"])


class ReorderDataZeroProbe(ReorderDataWriterProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (MALLOC_ZERO, MALLOC_ZERO + 1), (STRLEN, STRLEN + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((ZERO_NAME, ZERO_NAME + 5), (0x288538, 0x288554), (0x1753F70, 0x1753FA0)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARCHITECTURE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((MALLOC_ZERO, self.calloc), (STRLEN, self.strlen)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def calloc(self, uc, address, size, data):
        count, stride = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        uc.reg_write(UC_X86_REG_RAX, self.reserve(count * stride))

    def strlen(self, uc, address, size, data):
        string = uc.mem_read(uc.reg_read(UC_X86_REG_RCX), 16)
        uc.reg_write(UC_X86_REG_RAX, string.index(0))

    def prepare_zero_context(self, context, preexisting):
        mc, pool, asm, absolute, sections = (self.reserve(size) for size in (0x820, 0x900, 0x100, 0x150, 0x60))
        self.put(context + 0x360, "Q", mc)
        self.put(mc, "I", 3)
        self.put(mc + 0xB8, "Q", asm)
        self.put(mc + 0xE8, "2Q", pool + 0x200, pool + 0x900)
        self.put(mc + 0x5C0, "Q4IQ", 0, 0, 0, 0, 0x18, pool)
        self.put(mc + 0x7BB, "B", 1)
        self.put(pool + 8, "2Q", pool + 0x80, pool + 0x200)
        self.put(context + 0x78, "2Q", sections, 1)
        put_address_tree(self, sections, ((0, absolute),), stride=0x30)
        self.put(absolute + 8, "16s2Q", b"<absolute>", 10, 15)
        self.put(context + 0x2C0, "Q4I", 0, 0, 0, 0, 0x10)
        symbol = None
        if preexisting:
            name = self.reserve(0x10)
            self.put(name, "2Q", ZERO_NAME, 4)
            self.put(self.stack_pointer + 0x28, "2Q", 0, 0)
            symbol = self.call(REGISTER_ZERO, ((UC_X86_REG_RCX, context), (UC_X86_REG_RDX, name),
                                               (UC_X86_REG_R8, 0), (UC_X86_REG_R9, 0)), count=35_000)
        return absolute, mc, symbol

    def write_zero(self, architecture, policy, preexisting, source_relocations, inplace):
        max_symbols, alignment = policy
        alignments = dict.fromkeys(("large", "small", "tail"), alignment)
        context, state, section, output, objects, start, end = self.prepare_placement(
            alignments, max_symbols, UINT32_MAX, (), (), inplace,
        )
        absolute, mc, existing = self.prepare_zero_context(context, preexisting)
        positions = {name: self.get(obj + 0x30, "Q")[0] - SECTION_BASE for name, obj in objects.items()}
        source = self.reserve(len(SOURCE_BYTES))
        self.machine.mem_write(source, SOURCE_BYTES)
        self.put(output, "Q", context)
        self.put(output + 0x38, "4Q", source, len(SOURCE_BYTES), SECTION_BASE, len(SOURCE_BYTES))
        refs = (("jump", "jump", 1),) if source_relocations else ()
        _, original_nodes = self.prepare_relocations(output, positions, True, references=refs)
        self.put(ARCHITECTURE, "I", architecture)
        self.reach_writer(context, state, output, start, end, inplace)
        moved, _, _ = self.read_placement(section, output, objects)
        expected = bytearray()
        for name, offset in moved:
            size, = self.get(objects[name] + 0x38, "Q")
            at = positions[name]
            expected.extend(bytes(offset - len(expected)))
            expected.extend(SOURCE_BYTES[at:at + size])
        contents, relocations = self.emit_selected(output, original_nodes)
        assert contents == expected + bytes(8)
        ((offset, symbol, kind, addend, value),) = relocations
        assert (offset, kind, addend, value) == (len(expected), ARCHITECTURES[architecture], 0xDEADBEEF, 0)
        assert existing is None or symbol == existing
        entry, = self.get(symbol - 8, "Q")
        assert self.get(entry, "2Q") == (4, symbol) and bytes(self.machine.mem_read(entry + 0x18, 5)) == b"Zero\0"
        assert self.get(mc + 0x5CC, "I") == (1,) and self.get(context + 0x2CC, "I") == (1,)
        table, count = self.get(context + 0x2D8, "2Q")
        first, = self.get(table, "Q")
        address, data = self.get(first + 0x20, "2Q")
        assert (count, address) == (len(ITEMS) + 1, 0) and self.get(data + 0x28, "3Q") == (absolute, 0, 0)
        assert self.get(data + 0x40, "H") == (1,) and self.get(self.get(data + 0x10, "Q")[0], "Q") == (symbol,)
        return offset, len(contents), kind, len(moved)


def compare(image):
    probe = ReorderDataZeroProbe(image)
    cases, witnesses = 0, []
    policies = ((0, 1), (1, 1), (UINT32_MAX, 1), (UINT32_MAX, 32))
    for architecture, policy, existing, relocations, inplace in product(
        ARCHITECTURES, policies, (False, True), (False, True), (0, 1),
    ):
        offset, length, kind, moved = probe.write_zero(architecture, policy, existing, relocations, inplace)
        cases += 1
        if existing and relocations and not inplace:
            witnesses.append(dict(architecture=architecture, moved=moved, offset=offset, output_length=length,
                                  type=kind, symbol="Zero", addend=0xDEADBEEF))
    return dict(cases=cases, witnesses=witnesses)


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
