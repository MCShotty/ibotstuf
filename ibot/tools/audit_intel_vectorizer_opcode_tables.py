"""Replay the original forward vectorizer's x86 opcode-table initialization and lookups."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_R13,
)

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_entry_values import REG_CLASS_TABLE, TYPE_OFFSETS
from .audit_intel_vectorizer_lowering_rounding import VectorizerLoweringRoundingProbe
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, RETURN, VTABLE, map_ranges


INIT = (0x216C70, 0x217620, 0x217900)
TABLES = (0x220C830, 0x220C928, 0x220C818)
CLEANUP = (0x1733370, 0x1733380, 0x1733390)
ADMISSION_OPCODES = (0x215BAF0, 0x215BBF0)
CONSTRUCT, CONSTRUCTED = 0x39B083, 0x39B7FB
ADMIT, LOOKUP, ATEXIT = 0x3A7A00, 0x3A7A40, 0x3BA790
RANGES = {
    "initialize_regular_opcode_mappings": (INIT[0], 0x217612),
    "initialize_alternate_memory_opcode_mappings": (INIT[1], 0x2178FD),
    "initialize_byte_opcode_mapping": (INIT[2], 0x2179A4),
    "initialize_x86_builder_tables_and_classes": (CONSTRUCT, 0x39B811),
    "test_forward_vectorizer_opcode": (ADMIT, 0x3A7A3E),
    "find_scalar_to_packed_opcode": (LOOKUP, 0x3A7B70),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in zip((0x2175B1, 0x217885, 0x21797D, 0x39B083, 0x39B2C7, 0x39B2D8),
                            (*TABLES, VTABLE, *ADMISSION_OPCODES), strict=True):
        assert rip_target(instructions[site], 1) == target
    for offset, address in ((0x348, ADMIT), (0x350, LOOKUP)):
        assert unpack("<Q", read_rva(image, VTABLE + offset, 8)) == (image.OPTIONAL_HEADER.ImageBase + address,)
    start, end = ADMISSION_OPCODES
    return dict(ranges=ranges, source_vectors=TABLES, builder_methods={0x348: ADMIT, 0x350: LOOKUP},
                admission_data=dict(rva=start, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest()),
                fixtures=["runtime allocation, memory services, and recorded cleanup registrations",
                          "register catalogue and base builder fields supplied to the x86 constructor suffix"])


class NativeVectorizerOpcodeTables:
    def install_opcode_table_code(self, image):
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (ADMISSION_OPCODES,), UC_PROT_READ, reuse_pages=True)
        page = min(TABLES) & -4096
        self.machine.mem_protect(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x348, "2Q", ADMIT, LOOKUP)
        self.machine.mem_write(ATEXIT, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.record_cleanup, begin=ATEXIT, end=ATEXIT)

    def record_cleanup(self, uc, address, size, data):
        self.cleanup.append(uc.reg_read(UC_X86_REG_RCX))
        uc.reg_write(UC_X86_REG_RAX, 0)

    def initialize_opcode_tables(self, info):
        self.cleanup = []
        for initializer in INIT:
            self.call(initializer, (), count=100_000)
            assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        assert tuple(self.cleanup) == CLEANUP
        frame = self.stack_pointer - 0x28
        registers = ((UC_X86_REG_RSP, frame - 0x50), (UC_X86_REG_RBP, frame),
                     (UC_X86_REG_RSI, info), (UC_X86_REG_R13, BUILDER))
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(CONSTRUCT, CONSTRUCTED, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == CONSTRUCTED and self.get(BUILDER, "Q") == (VTABLE,)


class VectorizerOpcodeTableProbe(NativeVectorizerOpcodeTables, VectorizerLoweringRoundingProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_opcode_table_code(image)

    def startup_mappings(self, table):
        start, end, limit = self.get(table, "3Q")
        assert start < end <= limit and (end - start) % 24 == 0
        mapping = {}
        for row in range(start, end, 24):
            pair, stop = self.get(row, "2Q")
            assert stop - pair == 16
            source, target = self.get(pair, "2Q")
            assert 0 < source < OPCODE_COUNT and 0 < target < OPCODE_COUNT and source not in mapping
            mapping[source] = target
        return mapping

    def verify_tables(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        info, instruction = self.reserve(0x80), self.reserve(0x20)
        self.put(info + 0x18, "Q", REG_CLASS_TABLE)
        self.initialize_opcode_tables(info)
        regular, alternate, byte = (self.startup_mappings(table) for table in TABLES)
        start, end = ADMISSION_OPCODES
        source = set(unpack("<32Q", read_rva(self.image, start, end - start)))
        assert tuple(len(table) for table in (source, regular, alternate, byte)) == (31, 29, 7, 1)
        assert tuple(self.get(BUILDER + offset + 8, "Q")[0] for offset in (0x1F0, 0x200, 0x210, 0x220, 0x230)) == (
            len(source), len(regular), len(alternate), len(byte), 2,
        )
        classes = []
        for offset, deltas in ((0x240, tuple(delta for delta, _ in TYPE_OFFSETS)), (0x258, (0x9C0, 0x1040, 0x1060))):
            rows = self.read_vector(BUILDER + offset)
            assert rows == tuple(REG_CLASS_TABLE + delta for delta in deltas)
            classes.append(deltas)
        config, = self.get(BUILDER + 0x230, "Q")
        widths = self.read_tree(config)
        assert set(widths) == {0, 1}
        for key, expected in ((0, (0, 256, 32, 32)), (1, (1, 64, 8, 8))):
            node, = self.get(config + (0 if key == 0 else 16), "Q")
            assert self.get(node + 0x20, "Q") == (key,) and self.get(node + 0x28, "Q3I") == expected
        args = ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, instruction))
        for opcode in range(OPCODE_COUNT):
            self.put(instruction, "I", opcode)
            result = self.call(ADMIT, args, count=200) & 255
            assert result == (opcode in source), opcode
        keys = sorted(source | regular.keys() | alternate.keys() | byte.keys() | {0, OPCODE_COUNT - 1})
        choices = ((32, 256, regular, alternate), (8, 64, byte, byte), (32, 128, {}, {}), (64, 512, {}, {}))
        lookups = 0
        for opcode, (bits, width, default, with_memory), use_alternate in product(keys, choices, (False, True)):
            self.put(self.stack_pointer + 0x28, "Q", int(use_alternate))
            args = ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, opcode), (UC_X86_REG_R8, bits), (UC_X86_REG_R9, width))
            result = self.call(LOOKUP, args, count=1000)
            expected = (with_memory if use_alternate else default).get(opcode, 0)
            assert result == expected and self.machine.reg_read(UC_X86_REG_RIP) == RETURN, (opcode, bits, width, use_alternate)
            lookups += 1
        mappings = {label: {self.opcode_name(a): self.opcode_name(b) for a, b in table.items()}
                    for label, table in (("regular_32_to_256", regular), ("alternate_32_to_256", alternate), ("8_to_64", byte))}
        return dict(opcodes_checked=OPCODE_COUNT, width_lookups=lookups,
                    admitted=[self.opcode_name(opcode) for opcode in sorted(source)], mappings=mappings,
                    scalar_register_classes=classes[0], vector_register_classes=classes[1],
                    width_records=[(256, 32, 32), (64, 8, 8)], cleanup=CLEANUP)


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
    result = dict(sha256=digest, **observe(args.dll, image), **VectorizerOpcodeTableProbe(image).verify_tables())
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
