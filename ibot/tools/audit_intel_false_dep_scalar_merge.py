"""Replay Intel's scalar conversion merge-source and lane-restore builders."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import LaneRange, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER, RSP, IndexVectorProbe
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


FIND, REPLACE, RESTORE = 0x3A3420, 0x3A34B0, 0x3A3550
DATA = ((0x3A3488, 0x3A34A6), (0x3A3528, 0x3A3546))
CLASS_ROW, XMM15 = REG_CLASS_TABLE + 0x1000, 0x96
ARENA = 0x5510000
LANES, INPUT, OPERANDS, OUTPUT, MRI = (ARENA + offset for offset in (0, 0x100, 0x200, 0x400, 0x500))
METHODS = {0x780: FIND, 0x788: REPLACE, 0x790: RESTORE}
RANGES = {
    "find_scalar_merge_source": (FIND, 0x3A3486),
    "replace_scalar_merge_source": (REPLACE, 0x3A3526),
    "build_scalar_merge_restore_instruction": (RESTORE, 0x3A36DB),
    "append_register_operand": (0x2E37B0, 0x2E3814),
    "copy_optional_restore_instruction": (0x3B2670, 0x3B26B7),
}


def register_class(image):
    row = read_rva(image, CLASS_ROW, 32)
    pointer, = struct.unpack_from("<Q", row, 8)
    count, = struct.unpack_from("<H", row, 22)
    bitmap = pointer - image.OPTIONAL_HEADER.ImageBase
    names, _, _ = decode_aliases(image)
    bits = read_rva(image, bitmap, count)
    members = frozenset(i for i in range(len(names)) if i // 8 < count and bits[i // 8] & (1 << (i % 8)))
    assert {names[i] for i in members} == {f"XMM{i}" for i in range(16)} and names[XMM15] == "XMM15"
    return bitmap, bits, members


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x3A3455, "mov", "dword ptr [rdx], 1"), (0x3A345B, "mov", "dword ptr [rsp + 0x24], 0x80"),
        (0x3A34F4, "mov", "dword ptr [rax + 0x18], 0x96"), (0x3A3519, "mov", "dword ptr [rax + 0x18], 0x96"),
        (0x3A3577, "movzx", "r10d, word ptr [r9 + 0x1016]"), (0x3A3588, "mov", "r9, qword ptr [r9 + 0x1008]"),
        (0x3A35EC, "mov", "qword ptr [rsp + 0x20], 0x2f2a"), (0x3A3655, "mov", "qword ptr [rsp + 0x40], 0x2edb"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    bitmap, bits, members = register_class(image)
    return dict(ranges=ranges, legacy_xmm_class=dict(class_rva=CLASS_ROW, bitmap_rva=bitmap, bits=bits.hex(), members=sorted(members)),
                jump_table_sha256={hex(a): hashlib.sha256(read_rva(image, a, b - a)).hexdigest() for a, b in DATA},
                synthetic_inputs=["opcode IDs and decoded operands", "requested register lane ranges and runtime allocation"])


class ScalarMergeProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        bitmap, bits, self.xmm = register_class(image)
        map_ranges(self.machine, image, (*DATA, (CLASS_ROW, CLASS_ROW + 32), (bitmap, bitmap + len(bits))),
                   UC_PROT_READ, reuse_pages=True)
        self.put(CLASS_ROW + 8, "Q", bitmap)
        self.put(BUILDER + 0x60, "Q", MRI)
        self.put(MRI + 0x18, "Q", REG_CLASS_TABLE)

    def find(self, opcode):
        self.put(LANES, "3IB", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 2)
        result = self.call(FIND, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, LANES), (UC_X86_REG_R8, opcode)))
        fields = self.get(LANES, "3IB")
        assert result == LANES and fields[-1] in (0, 1)
        if fields[-1]:
            return LaneRange(*fields[:3])
        assert fields[:3] == (0xFFFFFFFF,) * 3
        return None

    def replace(self, opcode, row, lanes):
        self.put_instruction(INPUT, OPERANDS, opcode, row.flags, row.location, row.operands)
        self.put(LANES, "3I", *lanes)
        result = self.call(REPLACE, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INPUT), (UC_X86_REG_R8, LANES))) & 255
        assert result in (0, 1)
        actual = Instruction(*self.instruction(INPUT))
        if result:
            return actual
        assert actual == row
        return None

    def restore(self, source, destination, begin, end):
        self.heap_cursor, self.allocations = HEAP, {}
        self.machine.mem_write(OUTPUT, bytes(0x40))
        self.put(OUTPUT + 0x20, "B", 2)
        self.put(RSP + 0x28, "2I", begin, end)
        result = self.call(RESTORE, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, OUTPUT),
                                     (UC_X86_REG_R8, source), (UC_X86_REG_R9, destination)), count=25_000)
        flag, = self.get(OUTPUT + 0x20, "B")
        assert result == OUTPUT and flag in (0, 1)
        if flag:
            pointer, = self.get(OUTPUT + 0x10, "Q")
            assert self.allocations.keys() == {pointer}
            return Instruction(*self.instruction(OUTPUT))
        assert not self.allocations and self.get(OUTPUT, "4Q") == (0, 0, 0, 0)
        return None


def compare(image):
    probe = ScalarMergeProbe(image)
    digest = hashlib.sha256()
    totals = dict(catalog_opcodes=0, recognized_opcodes=0, operand_replacements=0, rejected_replacements=0,
                  restore_requests=0, emitted_restores=0, rejected_restores=0, aliased_restore_registers=0)
    invalid = LaneRange(1, 32, 128)
    for opcode in range(OPCODE_COUNT):
        name = probe.opcode_name(opcode)
        lanes = scalar_merge_source(name)
        assert probe.find(opcode) == lanes
        totals["catalog_opcodes"] += 1
        totals["recognized_opcodes"] += lanes is not None
        row = Instruction(name, 0x53, 0x873, ((REGISTER, 138), (REGISTER, 143), (REGISTER, 51)))
        wanted = lanes if lanes else invalid
        actual = probe.replace(opcode, row, wanted)
        assert actual == replace_scalar_merge_source(row, wanted, XMM15), (opcode, actual, lanes)
        digest.update(json.dumps((opcode, lanes, actual)).encode())
        totals["operand_replacements" if actual else "rejected_replacements"] += 1
        if lanes:
            for register, request in product(sorted(probe.xmm), (lanes, LaneRange(0, lanes.begin, lanes.end),
                                                                  LaneRange(1, 96 - lanes.begin, lanes.end),
                                                                  LaneRange(1, lanes.begin, 256))):
                trial = row._replace(operands=(row.operands[0], (REGISTER, register), *row.operands[2:], (IMMEDIATE, 37)))
                actual = probe.replace(opcode, trial, request)
                assert actual == replace_scalar_merge_source(trial, request, XMM15), (opcode, request, actual)
                digest.update(json.dumps(actual).encode())
                totals["operand_replacements" if actual else "rejected_replacements"] += 1

    candidates = (*sorted(probe.xmm), 0, 51, 127, 151, 255, 387, 0xFFFF)
    for source, dest, span in product(candidates, candidates, ((32, 128), (64, 128), (16, 128), (64, 256), (0, 0))):
        actual = probe.restore(source, dest, *span)
        assert actual == restore_vector_lanes(source, dest, *span, probe.xmm), (source, dest, span, actual)
        digest.update(json.dumps((source, dest, span, actual)).encode())
        totals["restore_requests"] += 1
        totals["emitted_restores" if actual else "rejected_restores"] += 1
        totals["aliased_restore_registers"] += actual is not None and source == dest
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
