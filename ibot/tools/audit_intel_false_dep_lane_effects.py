"""Replay Intel's per-opcode lane definitions and source-range dependencies."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import LaneDefinition, LaneRange, scalar_lane_definitions
from .audit_intel_false_dep_admission import COOKIE, VERIFY_COOKIE
from .audit_intel_false_dep_scalar_merge import OUTPUT, ScalarMergeProbe
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


EFFECTS = 0x3A36E0
SWITCH = (0x3A3E30, 0x3A3E70)
RANGES = {
    "describe_defined_and_used_register_lanes": (EFFECTS, 0x3A3E2D),
    "append_lane_group": (0x39A9A0, 0x39AA4E),
    "grow_lane_group_storage": (0x39A8F0, 0x39A996),
    "move_lane_group_vector": (0x39AAD0, 0x39AC1E),
    "resize_lane_group_vector": (0x39A8A0, 0x39A8F0),
    "release_lane_group_vector": (0x39AA50, 0x39AAD0),
    "append_source_lane_range": (0x3995C0, 0x399619),
    "move_source_lane_ranges": (0x399620, 0x39976F),
    "move_lane_groups": (0x3B35E0, 0x3B364B),
    "move_lane_group_records": (0x3B3530, 0x3B3543),
    "copy_source_ranges": (0x3B34F0, 0x3B3530),
    "call_from_dependency_recovery": (0x36D190, 0x36D196),
}


class LaneEffectsProbe(ScalarMergeProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (SWITCH,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(COOKIE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(COOKIE, "Q", 0x18BFD1)
        self.machine.mem_write(VERIFY_COOKIE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.verify_cookie, begin=VERIFY_COOKIE, end=VERIFY_COOKIE)

    def verify_cookie(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.get(COOKIE, "Q")[0]

    def effects(self, opcode):
        self.heap_cursor, self.allocations = HEAP, {}
        self.machine.mem_write(OUTPUT, bytes(0xA0))
        self.put(OUTPUT + 0x90, "B", 2)
        result = self.call(EFFECTS, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, OUTPUT), (UC_X86_REG_R8, opcode)),
                           count=60_000)
        vector, count, capacity = self.get(OUTPUT, "QII")
        flag, = self.get(OUTPUT + 0x90, "B")
        assert result == OUTPUT and flag in (0, 1)
        if not flag:
            assert (vector, count, capacity) == (0, 0, 0) and not self.allocations
            return None
        assert vector == OUTPUT + 0x10 and 0 < count <= capacity == 2
        result = []
        for i in range(count):
            group = vector + 64 * i
            output = LaneRange(*self.get(group, "i2I"))
            sources, length, source_capacity = self.get(group + 0x10, "QII")
            exact, = self.get(group + 0x38, "B")
            assert sources == group + 0x20 and length <= source_capacity == 2 and exact in (0, 1)
            depends = tuple(LaneRange(*self.get(sources + 12 * j, "i2I")) for j in range(length))
            result.append(LaneDefinition(output, depends, bool(exact)))
        assert not self.allocations
        return tuple(result)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    target, = struct.unpack("<Q", read_rva(image, VTABLE + 0x798, 8))
    assert target == image.OPTIONAL_HEADER.ImageBase + EFFECTS
    for site, mnemonic, operands in (
        (0x36D190, "call", "qword ptr [rax + 0x798]"), (0x3A3B39, "mov", "byte ptr [rsi + 0x90], dil"),
        (0x3A3D8D, "mov", "dword ptr [rsi + 0xc], 2"), (0x3A3DA2, "call", "0x39aad0"),
        (0x3A3DB7, "mov", "byte ptr [rsi + 0x90], 1"), (0x3A38C4, "mov", "byte ptr [rcx + rax - 8], 1"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, switch_sha256=hashlib.sha256(read_rva(image, SWITCH[0], SWITCH[1] - SWITCH[0])).hexdigest(),
                synthetic_inputs=["opcode IDs and runtime allocation"])


def compare(image):
    probe = LaneEffectsProbe(image)
    recognized = {}
    digest = hashlib.sha256()
    for opcode in range(OPCODE_COUNT):
        name = probe.opcode_name(opcode)
        actual = probe.effects(opcode)
        assert actual == scalar_lane_definitions(name), (opcode, name, actual)
        if actual:
            recognized[name] = actual
        digest.update(json.dumps((opcode, actual)).encode())
    definitions = tuple(row for groups in recognized.values() for row in groups)
    return dict(catalog_opcodes=OPCODE_COUNT, supported=len(recognized), definitions=len(definitions),
                source_ranges=sum(len(row.sources) for row in definitions), copy_ranges=sum(row.copy for row in definitions),
                decoded_groups=recognized, result_sha256=digest.hexdigest())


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
