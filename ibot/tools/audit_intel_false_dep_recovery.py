"""Replay Intel's actual scalar merge rewrite and recovery insertion."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.false_dependencies import LaneRange, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import METHODS as ADMISSION_METHODS, OPTIONS, RANGES as ADMISSION_RANGES
from .audit_intel_false_dep_lane_effects import EFFECTS, LaneEffectsProbe
from .audit_intel_false_dep_scalar_merge import MRI, REPLACE, RESTORE, XMM15
from .audit_intel_icp_aggressive_index import REGISTER_DATA, SUPER_REGISTERS
from .audit_intel_icp_builders import REGISTER_DESCS
from .audit_intel_icp_index_fetch import PSEUDO, PSEUDO_SLOT, RANGES as VECTOR_RANGES
from .audit_intel_icp_index_vector import HEAP, MARKER, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import REGISTER_COUNT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


RECOVER, NORMALIZE = 0x36D110, 0x36C290
ARENA = 0x5520000
STATE, REGION, BLOCKS, BLOCK, FUNCTION, CONTEXT = (ARENA + offset for offset in (0, 0x300, 0x400, 0x500, 0x680, 0x800))
OPTION = OPTIONS["no_register_recovery"].value
RANGES = {
    "find_recovery_position_and_rewrite_scalar_conversion": (RECOVER, 0x36DB62),
    "normalize_register_to_last_superregister": (NORMALIZE, 0x36C326),
    **{name: ADMISSION_RANGES[name] for name in ("x86_call_classifier", "descriptor_call_test")},
    **{name: VECTOR_RANGES[name] for name in ("insert_instruction", "copy_instruction", "move_instruction",
                                            "update_instruction_count", "classify_pseudo_instruction")},
}


def superregisters(image):
    records = read_rva(image, REGISTER_DESCS, 24 * REGISTER_COUNT)
    result = []
    for register in range(REGISTER_COUNT):
        value = register
        offset, = struct.unpack_from("<I", records, register * 24 + 8)
        while delta := struct.unpack("<h", read_rva(image, SUPER_REGISTERS + 2 * offset, 2))[0]:
            value += delta
            offset += 1
        result.append(value & 0xFFFF)
    return tuple(result)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (0x36D8D0, 0x36DAE8):
        assert rip_target(instructions[site], 0) == OPTION
    for site, mnemonic, operands in (
        (0x36D190, "call", "qword ptr [rax + 0x798]"), (0x36D2DC, "call", "0x36c290"),
        (0x36D309, "call", "0x36c290"), (0x36D32D, "cmp", "r15, rdx"),
        (0x36D362, "call", "qword ptr [rax + 0xe0]"), (0x36D36A, "jne", "0x36d8a9"),
        (0x36D920, "call", "r10"), (0x36DAD9, "call", "qword ptr [rax + 0x788]"),
        (0x36DB2D, "call", "0x11a7d0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, register_metadata_sha256=[hashlib.sha256(read_rva(image, a, b - a)).hexdigest()
                                                        for a, b in REGISTER_DATA],
                synthetic_inputs=["selected scalar conversion, decoded block and lane range", "runtime allocation"])


class RecoveryProbe(LaneEffectsProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, REGISTER_DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(OPTION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(MRI, "Q", REGISTER_DESCS)
        self.put(MRI + 0x30, "Q", SUPER_REGISTERS)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "2Q", BUILDER, MRI)
        self.put(BLOCKS, "Q", BLOCK)
        self.put(REGION + 0x20, "Q", BLOCKS)
        self.put(STATE, "Q", REGION)
        for table, slot, target in (ADMISSION_METHODS[0], ADMISSION_METHODS[2], (VTABLE, PSEUDO_SLOT, PSEUDO), (VTABLE, 0x798, EFFECTS),
                                    (VTABLE, 0x788, REPLACE), (VTABLE, 0x790, RESTORE)):
            self.put(table + slot, "Q", target)
        for site in (0x36D362, 0x36D920, 0x36DAD9, 0x36DB2D):
            self.machine.hook_add(UC_HOOK_CODE, self.note_action, begin=site, end=site)
        self.opcodes = {self.opcode_name(index): index for index in range(OPCODE_COUNT)}

    def note_action(self, uc, address, size, data):
        self.actions.append(address)
        if address == 0x36D920:
            assert (uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9)) == self.restore_registers

    def normalize(self, register):
        return self.call(NORMALIZE, ((UC_X86_REG_RCX, register), (UC_X86_REG_RDX, MRI)))

    def attempt(self, rows, target, lanes, spare, no_recovery):
        self.heap_cursor, self.allocations = HEAP, {}
        self.actions = []
        code = self.reserve(32 * (spare + len(rows)))
        for i, row in enumerate(rows):
            address = code + 32 * i
            storage = self.reserve(16 * len(row.operands)) if row.operands else address + 32
            self.put_instruction(address, storage, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        self.put(BLOCK, "3Q", code, code + 32 * len(rows), code + 32 * (len(rows) + spare))
        self.put(BLOCK + 0xA8, "I", 0)
        self.put(STATE + 0x1E8, "2Q3I", BLOCK, code + 32 * target, *lanes)
        self.put(OPTION, "B", no_recovery)
        self.restore_registers = rows[target].operands[1][1], rows[target].operands[0][1]
        result = self.call(RECOVER, ((UC_X86_REG_RCX, STATE),), count=100_000) & 255
        assert result in (0, 1)
        begin, end, capacity = self.get(BLOCK, "3Q")
        assert begin <= end <= capacity and (end - begin) % 32 == 0
        after = tuple(Instruction(*self.instruction(address)) for address in range(begin, end, 32))
        return bool(result), after, begin != code, tuple(self.actions)


def compare(image):
    probe = RecoveryProbe(image)
    digest = hashlib.sha256()
    aliases = superregisters(image)
    for register, parent in enumerate(aliases):
        assert probe.normalize(register) == parent, (register, parent)
    names, _, _ = decode_aliases(image)
    totals = dict(normalized_registers=len(aliases), cases=0, successful=0, inserted_restores=0, call_boundaries=0,
                  moved_vectors=0, disabled_recovery=0, rejected_unavailable_restore=0, rejected_lane_ranges=0)
    eax = (REGISTER, names.index("EAX"))
    nop = Instruction("NOOP", 0x10, 0xAB0, ())
    direct_call = Instruction("CALL64pcrel32", 0x29, 0xAB8, ((SYMBOL, 0x5520FF0),))
    span32, span64 = LaneRange(1, 32, 128), LaneRange(1, 64, 128)
    for opcode, (destination, source), lanes, terminal, spare, disabled in product(
        ("VCVTSI2SSrr", "VCVTSI2SDrr_Int", "VCVTSI2SSrm", "VCVTTSS2SIrr"),
        ((135, 138), (145, 150), (146, 146), (135, names.index("XMM16"))),
        (span32, span64, LaneRange(0, 32, 128)), ((), (direct_call,)), (0, 2), (False, True),
    ):
        operands = ((REGISTER, destination), (REGISTER, source), eax)
        if opcode.endswith("rm"):
            operands = (*operands[:2], (REGISTER, 51), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 32), (REGISTER, 0))
        row = Instruction(opcode, 0x41, 0xAA0, (*operands, (MARKER, 0), (IMMEDIATE, 37)))
        rows = (nop, row, *terminal)
        actual = probe.attempt(rows, 1, lanes, spare, disabled)
        replacement = replace_scalar_merge_source(row, lanes, XMM15)
        restore = restore_vector_lanes(source, destination, lanes.begin, lanes.end, probe.xmm)
        accepted = replacement is not None and (disabled or restore is not None)
        inserted = accepted and not disabled
        if accepted:
            expected = (nop, replacement, *((restore,) if inserted else ()), *terminal)
        else:
            expected = rows
        expected_actions = ()
        if scalar_merge_source(opcode) == lanes:
            expected_actions = ((0x36D362,) if terminal else ()) + (() if disabled else (0x36D920,))
            if accepted:
                expected_actions += (0x36DAD9,) if disabled else (0x36DAD9, 0x36DB2D)
        assert actual == (accepted, expected, inserted and spare == 0, expected_actions), (
            opcode, destination, source, lanes, terminal, spare, disabled, actual, expected, expected_actions,
        )
        digest.update(json.dumps((opcode, lanes, spare, disabled, actual)).encode())
        totals["cases"] += 1
        totals["successful"] += accepted
        totals["inserted_restores"] += inserted
        totals["call_boundaries"] += 0x36D362 in actual[3]
        totals["moved_vectors"] += actual[2]
        totals["disabled_recovery"] += accepted and disabled
        totals["rejected_unavailable_restore"] += replacement is not None and not accepted
        totals["rejected_lane_ranges"] += replacement is None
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
