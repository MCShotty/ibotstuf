"""Follow decoded absolute switches through native table modes and the writer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_absolute_table_output import resolve_absolute_table
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DESTINATION_OFFSETS, fixture
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_jump_annotations import JMP64m
from .audit_intel_icp_jump_registry import DATA_SYMBOL, DRIVER_FRAME, DRIVER_SP, FINISHED, LOOKUP
from .audit_intel_icp_jump_validation import BC, FUNCTION, FUNCTION_SIZE, TABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pic_table_emission import LAYOUT_BASE
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import MemoryAddress, NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, map_ranges


MODE_GATE, DISABLED, ENABLED = 0x2A3892, 0x2A38A6, 0x2A3982
RANGES = {
    "apply_disabled_table_mode_to_owner": (MODE_GATE, DISABLED),
    "promote_basic_mode_for_pic_tables": (0x2A41F9, 0x2A4226),
    "initialize_default_table_mode": (0x208F57, 0x208F5E),
}
TABLES = (DESTINATION_OFFSETS, (0x60, 0x40, 0x60), (0x40, 0x50, 0x61))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (MODE_GATE, 0x2A4206, 0x208F57):
        assert rip_target(instructions[site], 0) == JUMP_TABLES
    assert instructions[0x208F57].operands[1].imm == 1
    assert instructions[0x2A41F9].op_str == "byte ptr [rbp + 0x80], 1"
    assert instructions[0x2A389F].op_str == "byte ptr [rbx + 0xf8], 0"
    return ranges


class AbsoluteTableModeProbe(DecodedJumpLabels):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["apply_disabled_table_mode_to_owner"], (ENABLED, ENABLED + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.encoder, self.decoder = EmissionProbe(image), NativeX86Decoder(image)
        self.registers = {name.lower(): register for register, name in enumerate(decode_aliases(image)[0])}
        self.writer = NativePicTableLowerer(image)

    def program(self, base, index, prefix, targets):
        operands = ((REGISTER, self.registers[base]), (IMMEDIATE, 8), (REGISTER, self.registers[index]),
                    (IMMEDIATE, 0x20), (REGISTER, 0))
        self.encoder.set_instruction(JMP64m, operands)
        transfer, fixup = self.encoder.encode()
        assert fixup is None
        code = bytearray((b"\x90" * prefix + transfer).ljust(FUNCTION_SIZE, b"\xcc"))
        for value, offset in enumerate(DESTINATION_OFFSETS, 1):
            code[offset:offset + 6] = b"\xb8" + struct.pack("<I", value) + b"\xc3"
        source = fixture(code, struct.pack(f"<{len(targets)}Q", *(FUNCTION + case for case in targets)))
        text, data = source.sections
        raw = bytes(source.get_data(text.VirtualAddress, text.Misc_VirtualSize))
        payload = source.get_data(data.VirtualAddress, data.Misc_VirtualSize)
        assert raw == code and source.OPTIONAL_HEADER.ImageBase + data.VirtualAddress == TABLE
        self.decoder.load(raw)
        boundaries = []
        cursor, decoded_operands = 0, None
        while cursor < len(raw):
            status, decoded = self.decoder.decode(cursor, len(raw) - cursor, FUNCTION, include_memory=True)
            assert status == 0
            if cursor == prefix:
                assert (decoded.kind, decoded.opcode, decoded.size) == (12, 386, len(transfer))
                assert decoded.operands == ((6, MemoryAddress(None, base, index, 8, 0x20), 64),)
                memory = decoded.operands[0][1]
                decoded_operands = ((REGISTER, self.registers[memory.base]), (IMMEDIATE, memory.scale),
                                    (REGISTER, self.registers[memory.index]), (IMMEDIATE, memory.displacement), (REGISTER, 0))
            boundaries.append(cursor)
            cursor += decoded.size
        assert decoded_operands == operands
        return payload, boundaries, decoded_operands

    def register_table(self, data, boundaries, operands, prefix, with_relocations):
        relocations = (tuple(TABLE + i for i in range(0, len(data), 8)), ()) if with_relocations else None
        self.setup(data, data_name=b"absolute_switch", disassembled=boundaries, relocations=relocations, section_prefix=0)
        self.put(BC + 0x3E8, "Q", BUILDER)
        expression = self.build_base(0, 0)
        transfer, slots = self.reserve(32), self.reserve(12 * 16)
        prime = (*operands[:3], (SYMBOL, expression), operands[-1])
        self.put_instruction(transfer, slots, JMP64m, 0, prefix, prime)
        self.put(transfer + 0x1C, "I", 12)
        self.put(DRIVER_FRAME - 0x78, "H", operands[2][1])
        self.put(DRIVER_FRAME - 0x70, "Q", transfer)
        self.put(DRIVER_FRAME + 0xC8, "Q", transfer)
        self.put(DRIVER_FRAME + 0xD8, "Q", prefix)
        self.put(DRIVER_SP + 0x78, "Q", 0)
        vector = self.owner + 0x3B8
        self.put(vector, "QII", vector + 0x10, 0, 1)
        self.machine.reg_write(x86.UC_X86_REG_RBX, 0)
        self.machine.reg_write(x86.UC_X86_REG_R12, 0)
        stop, status = self.dispatch(pic=False, bias=0)
        assert (stop, status & 0xFF) == (FINISHED, 2)
        assert self.scans[-1] == (0, 0)
        self.check_new_registration(False, DATA_SYMBOL)
        name, _, location, rows = self.instruction(transfer)
        assert (name, location, rows[:3], rows[4]) == ("JMP64m", prefix, prime[:3], prime[4])
        assert self.symbol(rows[3]) == DATA_SYMBOL
        assert self.annotation_values(rows, b"JTIndexReg", "H") == (operands[2][1],)
        assert self.annotation_values(rows, b"JumpTableAddress", "Q") == (TABLE,)
        assert (IMMEDIATE, (3 << 56) | TABLE) in rows
        return self.invoke(LOOKUP, BC, TABLE)

    def gate_owner(self, mode):
        self.put(JUMP_TABLES, "B", mode)
        self.put(self.owner + 0xF8, "B", 1)
        self.machine.reg_write(x86.UC_X86_REG_RBX, self.owner)
        stop = ENABLED if mode else DISABLED
        self.machine.emu_start(MODE_GATE, stop, count=8)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == stop
        admitted, = self.get(self.owner + 0xF8, "B")
        assert admitted == bool(mode)
        return bool(admitted)

    def replay(self, data, boundaries, operands, prefix, targets, mode, with_relocations):
        table = self.register_table(data, boundaries, operands, prefix, with_relocations)
        admitted = self.gate_owner(mode)
        entries, queued = self.populate(table, admitted)
        self.totals.update(registrations=1, disabled=not admitted)
        if not admitted:
            assert not entries and not queued
            return
        valid = next((i for i, case in enumerate(targets) if case not in boundaries), len(targets))
        expected = targets[:valid]
        assert entries == tuple(FUNCTION + case for case in expected)
        assert queued == tuple(sorted(set(expected)))
        symbols, stream, buffer, edge_vector = self.setup_labels(entries)
        self.put(JUMP_TABLES, "B", mode)
        self.notifications, self.lookups = [], []
        self.bind()
        assert self.get(JUMP_TABLES, "B") == (mode,) and not self.notifications
        assert self.get(stream + 0x20, "Q") == (buffer,)
        assert self.lookups == list(entries)
        start, end, _ = self.get(table + 0x88, "3Q")
        assert end == start + 8 * len(entries)
        labels = self.get(start, f"{len(entries)}Q")
        assert labels == tuple(symbols[case] for case in expected)
        edges, count, _ = self.get(edge_vector, "Q2I")
        assert count == len(entries)
        assert tuple(self.get(edges + 8 * i, "2I") for i in range(count)) == tuple((prefix, case) for case in expected)
        output, values, rows = resolve_absolute_table(self.writer, labels, expected, 0, 0x100, 0, True, LAYOUT_BASE)
        assert output == bytes(8 * len(entries)) and values == tuple(LAYOUT_BASE + case for case in expected)
        assert rows == tuple((0, 1, 1, case, 8 * i, 8 * i, 0) for i, case in enumerate(expected))
        assert self.writer.diagnostics == [0x15823B] * len(entries)
        self.totals.update(writer_tables=1, default_mode_tables=mode == 1, writer_entries=len(rows),
                           repeated_slots=len(labels) - len(set(labels)), truncated_tables=valid < len(targets))
        snapshot = dict(mode=mode, has_source_relocations=with_relocations, jump=prefix, entries=expected, rows=rows,
                        words=values, output=output.hex())
        self.witnesses.setdefault(f"{mode}_{with_relocations}_{len(entries)}_{len(queued)}", snapshot)
        self.digest.update(repr(snapshot).encode("ascii"))


def compare(image):
    replay = AbsoluteTableModeProbe(image)
    for (base, index), prefix, targets in product((("rax", "rcx"), ("r9", "r8")), (0, 9), TABLES):
        data, boundaries, operands = replay.program(base, index, prefix, targets)
        for mode, relocations in product(range(5), (False, True)):
            replay.replay(data, boundaries, operands, prefix, targets, mode, relocations)
    assert replay.totals["registrations"] == replay.totals["writer_tables"] + replay.totals["disabled"]
    assert replay.totals["writer_tables"] == 4 * replay.totals["default_mode_tables"]
    return dict(totals=dict(replay.totals), witnesses=replay.witnesses, result_sha256=replay.digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["decoded-jump-labels.json", "absolute-table-output.json"],
                  fixtures=["native-decoded x64 memory jump with supplied symbolic address and PE table bytes",
                            "native type-zero registration, source relocation controls, and five table modes",
                            "bound symbols copied to the writer with supplied translated case positions"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
