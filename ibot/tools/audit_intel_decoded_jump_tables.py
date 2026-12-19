"""Replay Intel's PIC jump-table discovery from native decoded PE instructions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_jump_validation import FUNCTION, FUNCTION_SIZE, TABLE, JumpTableValidationProbe
from .audit_intel_icp_pic_classification import FRAME, INSTRUCTIONS, SP, PicClassifierProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import NT, SECTION_TABLE, pe_fixture
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder, REG32, REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT


BASE = BASES[0]
DESTINATION_OFFSETS = (0x40, 0x50, 0x60)
TARGET_PATTERNS = (DESTINATION_OFFSETS, (0x60, 0x40, 0x60), (0x40, 0x41, 0x60), (0x40, 0x50, 0x61))
REGISTER_SETS = ((0, 2, 1), (9, 10, 8), (12, 15, 13))


def fixture(code, table):
    data, _, raw_end = pe_fixture(2, 0x1000, 0x200, b"")
    text, rdata = FUNCTION - BASE, TABLE - BASE
    data[raw_end - 0x200:raw_end - 0x200 + len(code)] = code
    data.extend(table.ljust(0x200, b"\0"))
    struct.pack_into("<8s4I12xI", data, SECTION_TABLE, b".text", len(code), text, 0x200, raw_end - 0x200, 0x60000020)
    struct.pack_into("<8s4I12xI", data, SECTION_TABLE + 40, b".rdata", len(table), rdata, 0x200, raw_end, 0x40000040)
    struct.pack_into("<2IQ", data, NT + 0x28, text, text, BASE)
    struct.pack_into("<I", data, NT + 0x50, rdata + 0x1000)
    return pefile.PE(data=bytes(data), fast_load=True)


class DecodedJumpTables:
    def __init__(self, image, on_discovery=None):
        self.decoder, self.encoder = NativeX86Decoder(image), EmissionProbe(image)
        self.classifier, self.scanner = PicClassifierProbe(image), JumpTableValidationProbe(image)
        self.registers = {name.lower(): i for i, name in enumerate(decode_aliases(image)[0])}
        self.opcodes = {self.encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()
        self.on_discovery = on_discovery

    def register(self, name):
        return REGISTER, self.registers[name] if name else 0

    def from_register(self, operand):
        kind, value, width = operand
        if kind == 7:
            return self.register(None)
        assert kind == 2 and width in (32, 64)
        if value == 126:
            return self.register("rip" if width == 64 else "eip")
        return self.register((REG64 if width == 64 else REG32)[value])

    @staticmethod
    def from_immediate(operand, default):
        kind, value, _ = operand
        assert kind in (1, 7)
        return IMMEDIATE, value if kind == 1 else default

    def ir(self, row):
        ops = row.operands
        if (row.kind, row.opcode) == (12, 386):
            return self.opcodes["JMP64r"], (self.from_register(ops[0]),)
        assert row.kind == 0
        if row.opcode == 459:
            dst, base, index, scale, disp = ops
            return self.opcodes["LEA64r"], (self.from_register(dst), self.from_register(base), self.from_immediate(scale, 1),
                                             self.from_register(index), self.from_immediate(disp, 0), self.register(None))
        if row.opcode in (499, 537):
            dst, (kind, memory, width) = ops
            assert kind == 6 and width == 32
            name = "MOVSX64rm32" if row.opcode == 537 else "MOV32rm"
            return self.opcodes[name], (self.from_register(dst), self.register(memory.base), (IMMEDIATE, memory.scale or 1),
                                        self.register(memory.index), (IMMEDIATE, memory.displacement), self.register(memory.segment))
        assert row.opcode == 10
        dst, src = map(self.from_register, ops)
        return self.opcodes["ADD64rr"], (dst, dst, src)

    def encode(self, opcode, operands):
        self.encoder.set_instruction(opcode, operands)
        data, fixup = self.encoder.encode()
        assert data and fixup is None
        return data

    def program(self, registers, swapped, wide, self_defined, bias, prefix, malformed=None):
        jump, other, index = registers
        lea, load = (other, jump) if swapped else (jump, other)
        if self_defined:
            index = load
        lea_base = "rip" if malformed != "non_rip_lea" else REG64[other]
        index_name = None if malformed == "missing_index" else REG64[index]
        scale = 1 if index_name is None else 8 if malformed == "wrong_scale" else 4
        segment = "gs" if malformed == "segment_override" else None
        destination = self.register((REG64 if wide else REG32)[load])
        lea_disp = TABLE - bias - (FUNCTION + prefix + 7)
        src, rhs = self.register(REG64[jump]), self.register(REG64[other])
        instructions = (
            ("LEA64r", (self.register(REG64[lea]), self.register(lea_base), (IMMEDIATE, 1), self.register(None),
                        (IMMEDIATE, lea_disp), self.register(None))),
            ("MOVSX64rm32" if wide else "MOV32rm", (destination, self.register(REG64[lea]), (IMMEDIATE, scale),
                                                   self.register(index_name), (IMMEDIATE, bias), self.register(segment))),
            ("ADD64rr", (src, src, rhs)), ("JMP64r", (src,)),
        )
        bits = tuple(self.encode(self.opcodes[name], operands) for name, operands in instructions)
        switch = b"\x90" * prefix + b"".join(bits)
        code = bytearray(switch.ljust(FUNCTION_SIZE, b"\xcc"))
        for mark, offset in enumerate(DESTINATION_OFFSETS, 1):
            code[offset:offset + 6] = b"\xb8" + struct.pack("<I", mark) + b"\xc3"
        return bytes(code), len(switch), self.register(REG64[lea])[1], self.register(REG64[index])[1]

    def decode(self, source, switch_size, prefix):
        text = source.sections[0]
        code = bytes(text.get_data()[:text.Misc_VirtualSize])
        origin = source.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
        self.decoder.load(code)
        cursor, rows, boundaries = 0, [], []
        while cursor < len(code):
            status, decoded = self.decoder.decode(cursor, len(code) - cursor, origin, include_memory=True)
            assert status == 0 and decoded.address == origin + cursor
            boundaries.append(cursor)
            if prefix <= cursor < switch_size:
                opcode, operands = self.ir(decoded)
                assert self.encode(opcode, operands) == code[cursor:cursor + decoded.size]
                rows.append((decoded, (opcode, operands)))
            cursor += decoded.size
        assert cursor == len(code) and len(rows) == 4
        return tuple(rows), tuple(boundaries)

    def replay(self, registers, swapped, wide, self_defined, bias, prefix, targets, malformed=None):
        code, switch_size, lea_register, index = self.program(registers, swapped, wide, self_defined, bias, prefix, malformed)
        base_address = TABLE - bias
        constants = tuple(FUNCTION + offset - base_address for offset in targets)
        source = fixture(code, struct.pack(f"<{len(targets)}i", *constants))
        rows, boundaries = self.decode(source, switch_size, prefix)
        decoded, adapted = zip(*rows, strict=True)
        locations = tuple(row.address - FUNCTION for row in decoded)
        kind, values = self.classifier.classify(adapted[:-1], transfer=adapted[-1], locations=locations)
        recognized = (wide or swapped) and malformed is None
        assert kind == (3 if recognized else 0), (registers, swapped, wide, self_defined, bias, malformed, kind, values)
        self.totals.update(decoded_switches=1, classified_pic=recognized, rejected_fetches=not recognized)
        witness = dict(code=code[:switch_size].hex(), kind=kind, table_offsets=targets)
        if recognized:
            assert (values[0], values[5], values[6]) == (INSTRUCTIONS, INSTRUCTIONS + 64, INSTRUCTIONS + 32)
            assert values[1:5] == (self.register("rip")[1], 0, decoded[0].operands[-1][1], 0)
            resolved_base = decoded[0].address + decoded[0].size + values[3]
            self.classifier.mark_pic(kind, values, index=index, lea_register=lea_register, table_displacement=bias,
                                     self_defined=self_defined, start_address=resolved_base)
            table, = self.classifier.get(SP + 0x70, "Q")
            native_index, = self.classifier.get(FRAME - 0x78, "I")
            assert table == TABLE and native_index == index
            rdata = source.sections[1]
            assert rdata.Name.rstrip(b"\0") == b".rdata" and rdata.VirtualAddress == table - BASE
            payload = source.get_data(table - BASE, rdata.Misc_VirtualSize)
            contents = struct.unpack(f"<{len(targets)}i", payload)
            passed = next((i for i, offset in enumerate(targets) if offset not in boundaries), len(targets))
            accepted, destinations, fragment = self.scanner.scan(contents, pic=True, bias=table - resolved_base,
                                                                disassembled=boundaries, section_prefix=0)
            expected = passed >= 2, tuple(FUNCTION + i for i in targets[:passed]), 0
            assert (accepted, destinations, fragment) == expected, (targets, bias, destinations, expected, self.scanner.reads)
            self.totals.update(validated_tables=accepted, rejected_tables=not accepted, read_destinations=len(destinations),
                               truncated_tables=passed < len(targets), self_defined_indices=self_defined)
            witness.update(table_address=table, index_register=native_index, bias=bias, data=payload.hex(),
                           accepted=bool(accepted), destinations=destinations)
            if self.on_discovery is not None:
                self.on_discovery(self.classifier, values, payload, boundaries, resolved_base, accepted, destinations, code)
        key = malformed or f"{'_'.join(str(r) for r in registers)}_{swapped}_{wide}_{self_defined}_{bias}_{targets[1]:x}_{targets[2]:x}"
        if prefix == 9 and registers != REGISTER_SETS[0] and bias != 48:
            self.witnesses.setdefault(key, witness)
        self.digest.update(repr(witness).encode("ascii"))


def compare(image, *, on_discovery=None):
    replay = DecodedJumpTables(image, on_discovery)
    for case in product(REGISTER_SETS, (False, True), (False, True), (False, True), (-32, 0, 48), (0, 9), TARGET_PATTERNS):
        replay.replay(*case)
    for malformed, registers in product(("non_rip_lea", "wrong_scale", "missing_index", "segment_override"), REGISTER_SETS):
        replay.replay(registers, False, True, False, 0, 9, DESTINATION_OFFSETS, malformed)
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
    result = dict(sha256=digest, components=["x86-native-decode.json", "icp-pic-classification.json", "icp-jump-validation.json"],
                  fixtures=["PE text and read-only data sections", "decoded instructions copied to the native classifier's MC operand layout",
                            "function boundaries from the native decoder supplied to the native table scanner"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
