"""Check the default LEA filter and its effect on native memory annotations."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_aggressive_index import EAX, RAX, REGISTER_DESCS, REGISTER_TEXT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_map_adder_annotations import POINTER_MASK, MapAdderAnnotationProbe
from .audit_intel_map_adder_records import ANNOTATION_TAG, BUILDER, MOVES, SKIP_LEA, memory_width_tables
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


CLASSIFY = 0x39BCE0
LEAS = {0x82C: ("LEA16r", 3), 0x82D: ("LEA32r", EAX), 0x82E: ("LEA64_32r", EAX), 0x82F: ("LEA64r", RAX)}
RANGES = {
    "register_skip_lea_name": (0x2149B6, 0x2149C2),
    "initialize_skip_lea": (0x2149C2, 0x214A2B),
    "gate_lea_before_visiting_operands": (0x388623, 0x38864F),
    "classify_instruction_opcode": (CLASSIFY, 0x39BCE7),
    "recognize_lea_opcodes": (0x307ED0, 0x307EED),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x2149B6], 1)) == b"skip-lea"
    for site, value in ((0x2149C2, 0), (0x214A04, 1)):
        assert rip_target(instructions[site], 0) == SKIP_LEA and instructions[site].operands[1].imm == value
    assert instructions[0x38863A].op_str == "qword ptr [rax + 0x120]"
    assert instructions[0x388642].op_str == "0x388ae7"
    offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * LEAS[0x82C][1], 4))
    assert image.get_string_at_rva(REGISTER_TEXT + offset) == b"AX"
    return dict(ranges=ranges, option="skip-lea", default=True)


class MapAdderLeaProbe(MapAdderAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*memory_width_tables(image, LEAS), (0x1B83E80, 0x1B83E90)),
                   UC_PROT_READ, reuse_pages=True)

    def visit_symbol(self, opcode, register, width, name, section, lookup, count, modes):
        function, state, _, data, (instruction,) = self.prepare_inputs(
            name, section, lookup, ((count, 1),), width or 4, 0, with_profile=False,
        )
        self.put(instruction, "I", opcode)
        operands, = self.get(instruction + 0x10, "Q")
        self.put(operands + 8, "Q", register)
        allocator, cleanup, sentinel, _ = self.prepare_owner_arena((instruction,))
        result = self.call(CLASSIFY, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, instruction)))
        assert (result & 0xFF) == (opcode in LEAS)
        original = self.instruction(instruction)
        tagged = False
        expected_records = 0
        for mode in modes:
            self.put(SKIP_LEA, "B", mode)
            self.visit(state, function)
            current = self.instruction(instruction)
            tagged |= name.startswith(b"DATAat") and not (mode and opcode in LEAS)
            expected_records += tagged and lookup and section == b".rdata" and not (mode and opcode in LEAS)
            assert current[:3] == original[:3] and current[3][:6] == original[3]
            if tagged:
                marker, (kind, annotation) = current[3][6:]
                assert marker == (MARKER, 0) and kind == IMMEDIATE and annotation >> 56 == ANNOTATION_TAG
                owner = annotation & POINTER_MASK
                assert self.registered(cleanup, sentinel) == (owner,)
                weight = 0 if count == UNKNOWN_COUNT else count & 0xFFFFFFFF
                assert self.records(owner, data)[0] == ((0x1234, weight),) * expected_records
            else:
                assert current == original and self.registered(cleanup, sentinel) == ()
            assert self.get(allocator + 0x58, "Q") == (128 if tagged else 0,)
            assert self.get(function + 0x102, "B") == (int(bool(expected_records)),)
            assert self.get(state + 0x10, "I") == (expected_records,)
            dimensions = self.get(data + 0x38, "QH")
            assert dimensions == ((width, width) if expected_records else (0, 0))
        return tagged, expected_records, dimensions


def compare(image):
    probe = MapAdderLeaProbe(image)
    for opcode, (name, _) in LEAS.items():
        assert probe.opcode_name(opcode) == name
    opcodes = tuple((opcode, register, 0) for opcode, (_, register) in LEAS.items())
    opcodes += tuple((opcode, register, width) for width, (opcode, register) in MOVES.items())
    references = ((b"DATAat0x1234", b".rdata", True), (b"DATAat0x1234", b".data", True),
                  (b"DATAat0x1234", b".rdata", False), (b"DATABt0x1234", b".rdata", True))
    modes = ((0,), (1,), (0, 1), (1, 0))
    witnesses, cases = [], 0
    for (op, reg, width), (name, section, lookup), count, sequence in product(
        opcodes, references, (37, 0x100000001, UNKNOWN_COUNT), modes,
    ):
        tagged, records, dimensions = probe.visit_symbol(op, reg, width, name, section, lookup, count, sequence)
        cases += 1
        if (name, section, lookup) == references[0] and count == 37:
            witnesses.append(dict(opcode=probe.opcode_name(op), skip_lea=sequence, tagged=tagged,
                                  records=records, data_dimensions=dimensions))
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
