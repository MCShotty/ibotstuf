"""Verify the native initialization and direct consumers of absolute relocation state."""

import argparse
from bisect import bisect_left
import hashlib
from itertools import product
import json
from pathlib import Path
import re
import struct

import capstone
from capstone import x86_const as operands
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_function_data_emission import INIT_RELOCATION_STATE, RELOCATION_FLAG, FunctionDataEmissionProbe
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


NEIGHBOR_FLAG = RELOCATION_FLAG + 1
SECTION_VECTOR, COPIED_VECTOR = 0x18126B, 0x181425
PROCESS_SECTIONS = 0x181286
NEIGHBOR_GATE, NEIGHBOR_CLEAR, NEIGHBOR_SET = 0x18A89E, 0x18A8FF, 0x18A8A7
FINAL_GATE, FINAL_CLEAR, FINAL_SET = 0x18B1DF, 0x18B1EC, 0x18B31D
RANGES = {
    "initialize_absolute_relocation_state": (INIT_RELOCATION_STATE, 0x17EB72),
    "select_section_processing_path": (SECTION_VECTOR, PROCESS_SECTIONS),
    "test_adjacent_state_byte": (NEIGHBOR_GATE, NEIGHBOR_SET),
    "select_final_section_work": (FINAL_GATE, FINAL_CLEAR),
}
WRITER_TESTS = (0x15821B, 0x158A5F)
SYNTHETIC_VECTOR = 0x4E06000


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, flag in ((SECTION_VECTOR, RELOCATION_FLAG), (NEIGHBOR_GATE, NEIGHBOR_FLAG), (FINAL_GATE, RELOCATION_FLAG)):
        assert rip_target(instructions[site], 0) == flag
    assert rip_target(instructions[0x17EB23], 0) == RELOCATION_FLAG
    assert instructions[0x17EB23].operands[0].size == 2 and instructions[0x17EB23].operands[1].imm == 0
    for site, label in ((0x181280, COPIED_VECTOR), (0x18A8A5, NEIGHBOR_CLEAR), (0x18B1E6, FINAL_SET)):
        assert instructions[site].operands[0].imm == label
    return ranges


def direct_references(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = decoder.skipdata = True
    candidates = set()
    executable = [section for section in image.sections if section.Characteristics & 0x20000000]
    for section in executable:
        code = section.get_data()[:section.Misc_VirtualSize]
        first = section.VirtualAddress
        # The RIP-relative ModRM form is followed by a signed 32-bit displacement.
        for match in re.finditer(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
            at = match.end()
            if at + 4 <= len(code):
                end = first + at + 4
                approximate = end + struct.unpack_from("<i", code, at)[0]
                if RELOCATION_FLAG - 64 - 15 <= approximate <= NEIGHBOR_FLAG:
                    candidates.add(first + at)
    candidates = sorted(candidates)
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    entries = struct.iter_unpack("<3I", read_rva(image, directory.VirtualAddress, directory.Size))
    references = {}
    for first, end, _ in entries:
        if first == end:
            continue
        i = bisect_left(candidates, first)
        if i == len(candidates) or candidates[i] >= end:
            continue
        offsets = set(candidates[i:bisect_left(candidates, end, lo=i)])
        for insn in decoder.disasm(read_rva(image, first, end - first), first):
            if not insn.id or insn.address + insn.disp_offset not in offsets:
                continue
            for operand in insn.operands:
                if operand.type == operands.X86_OP_MEM and operand.mem.base == operands.X86_REG_RIP:
                    target = insn.address + insn.size + operand.mem.disp
                    if target <= NEIGHBOR_FLAG and target + operand.size > RELOCATION_FLAG:
                        references[insn.address] = dict(target=target, bytes=operand.size, mnemonic=insn.mnemonic,
                                                        operands=insn.op_str, function=first)
    return references


class RelocationStateProbe(FunctionDataEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        stops = (PROCESS_SECTIONS, COPIED_VECTOR, NEIGHBOR_SET, NEIGHBOR_CLEAR, FINAL_SET, FINAL_CLEAR)
        map_ranges(self.machine, image, (*RANGES.values(), *((stop, stop + 1) for stop in stops)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def compare(self):
        states = []
        for absolute, neighbor in product((0, 1, 0x80), repeat=2):
            self.put(RELOCATION_FLAG, "2B", absolute, neighbor)
            self.put(FRAME + 0xAE8, "Q", SYNTHETIC_VECTOR)
            self.put(SYNTHETIC_VECTOR, "2Q", SYNTHETIC_VECTOR + 0x20, SYNTHETIC_VECTOR + 0x100)
            target = PROCESS_SECTIONS if absolute else COPIED_VECTOR
            suffix = FINAL_SET if absolute else FINAL_CLEAR
            adjacent = NEIGHBOR_SET if neighbor else NEIGHBOR_CLEAR
            self.run_span(SECTION_VECTOR, target)
            self.run_span(FINAL_GATE, suffix)
            self.run_span(NEIGHBOR_GATE, adjacent)
            assert self.get(RELOCATION_FLAG, "2B") == (absolute, neighbor)
            self.invoke(INIT_RELOCATION_STATE)
            assert self.get(RELOCATION_FLAG, "2B") == (0, 0)
            states.append(dict(absolute_byte=absolute, adjacent_byte=neighbor, section_entry=target, final_entry=suffix,
                               adjacent_entry=adjacent, bytes_after_initialization=(0, 0)))
        return states


def compare(image):
    refs = direct_references(image)
    assert set(refs) == {*WRITER_TESTS, SECTION_VECTOR, FINAL_GATE, NEIGHBOR_GATE, 0x17EB23}
    assert {site for site, row in refs.items() if row["mnemonic"] != "cmp"} == {0x17EB23}
    section = image.get_section_by_rva(RELOCATION_FLAG)
    assert section is image.get_section_by_rva(NEIGHBOR_FLAG)
    assert section.SizeOfRawData <= RELOCATION_FLAG - section.VirtualAddress < section.Misc_VirtualSize
    preferred = image.OPTIONAL_HEADER.ImageBase
    assert all(struct.pack("<Q", preferred + target) not in image.__data__ for target in (RELOCATION_FLAG, NEIGHBOR_FLAG))
    states = RelocationStateProbe(image).compare()
    return dict(storage="virtual zero-filled portion of .data", direct_references=refs, native_states=states,
                literal_address_matches=0, nonzero_direct_writes=0)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  fixtures=["direct RIP-relative references at decoded instruction boundaries inside PE unwind extents",
                            "raw literal address checks and virtual .data extent check",
                            "native branches with supplied state bytes and original initialization"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
