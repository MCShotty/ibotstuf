"""Replay native resolution of a reference to switch-table data."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_jump_registry import DATA_SYMBOL, FIXTURES, GENERATED_SYMBOL, LOOKUP, JumpRegistryProbe
from .audit_intel_icp_jump_validation import BC, CLASSIFY, ENTRY_SP, FUNCTION, TABLE, encode
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RESOLVE, CLASSIFIED, DATA_LOOKUP = 0x2FDF20, 0x2FE280, 0x2FA1A0
INIT, INITIALIZED = 0x2FD0BF, 0x2FD11E
RANGES = {
    "resolve_reference_through_section_kind": (RESOLVE, 0x2FE0E8),
    "add_same_or_different_function_reference": (0x2FE1F4, 0x2FE265),
    "choose_pic_table_registration_or_data_lookup": (0x2FE265, 0x2FE344),
    "find_data_object_at_reference": (DATA_LOOKUP, 0x2FA2A1),
    "zero_constructor_work_register": (0x2FCF26, 0x2FCF28),
    "initialize_source_relocation_and_adjacent_flags": (INIT, INITIALIZED),
}
RESULT, CONTEXT_PAIR = FIXTURES + 0x1800, FIXTURES + 0x1900


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, operand in (
        (0x2FCF26, "ebx, ebx"), (0x2FD0CD, "dword ptr [rdi + 0x420], ebx"),
        (0x2FD118, "byte ptr [rdi + 0x42a], bl"), (0x2FE265, "byte ptr [r14 + 0x421], 0"),
        (0x2FE27B, hex(CLASSIFY)), (CLASSIFIED, "al, 2"), (0x2FE284, "byte ptr [rbp + 0x7f], 0"),
        (0x2FE297, "0x2fa8e0"), (0x2FE2AA, hex(DATA_LOOKUP)),
    ):
        assert code[address].op_str == operand, hex(address)
    return ranges


class ReferenceTableProbe(JumpRegistryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.read_classification, begin=CLASSIFIED, end=CLASSIFIED)

    def read_classification(self, vm, _address, _size, _data):
        self.classifications.append(vm.reg_read(x86.UC_X86_REG_RAX) & 0xFF)

    def initialize_flags(self):
        self.put(BC + 0x420, "3I", 0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5)
        self.put(CONTEXT_PAIR, "2Q", TABLE, FUNCTION)
        self.machine.reg_write(x86.UC_X86_REG_RAX, CONTEXT_PAIR)
        self.machine.reg_write(x86.UC_X86_REG_RBX, 0)
        self.machine.reg_write(x86.UC_X86_REG_RDI, BC)
        self.machine.emu_start(INIT, INITIALIZED, count=1000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == INITIALIZED
        assert self.get(BC + 0x410, "2QIIBBB") == (TABLE, FUNCTION, 0, 0x10000, 0, 0, 0)

    def resolve(self, raw, relocations, data_name, allow_pic, address):
        self.setup(raw, data_name=data_name, relocations=relocations)
        self.initialize_flags()
        if relocations is not None:
            self.put(BC + 0x421, "B", 1)
        self.classifications = []
        self.put(RESULT, "2Q", 0xA5A5A5A5, 0xA5A5A5A5)
        self.put(ENTRY_SP + 0x28, "B", allow_pic)
        assert self.invoke(RESOLVE, BC, RESULT, address, self.owner) == RESULT
        registered = bool(self.invoke(LOOKUP, BC, TABLE))
        symbol, offset = self.get(RESULT, "2Q")
        if registered:
            self.check_new_registration(True, symbol)
        else:
            assert self.get(BC + 0xF0, "Q") == self.get(self.owner + 0x3B0, "Q") == (0,)
            assert not self.allocations
        return symbol, offset, registered


def compare(image):
    probe = ReferenceTableProbe(image)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for pic, size, relocation_kind, allow, generated in product(
        (False, True), (1, 2, 4), ("default", "matching", "mismatched"), (False, True), (False, True),
    ):
        destinations = tuple(FUNCTION + 8 + 8 * i for i in range(size))
        fmt, stride = ("<i", 4) if pic else ("<Q", 8)
        raw = b"".join(struct.pack(fmt, value) for value in encode(destinations, pic))
        relocation_locations = tuple(TABLE + stride * index for index in range(size))
        locations = ((), relocation_locations) if pic else (relocation_locations, ())
        if relocation_kind == "mismatched":
            locations = locations[::-1]
        relocations = None if relocation_kind == "default" else locations
        data_name = b"DATAat001" if generated else b"switch_data"
        symbol, offset, registered = probe.resolve(raw, relocations, data_name, allow, TABLE)
        classified = (2 if pic else 1) if size >= 2 and relocation_kind == "matching" else 0
        assert probe.classifications == ([] if relocations is None else [classified])
        assert probe.scans == ([] if relocations is None else ([(1, 0)] if classified == 2 else [(1, 0), (0, 0)]))
        expected = bool(classified == 2 and allow)
        assert (symbol, offset, registered, probe.name_calls) == (
            GENERATED_SYMBOL if expected and generated else DATA_SYMBOL, 0, expected, int(expected and generated),
        )
        totals.update(replays=1, classifier_calls=int(relocations is not None), absolute_classifications=int(classified == 1),
                      pic_classifications=int(classified == 2), pic_registrations=int(registered), data_resolutions=int(not registered))
        witness = dict(source_pic=pic, source_entries=size, relocations=relocation_kind, permit_pic=allow,
                       classified=probe.classifications, registered=registered, generated_symbol=probe.name_calls > 0)
        digest.update(repr(witness).encode("ascii"))
        if size == 2 and generated:
            witnesses.append(witness)
    raw = struct.pack("<3Q", FUNCTION + 8, FUNCTION + 16, FUNCTION + 24)
    for delta in (1, 7, 8, len(raw) - 1):
        assert probe.resolve(raw, None, b"absolute_table_data", True, TABLE + delta) == (DATA_SYMBOL, delta, False)
        assert not probe.scans and not probe.classifications
        totals.update(replays=1, data_resolutions=1, interior_data_references=1)
        digest.update(repr(delta).encode("ascii"))
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
                  components=["icp-jump-validation.json", "icp-jump-registry.json"],
                  fixtures=["native constructor flag initialization with live registers supplied",
                            "native reference resolution, classification, and registration with supplied source relocs",
                            "mapped data vectors and private symbol and allocation services"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
