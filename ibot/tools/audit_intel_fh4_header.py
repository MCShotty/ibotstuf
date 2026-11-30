"""Verify the Intel CXXFH4 metadata header and map admission routines."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


VALIDATE, VALIDATED = 0xE8230, 0xE8517
EXPAND, EXPANDED = 0xE8A90, 0xE8C6A
LENGTHS, SHIFTS, VTABLE = 0x1EC56B0, 0x1EC56C0, 0x1EC4FD8
RANGES = {
    "validate_fh4_header_and_map_extents": (VALIDATE, VALIDATED),
    "fh4_validation_assertion_entries": (0xE8800, 0xE897C),
    "expand_fh4_header": (EXPAND, EXPANDED),
}
FAILURES = {
    0xE8800: "funcInfo.header.reserved == 0",
    0xE8822: "!(funcInfo.header.TryBlockMap && funcInfo.dispTryBlockMap == 0)",
    0xE8844: "!(funcInfo.header.UnwindMap && funcInfo.dispUnwindMap == 0)",
    0xE8866: "funcInfo.dispIPtoStateMap != 0",
    0xE8888: "funcInfo.dispIPtoStateMap < image_size",
    0xE88AA: "funcInfo.dispTryBlockMap < image_size",
    0xE88CC: "funcInfo.dispUnwindMap < image_size",
    0xE88EE: "funcInfo.dispIPtoStateMap + (numIptoStateEntries * sizeof(FH4::IPtoStateMapEntry4)) < image_size",
    0xE8910: "funcInfo.dispTryBlockMap + (numTryBlockMapEntries * sizeof(FH4::TryBlockMapEntry4)) < image_size",
    0xE84EF: "funcInfo.dispUnwindMap + (numUnwindMapEntries * sizeof(FH4::UnwindMapEntry4)) < image_size",
    0xE8932: "dispToSegMap > 0 && dispToSegMap < imageSize",
    0xE8957: "(dispToSegMap + (numSegEntries * 8)) < imageSize",
}
IMAGE, SCRATCH, STACK = 0x5000000, 0x5100000, 0x5200000
FN_INFO, UNWIND, TRY_MAP, IP_MAP, SEP_MAP, OTHER_IP = (0x500, 0x1000, 0x1800, 0x2000, 0x3000, 0x4000)
IMAGE_SIZE = 0x5000
OUT, CONTEXT, SOURCE, LANG_DATA = (SCRATCH + offset for offset in (0, 0x100, 0x200, 0x300))
SP = STACK + 0x2808
FUNCTION = 0x250


class Header(NamedTuple):
    flags: int = 0
    bbt: int = 0
    frame: int = 0
    unwind: int = UNWIND
    tries: int = TRY_MAP
    ip: int = IP_MAP
    parts: tuple[tuple[int, int], ...] = ()
    function: int = FUNCTION
    size: int = IMAGE_SIZE
    counts: tuple[int, int, int] = (3, 4, 5)


def compress(value):
    for width in range(1, 5):
        if value < 1 << (7 * width):
            return ((value << width) | ((1 << (width - 1)) - 1)).to_bytes(width, "little")
    return b"\x0f" + struct.pack("<I", value)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    locator, validate, expand = struct.unpack("<3Q", read_rva(image, VTABLE - 8, 24))
    type_descriptor, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
    assert image.get_string_at_rva(type_descriptor + 16) == b".?AVCXXFH4@EH@@"
    assert (validate - base, expand - base) == (VALIDATE, EXPAND)
    for site, string in FAILURES.items():
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == string.encode("ascii")
    for site, target in ((0xE829D, LENGTHS), (0xE833A, SHIFTS), (0xE8B08, LENGTHS), (0xE8B14, SHIFTS)):
        assert rip_target(instructions[site], 1) == target
    widths = tuple(-value for value in struct.unpack("<16b", read_rva(image, LENGTHS, 16)))
    shifts = tuple(read_rva(image, SHIFTS, 16))
    assert widths == (1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5)
    assert shifts == tuple(32 - 7 * width if width < 5 else 0 for width in widths)
    return dict(ranges=ranges, vtable=VTABLE, integer_widths=widths, integer_shifts=shifts, failure_assertions=FAILURES)


class FH4HeaderProbe:
    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(self.machine, image, (*RANGES.values(), (VALIDATED, VALIDATED + 1), (EXPANDED, EXPANDED + 1)),
                   UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((LENGTHS, SHIFTS + 16),), UC_PROT_READ)
        for base, size in ((IMAGE, IMAGE_SIZE), (SCRATCH, 0x1000), (STACK, 0x4000)):
            self.machine.mem_map(base, size, UC_PROT_READ | UC_PROT_WRITE)
        for failure in FAILURES:
            self.machine.hook_add(UC_HOOK_CODE, self.stop_failure, begin=failure, end=failure)

    def stop_failure(self, vm, address, _size, _data):
        self.failure = address
        vm.emu_stop()

    def put(self, location, form, *values):
        self.machine.mem_write(location, struct.pack("<" + form, *values))

    def read_word(self, location):
        return struct.unpack("<I", self.machine.mem_read(location, 4))[0]

    def prepare(self, case):
        self.machine.mem_write(IMAGE, bytes(IMAGE_SIZE))
        header = bytearray([case.flags])
        if case.flags & 4:
            header.extend(compress(case.bbt))
        if case.flags & 8:
            header.extend(struct.pack("<I", case.unwind))
        if case.flags & 16:
            header.extend(struct.pack("<I", case.tries))
        header.extend(struct.pack("<I", case.ip))
        if case.flags & 1:
            header.extend(compress(case.frame))
        self.machine.mem_write(IMAGE + FN_INFO, bytes(header))
        for rva, rows in zip((IP_MAP, TRY_MAP, UNWIND), case.counts, strict=True):
            self.machine.mem_write(IMAGE + rva, compress(rows))
        self.machine.mem_write(IMAGE + OTHER_IP, compress(9))
        split = compress(len(case.parts)) + b"".join(struct.pack("<2I", *row) for row in case.parts)
        self.machine.mem_write(IMAGE + SEP_MAP, split)
        self.put(CONTEXT + 0x88, "Q", IMAGE)
        self.put(CONTEXT + 0xA0, "Q", case.size)
        self.put(SOURCE, "Q16xQ", IMAGE + case.function, LANG_DATA)
        self.put(LANG_DATA, "I", FN_INFO)

    def run(self, entry, stop, *args, instruction_limit=12000):
        self.put(SP + 0x28, "Q", SOURCE)
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP)
        for register, value in zip((x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9), args, strict=True):
            self.machine.reg_write(register, value)
        self.failure = 0
        self.machine.emu_start(entry, stop, count=instruction_limit)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == (self.failure or stop)
        return self.failure

    def validate(self, case):
        self.prepare(case)
        return self.run(VALIDATE, VALIDATED, OUT, CONTEXT, SOURCE, case.function)

    def expand(self, case):
        assert self.run(EXPAND, EXPANDED, OUT, CONTEXT, case.function, IMAGE) == 0
        frame = self.machine.reg_read(x86.UC_X86_REG_RBP)
        regs = tuple(self.machine.reg_read(reg) & 0xFFFFFFFF for reg in (
            x86.UC_X86_REG_R14, x86.UC_X86_REG_RDI, x86.UC_X86_REG_R12, x86.UC_X86_REG_RSI,
        ))
        return (*regs, self.read_word(frame + 0x178), self.read_word(frame + 0x190))


def compare(image):
    probe = FH4HeaderProbe(image)
    values = (0, 127, 128, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000, 0xFFFFFFF, 0x10000000, 0xFFFFFFFF)
    totals, errors, digest = Counter(), {}, hashlib.sha256()
    for optional, modes, (value, frame) in product(range(0, 32, 4), (0, 0x60), zip(values, reversed(values), strict=True)):
        for frame_flag in (0, 1):
            flags = optional | modes | frame_flag
            case = Header(flags, bbt=value, frame=frame)
            assert probe.validate(case) == 0
            expected = (flags, UNWIND if flags & 8 else 0, TRY_MAP if flags & 16 else 0, IP_MAP,
                        case.bbt if flags & 4 else 0, case.frame if flags & 1 else 0)
            observed = probe.expand(case)
            assert observed == expected, (case, observed)
            totals.update(ordinary_headers=1, bbt_fields=bool(flags & 4), frame_fields=bool(flags & 1))
            digest.update(repr((case, observed)).encode("ascii"))

    for parts, function, wanted in (
        (((FUNCTION, IP_MAP),), FUNCTION, IP_MAP),
        (((0x130, IP_MAP), (FUNCTION, OTHER_IP)), FUNCTION, OTHER_IP),
        (((0x130, IP_MAP), (0x140, IP_MAP), (FUNCTION, OTHER_IP)), FUNCTION, OTHER_IP),
        (((FUNCTION, OTHER_IP), (FUNCTION, IP_MAP), (0x840, IP_MAP)), FUNCTION, OTHER_IP),
        (tuple((i, IP_MAP) for i in range(128)), 127, IP_MAP),
    ):
        for flags in (2, 3, 0x1E, 0x7F):
            case = Header(flags, 0x6700, 0x123456, ip=SEP_MAP, parts=parts, function=function)
            assert probe.validate(case) == 0
            expected = (flags, UNWIND if flags & 8 else 0, TRY_MAP if flags & 16 else 0, wanted,
                        case.bbt if flags & 4 else 0, case.frame if flags & 1 else 0)
            assert probe.expand(case) == expected
            totals.update(split_headers=1, split_rows=len(parts))
            digest.update(repr((case, expected)).encode("ascii"))

    bad_headers = (
        (Header(0x80), 0xE8800), (Header(16, tries=0), 0xE8822), (Header(8, unwind=0), 0xE8844),
        (Header(ip=0), 0xE8866), (Header(ip=0xFFFFFFFF), 0xE8888), (Header(ip=IMAGE_SIZE), 0xE8888),
        (Header(16, tries=IMAGE_SIZE), 0xE88AA), (Header(8, unwind=IMAGE_SIZE), 0xE88CC),
        (Header(size=IP_MAP + 3 * 8), 0xE88EE),
        (Header(16, size=TRY_MAP + 130 * 16, counts=(3, 130, 5)), 0xE8910),
        (Header(8, size=UNWIND + 258 * 16, counts=(3, 4, 258)), 0xE84EF),
        (Header(2, ip=0), 0xE8932), (Header(2, ip=IMAGE_SIZE), 0xE8932),
        (Header(2, size=SEP_MAP + 8, ip=SEP_MAP, parts=((FUNCTION, IP_MAP),)), 0xE8957),
        (Header(2, ip=SEP_MAP), 0xE8866), (Header(2, ip=SEP_MAP, parts=((0x123, IP_MAP),)), 0xE8866),
    )
    for case, wanted in bad_headers:
        actual = probe.validate(case)
        assert actual == wanted, (case, hex(actual), hex(wanted))
        errors[hex(actual)] = errors.get(hex(actual), 0) + 1
        digest.update(repr((case, actual)).encode("ascii"))
    assert set(errors) == {hex(address) for address in FAILURES}
    return dict(totals=dict(totals), failures=errors, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image),
                  fixtures=["private loaded image with raw FH4 headers, separated map rows, and count prefixes",
                            "native validator and expander stop before record lifting or assertion dispatch"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
