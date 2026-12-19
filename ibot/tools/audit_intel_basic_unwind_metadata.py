"""Verify the original plain and GS-only unwind writers in split and unsplit layouts."""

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

from .audit_intel_fh3_image_metadata import RANGES as CACHE_RANGES
from .audit_intel_fh3_lift import DROP, RANGES as LIFT_RANGES, vtable_entries
from .audit_intel_fh4_catch_copy import DESTINATION, RELOCATION_HEADER, RELOCATIONS
from .audit_intel_fh4_catch_emission import PLACEMENT_TREE, POINTERS, STAGED, SYMBOLS
from .audit_intel_fh4_header import FUNCTION, IMAGE, IMAGE_SIZE, LANG_DATA, OUT, SOURCE, SP
from .audit_intel_fh4_image_metadata import (
    COLD_CAPACITY, COLD_DESTINATION, FUNCTION_LAYOUT, LAYOUT_TREE, OUTPUT_CAPACITY, OUTPUT_MAPPING, OUTPUT_VECTOR, FH4ImageProbe,
)
from .audit_intel_fh4_lift import GS_DATA, HEAP, RETURN
from .audit_intel_fh4_type_data import CACHE, CACHE_TREE, PERSONALITY, RAW_UNWIND, RESULT
from .audit_intel_fh4_writer_binding import BC, OWNER, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


GS_READER, GS_CONTROL, GS_OBJECT = 0x1EC5158, 0x1EC5528, 0x1EC55B8
PLAIN_WRITER, GS_WRITER = 0x1EC7478, 0x1EC76B8
LIFT_GS, PREPARE_GS, EMIT_GS, EMIT_PLAIN = 0xEC450, 0x11F180, 0x11F2F0, 0x11EF20
RANGES = {
    "lift_gs_language_words": (LIFT_GS, 0xEC509),
    "drop_empty_gs_record": (0xA83B0, 0xA83EB),
    "free_gs_control_block": (0xEC5A0, 0xEC5DB),
    "prepare_gs_handler_symbol": (PREPARE_GS, 0x11F283),
    "emit_gs_only_unwind": (EMIT_GS, 0x11F56F),
    "emit_unwind_without_handler": (EMIT_PLAIN, 0x11F016),
    "destroy_language_data": LIFT_RANGES["destroy_owned_fh3_object"],
    **{name: LIFT_RANGES[name] for name in ("shared_release", "delete_control_via_vtable")},
    **{name: span for name, span in CACHE_RANGES.items() if name in (
        "prepare_cached_handler_address", "read_cached_handler_symbol", "return_cached_handler_symbol",
    )},
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    tables = (
        (GS_READER, b".?AVGSHandlerCheck@EH@@", 0, (0xEBE20, LIFT_GS)),
        (GS_CONTROL, b".?AV?$_Ref_count_obj2@UGSLSD@EH@@@std@@", 0, (0xEB2A0, 0xA0880, 0xEC5A0)),
        (GS_OBJECT, b".?AUGSLSD@EH@@", 0, (0xA83B0,)),
        (PLAIN_WRITER, b".?AVNOEHWriter@EH@@", 32, (EMIT_PLAIN,)),
        (GS_WRITER, b".?AVGSWriter@EH@@", 24, (PREPARE_GS, EMIT_GS)),
    )
    for address, name, offset, methods in tables:
        locator, = struct.unpack("<Q", read_rva(image, address - 8, 8))
        descriptor, = struct.unpack("<I", read_rva(image, locator - image.OPTIONAL_HEADER.ImageBase + 12, 4))
        assert image.get_string_at_rva(descriptor + 16) == name
        assert vtable_entries(image, address + offset, len(methods)) == methods
    assert rip_target(code[0xEC48A], 1) == GS_CONTROL and rip_target(code[0xEC4A3], 1) == GS_OBJECT
    for site, operands in (
        (0x11EFD0, "0x34330"), (0x11EFF1, "0x11edc0"), (0x11F011, "0x203ad0"), (0x11F235, "0x11b6d0"),
        (0x11F404, "0x11edc0"), (0x11F4B6, "0x11d7e0"), (0x11F4E2, "0x11ea80"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class BasicUnwindProbe(FH4ImageProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, count in ((GS_CONTROL, 3), (GS_OBJECT, 1)):
            map_ranges(self.machine, image, ((table, table + count * 8),), UC_PROT_READ, reuse_pages=True)
            self.put(table, f"{count}Q", *vtable_entries(image, table, count))

    def emit(self, *, gs, registered, split, mode, slots, placement, plain_header=None):
        base, hot_start, origin = placement
        hot_end = hot_start + 0x60
        cold_start, cold_end = (hot_start + 0xA20, hot_start + 0xAA0) if split else (0, 0)
        personality = hot_start + 0x100
        self.machine.mem_write(IMAGE, bytes(IMAGE_SIZE))
        self.put(LANG_DATA, "3I", *GS_DATA)
        self.put(SOURCE + 0x18, "Q", LANG_DATA)
        self.cursor, self.allocations, self.released = HEAP, {}, 0
        if gs:
            self.put(SP, "Q", RETURN)
            assert not self.run(LIFT_GS, RETURN, 0, OUT, 4, IMAGE)
            obj, control = self.read(OUT, "2Q")
            assert (obj, control) == (HEAP + 16, HEAP)
            assert self.read(control, "3QI") == (GS_CONTROL, 0x100000001, GS_OBJECT, 4)
            assert self.read(obj + 0x18, "3IB") == (*GS_DATA, 1)
        else:
            obj, control = LANG_DATA + 0x80, 0
            self.put(OUT, "2Q", obj, control)
        raw = bytes((9 if gs else 1, slots * 2, slots, 0x35 if slots else 0))
        raw += bytes(range(2 * ((slots + 1) & -2)))
        if plain_header is not None:
            assert not gs and plain_header[2] == slots and len(plain_header) == len(raw)
            raw = plain_header
        if gs:
            raw += struct.pack("<4I", PERSONALITY, *GS_DATA)
        self.machine.mem_write(IMAGE + RAW_UNWIND, raw + b"\xa5" * 16)
        self.put(obj + 0x10, "Q", IMAGE + RAW_UNWIND)

        self.seed_associations(set(), FUNCTION, set())
        self.put(WRITER, "Q", GS_WRITER if gs else PLAIN_WRITER)
        self.put(WRITER + 0x28, "Q", RELOCATION_HEADER)
        self.put(WRITER + 0x38, "QB", base, mode)
        self.put(WRITER + 8, "3Q", POINTERS, POINTERS, STAGED)
        function_symbols = ((IMAGE + PERSONALITY, 0),) if gs and registered else ()
        entries = put_address_tree(self, PLACEMENT_TREE, function_symbols, stride=0x480)
        self.put(BC + 0xB0, "Q", PLACEMENT_TREE)
        if gs:
            symbol, handle = SYMBOLS, SYMBOLS + 0x80
            self.put(symbol + 0x18, "Q", base + personality)
            if registered:
                self.put(entries[IMAGE + PERSONALITY] + 0x30, "QI", handle, 1)
                self.put(handle, "Q", symbol)
            put_address_tree(self, CACHE_TREE, ((IMAGE + PERSONALITY, symbol),))
            self.put(CACHE, "2Q", CACHE_TREE, 1)
            self.put(SP, "Q", RETURN)
            assert not self.run(PREPARE_GS, RETURN, WRITER, RESULT, OWNER, OUT)
            assert self.read(RESULT, "3Q") == (0, 0, 0)
            assert self.read(obj + 0x28, "Q") == (0 if registered else symbol,)

        self.put(FUNCTION_LAYOUT + 0x38, "4I", hot_start, hot_end, cold_start, cold_end)
        put_address_tree(self, LAYOUT_TREE, ((FUNCTION, 0),))
        self.put(RELOCATION_HEADER + 0x38, "6Q", RELOCATIONS, RELOCATIONS, RELOCATIONS + 0x200, LAYOUT_TREE, 1, FUNCTION_LAYOUT)
        self.put(OUTPUT_VECTOR, "3Q", DESTINATION, DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        cold_buffer = (COLD_DESTINATION, COLD_DESTINATION, COLD_DESTINATION + COLD_CAPACITY) if split else (0, 0, 0)
        self.put(OUTPUT_MAPPING, "3Q", *cold_buffer)
        self.machine.mem_write(DESTINATION, b"\xcc" * OUTPUT_CAPACITY)
        self.machine.mem_write(COLD_DESTINATION, b"\xcc" * COLD_CAPACITY)
        self.put(SP, "Q", RETURN)
        self.put(SP + 0x28, "2Q", OUTPUT_VECTOR, OUTPUT_MAPPING)
        source = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP)
        for reg, value in ((x86.UC_X86_REG_RCX, WRITER), (x86.UC_X86_REG_RDX, origin),
                           (x86.UC_X86_REG_R8, OWNER), (x86.UC_X86_REG_R9, OUT)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(EMIT_GS if gs else EMIT_PLAIN, RETURN, count=100_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN

        cold = struct.pack("<4I", cold_start, cold_end, origin + 12, 0x21 | raw[3] << 24) if split else b""
        hot_origin = origin + len(cold)
        expected = struct.pack("<3I", hot_start, hot_end, hot_origin + 12)
        if gs:
            expected += raw[:-16] + struct.pack("<4I", personality, *GS_DATA)
        else:
            expected += raw
        references = tuple(origin + field for field in (0, 4, 8)) if split else ()
        references += tuple(hot_origin + field for field in (0, 4, 8))
        if gs:
            references += (hot_origin + len(expected) - 16,)
        if not mode:
            references = ()

        start, last, cap = self.read(OUTPUT_VECTOR, "3Q")
        assert (start, last, cap) == (DESTINATION, DESTINATION + len(expected), DESTINATION + OUTPUT_CAPACITY)
        assert bytes(self.machine.mem_read(start, len(expected) + 1)) == expected + b"\xcc"
        assert bytes(self.machine.mem_read(COLD_DESTINATION, len(cold) + 1)) == cold + b"\xcc"
        first, last_ref, _ = self.read(RELOCATION_HEADER + 0x38, "3Q")
        assert self.read(first, f"{(last_ref - first) // 4}I") == references
        assert self.read(WRITER + 8, "2Q") == (POINTERS, POINTERS)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source
        if gs:
            assert self.allocations == {control: 0x40} and self.read(control + 8, "2I") == (1, 1)
            self.put(SP, "Q", RETURN)
            assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert not self.allocations
        return expected.hex(), cold.hex(), references


def compare(image):
    probe, totals, witnesses, digest = BasicUnwindProbe(image), Counter(), [], hashlib.sha256()
    placements = ((0x180010000, 0x201, 0x1940), (0x7FFAABCD0010, 0x1010, 0x4800))
    for (gs, registered), split, mode, slots, placement in product(
        ((False, False), (True, False), (True, True)), (False, True), (False, True), (0, 1, 3, 4, 9), placements,
    ):
        hot, cold, refs = probe.emit(gs=gs, registered=registered, split=split, mode=mode, slots=slots, placement=placement)
        result = dict(gs=gs, registered_handler=registered, split=split, writer_mode=mode, slots=slots, placement=placement,
                      hot=hot, cold=cold, reference_rvas=refs)
        totals.update(replays=1, plain=int(not gs), gs_cases=int(gs), bytes=(len(hot) + len(cold)) // 2,
                      reference_rvas=len(refs), chained_records=int(split))
        digest.update(repr(result).encode("ascii"))
        if slots == 3 and mode and placement == placements[0]:
            witnesses.append(result)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-image-metadata.json", "fh3-image-metadata.json"],
                  fixtures=["supplied plain and GS source unwind bytes and hot and cold symbol placements",
                            "native GS language-data lifetimes and cached or registered handler symbols"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
