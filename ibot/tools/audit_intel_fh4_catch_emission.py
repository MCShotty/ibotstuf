"""Verify the native FH4 catch serializer and its placed-symbol substitutions."""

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

from .audit_intel_fh4_header import FUNCTION, IMAGE, OUT, SP, STACK, compress
from .audit_intel_fh4_lift import Catch, HANDLERS, encode_catch
from .audit_intel_fh4_type_data import TYPES, FH4TypeProbe
from .audit_intel_fh4_writer_binding import BC, HANDLER, VTABLE, WORK, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


EMIT, CATCH_LOOP, CATCH_DONE = 0x124700, 0x125676, 0x1254F0
UPDATE_RVA, TRACK_FIELD = 0x11D7E0, 0x11E230
RANGES = {
    "write_fh4_catch_records": (0x125650, 0x125D72),
    "resolve_fh4_output_rva": (UPDATE_RVA, 0x11D995),
    "track_writable_rva_field": (TRACK_FIELD, 0x11E427),
}
PLACEMENT_TREE, SYMBOLS, POINTERS, STAGED = (WORK + offset for offset in (0xB000, 0xD000, 0xD800, 0xE000))
FRAME = STACK + 0x1000
CATCH_SIZE, STAGED_SIZE = 0x50, 0x34


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    address, = struct.unpack("<Q", read_rva(image, VTABLE + 32, 8))
    assert address - image.OPTIONAL_HEADER.ImageBase == EMIT
    for site, operands in (
        (0x12568C, "r9b, 8"), (0x1256A4, "byte ptr [r14], r9b"),
        (0x125C49, "dword ptr [rbx + 0x30], edx"), (0x125C69, "0x125c82"),
        (0x125C76, hex(UPDATE_RVA)), (0x125C95, hex(UPDATE_RVA)),
        (0x125D50, hex(UPDATE_RVA)), (0x125D68, hex(UPDATE_RVA)),
        (0x11D869, "rbx, qword ptr [rax]"), (0x11D92C, "eax, dword ptr [rdi + 0x38]"),
        (0x11D937, hex(TRACK_FIELD)), (0x11E252, "0x11e416"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def catch_bytes(record, type_rva, handler, continuations):
    result = bytearray([record.flags | (8 if continuations else 0)])
    offsets = []
    if record.flags & 1:
        result.extend(compress(record.adjective))
    if record.flags & 2:
        offsets.append(len(result))
        result.extend(struct.pack("<I", type_rva))
    if record.flags & 4:
        result.extend(compress(record.stack_slot))
    for rva in (handler, *continuations):
        offsets.append(len(result))
        result.extend(struct.pack("<I", rva))
    return bytes(result), tuple(offsets)


class FH4CatchEmissionProbe(FH4TypeProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (CATCH_DONE, CATCH_DONE + 4)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def placed_catches(self, data, catches, *, gs, mode, covered, exact_handler, layout):
        clones, _ = self.prepare_types(data, catches, gs=gs, mode=mode, covered=covered, slots=0)
        rows, expected = self.place_symbols(catches, clones, mode=mode, covered=covered, exact_handler=exact_handler, layout=layout)
        before = [bytes(self.machine.mem_read(row, CATCH_SIZE)) for row in rows]
        return self.pack_catches(catches, rows, expected, before, mode)

    def place_symbols(self, catches, clones, *, mode, covered, exact_handler, layout, extra_functions=()):
        obj, _ = self.read(OUT, "2Q")
        try_record, = self.vector(obj + 0x58, 40, set())
        rows = self.vector(try_record + 0x10, CATCH_SIZE, set())
        assert len(rows) == len(catches)

        base, handler_rva, continuation_rvas = layout
        placements = dict(zip((7, 32), continuation_rvas, strict=True))
        self.put(WRITER + 0x38, "Q", base)
        self.put(WRITER + 8, "3Q", POINTERS, POINTERS, STAGED)
        placements_by_source = {rva: 0x800 + rva for rva in covered}
        if exact_handler:
            placements_by_source[HANDLER] = handler_rva
        placements_by_source.update(extra_functions)
        function_symbols = {rva: (SYMBOLS + i * 0x40, SYMBOLS + 0x400 + i * 8)
                            for i, rva in enumerate(placements_by_source)}
        tree = put_address_tree(self, PLACEMENT_TREE, ((IMAGE + rva, 0) for rva in placements_by_source), stride=0x480)
        self.put(BC + 0xB0, "Q", PLACEMENT_TREE)
        for rva, (symbol, handle) in function_symbols.items():
            self.put(tree[IMAGE + rva] + 0x30, "QI", handle, 1)
            self.put(handle, "Q", symbol)
            self.put(symbol + 0x18, "Q", base + placements_by_source[rva])

        direct_handler = SYMBOLS + 0x300
        direct_rva = handler_rva + (7 if exact_handler else 0)
        self.put(direct_handler + 0x18, "Q", base + direct_rva)
        type_placement = {rva: 64 + 0x100 * i for i, (rva, _) in enumerate(clones)}
        expected = []
        for row, catch in zip(rows, catches, strict=True):
            self.put(row + 0x30, "Q", direct_handler)
            type_symbol, _, *labels = self.read(row + 0x28, "5Q")
            type_rva = catch.type_rva
            if not mode and type_rva:
                if type_rva in covered:
                    type_rva += 0x800
                    assert not type_symbol
                else:
                    type_rva = type_placement[type_rva]
                    self.put(type_symbol + 0x18, "Q", base + type_rva)
            origin = FUNCTION if catch.flags & 8 else 0
            targets = tuple(placements[rva - origin] for rva in catch.continuations)
            for label, target in zip(labels[:len(targets)], targets, strict=True):
                self.put(label + 0x18, "Q", base + target)
            expected.append(catch_bytes(catch, type_rva, handler_rva, targets))
        return rows, expected

    def pack_catches(self, catches, rows, expected, before, mode):
        source = compress(len(catches)) + b"".join(map(encode_catch, catches))
        self.machine.mem_write(STAGED, b"\xa5" * (len(rows) * STAGED_SIZE + 1))
        self.put(FRAME + 0x278, "Q4xI", WRITER, 13)
        for register, value in (
            (x86.UC_X86_REG_RSP, SP - 8), (x86.UC_X86_REG_RBP, FRAME), (x86.UC_X86_REG_RBX, STAGED),
            (x86.UC_X86_REG_R14, rows.start), (x86.UC_X86_REG_R13, rows.stop),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(CATCH_LOOP, CATCH_DONE, count=16_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == CATCH_DONE
        assert self.machine.reg_read(x86.UC_X86_REG_RBX) == STAGED + len(rows) * STAGED_SIZE
        assert self.read(FRAME + 0x284, "I") == (13 + sum(len(data) for data, _ in expected),)
        assert bytes(self.machine.mem_read(IMAGE + HANDLERS, len(source))) == source

        actual, tracked = [], []
        for i, (row, raw, (packed, offsets)) in enumerate(zip(rows, before, expected, strict=True)):
            pointer = STAGED + i * STAGED_SIZE
            assert bytes(self.machine.mem_read(row, CATCH_SIZE)) == packed[:1] + raw[1:]
            assert self.read(pointer + 0x30, "I") == (len(packed),)
            assert self.read(pointer + 0x1C, "I") == (len(offsets),)
            assert self.read(pointer + 0x20, f"{len(offsets)}I") == offsets
            assert bytes(self.machine.mem_read(pointer, 0x1C)) == packed.ljust(0x1C, b"\xa5")
            actual.append(dict(source_header=raw[0], encoded=packed.hex(), fields=offsets))
            if mode:
                tracked.extend(pointer + offset for offset in offsets[int(bool(catches[i].type_rva)):])
        first, last, capacity = self.read(WRITER + 8, "3Q")
        assert (first, last, capacity) == (POINTERS, POINTERS + 8 * len(tracked), STAGED)
        assert self.read(first, f"{len(tracked)}Q") == tuple(tracked)
        assert self.read(STAGED + len(rows) * STAGED_SIZE, "B") == (0xA5,)
        return actual, tuple(offset - STAGED for offset in tracked)


def compare(image):
    probe, totals, witnesses, digest = FH4CatchEmissionProbe(image), Counter(), [], hashlib.sha256()
    data = {rva: struct.pack("<2Q", IMAGE + 0x1500, 0x1234) + b".fixture_type\0" for rva in TYPES}
    values = (0, 0x80, 0x4000, 0x200000, 0x10000000)
    layouts = ((0x180010000, 27, (4, 4)), (0x7FFAABCD0010, 0x301, (0x11, 0x491)))
    for gs, mode, covered, exact_handler, layout, value in product(
        (False, True), (False, True), ((), TYPES[:1]), (False, True), layouts, values,
    ):
        catches = (
            Catch(0x22, HANDLER, type_rva=TYPES[0], continuations=(7, 32)),
            Catch(0, HANDLER),
            Catch(0x1F, HANDLER, value, TYPES[1], value, (FUNCTION + 32,)),
            Catch(7, HANDLER, value, TYPES[0], value),
            Catch(0x15, HANDLER, value, stack_slot=value, continuations=(7,)),
            Catch(0x23, HANDLER, value, TYPES[1], continuations=(32, 7)),
        )
        rows, tracked = probe.placed_catches(data, catches, gs=gs, mode=mode, covered=covered,
                                            exact_handler=exact_handler, layout=layout)
        totals.update(replays=1, catches=len(rows), encoded_bytes=sum(len(row["encoded"]) // 2 for row in rows),
                      rva_fields=sum(len(row["fields"]) for row in rows), tracked_fields=len(tracked),
                      normalized_headers=3)
        witness = dict(gs=gs, writer_mode=mode, covered=covered, exact_handler=exact_handler, layout=layout,
                       optional_value=value, records=rows, tracked_fields=tracked)
        digest.update(repr(witness).encode("ascii"))
        if not gs and exact_handler and not covered and layout == layouts[0] and value in (values[0], values[-1]):
            witnesses.append(witness)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-type-data.json"],
                  fixtures=["native lifted and bound catches with prepared type records",
                            "supplied symbol placements and exact function entries",
                            "native catch staging rows and writer reference-field collection"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
