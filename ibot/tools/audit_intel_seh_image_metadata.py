"""Replay native SEH scope reconstruction and image metadata emission."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.seh_scopes import PlacedBlock, Scope, place_seh_scopes
from .audit_intel_fh3_image_metadata import RANGES as FH3_RANGES
from .audit_intel_fh3_lift import DROP, vtable_entries
from .audit_intel_fh4_catch_copy import DESTINATION, RELOCATION_HEADER, RELOCATIONS
from .audit_intel_fh4_catch_emission import PLACEMENT_TREE, SYMBOLS, POINTERS as FIELD_POINTERS, RANGES as FIELD_RANGES, STAGED
from .audit_intel_fh4_header import FUNCTION, IMAGE, IMAGE_SIZE, OUT, SP, STACK
from .audit_intel_fh4_image_metadata import (
    COLD_CAPACITY, COLD_DESTINATION, FUNCTION_LAYOUT, LAYOUT_TREE, OUTPUT_CAPACITY, OUTPUT_MAPPING, OUTPUT_VECTOR,
    RANGES as WRITER_RANGES,
)
from .audit_intel_fh4_lift import GS_DATA, RETURN
from .audit_intel_fh4_type_data import CACHE, CACHE_TREE, COPY, CREATE_SYMBOL, PERSONALITY, RAW_UNWIND, RESULT, ZERO
from .audit_intel_fh4_writer_binding import BC, FUNCTION_TREE, OWNER, POINTERS, WORK, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_seh_lift import SEH_WRITER
from .audit_intel_seh_scope_membership import SEHScopeProbe
from .audit_intel_x86_shortening import map_ranges


PREPARE, EMIT, SORT, PROBE_STACK = 0x120AB0, 0x120D60, 0x122370, 0x5509F0
RANGES = {
    "prepare_seh_filter_and_personality_symbols": (PREPARE, 0x120CAB),
    "emit_native_seh_image_metadata": (EMIT, 0x121BC6),
    "sort_small_scope_spans": (SORT, 0x1224E0),
    "append_selected_block": (0xA0CC0, 0xA0E57),
    **{name: span for name, span in FH3_RANGES.items() if name in (
        "prepare_cached_handler_address", "read_cached_handler_symbol", "return_cached_handler_symbol",
    )},
}
RUNTIME = tuple(WRITER_RANGES[name] for name in (
    "resize_output_bytes", "copy_range_and_export_reference_offsets", "emit_fh4_runtime_function_rows", "check_source_function_rva",
))
END_SYMBOLS = WORK + 0xA000
LOCAL_FILTER, EXACT_FILTER = 0x2910, 0x1A20
OFFSETS = (0, 7, 12, 25, 32, 40, 48, 55, 63)
SCOPES = ((0, 31, 1, 48), (0, 31, 1, 48), (32, 55, LOCAL_FILTER, 63), (55, 60, EXACT_FILTER, 0))


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_entries(image, SEH_WRITER + 24, 2) == (PREPARE, EMIT)
    assert image.get_string_at_rva(rip_target(code[0x1211BD], 1)) == b"SEHTRYEND"
    for site, operands in (
        (0x120C33, "0x11b6d0"), (0x121187, "dword ptr [r8 + 0xa4], r9d"), (0x12120D, "qword ptr [r12 + 0x18], rdx"),
        (0x121494, hex(SORT)), (0x1215E5, "dword ptr [rax - 8], r9d"), (0x121A41, "dword ptr [rax], 1"),
        (0x1219FA, "dword ptr [rax], 0"), (0x121AAC, "0x11ea80"), (0x121AFB, "0x203ad0"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class SEHImageProbe(SEHScopeProbe):
    def __init__(self, image):
        super().__init__(image)
        self.image = image
        map_ranges(self.machine, image, (*RANGES.values(), *FIELD_RANGES.values(), *RUNTIME), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(CACHE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((ZERO, self.zero), (COPY, self.copy), (CREATE_SYMBOL, self.make_scope_end), (PROBE_STACK, self.probe_stack)):
            page = address & -0x1000
            if not any(lo <= page <= hi for lo, hi, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def zero(self, vm, _address, _size, _data):
        dest, fill, count = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        buffers = ((DESTINATION, OUTPUT_CAPACITY), (COLD_DESTINATION, COLD_CAPACITY))
        assert fill == 0 and any(start <= dest <= dest + count <= start + bound
                                 for start, bound in (*buffers, *self.allocations.items()))
        vm.mem_write(dest, bytes(count))
        vm.reg_write(x86.UC_X86_REG_RAX, dest)

    def make_scope_end(self, vm, _address, _size, _data):
        name, = self.read(vm.reg_read(x86.UC_X86_REG_RDX), "Q")
        assert self.image.get_string_at_rva(name) == b"SEHTRYEND"
        symbol = END_SYMBOLS + 0x40 * len(self.ends)
        self.ends.append(symbol)
        vm.reg_write(x86.UC_X86_REG_RAX, symbol)

    def probe_stack(self, vm, _address, _size, _data):
        extent = vm.reg_read(x86.UC_X86_REG_RAX)
        top = vm.reg_read(x86.UC_X86_REG_RSP)
        assert extent == 0x1178 and STACK <= top - extent < top < STACK + 0x4000

    def emit_scopes(self, scopes, order, *, gs, mode, slots, split, placement, bounds=None, header=None,
                    symbol_rvas=None):
        offsets = OFFSETS if bounds is None else tuple(sorted(bounds))
        capacity = max(16, 1 << len(offsets).bit_length())
        _, (by_block, _), _ = self.assign(scopes, offsets, offsets, offsets[::-1], gs=gs, capacity=capacity, retain=True)
        obj, control = self.read(OUT, "2Q")
        rows = self.vector(obj + 0x28, 48, set())
        original_scopes = tuple(self.read(row, "4I") for row in rows)
        base, hot_start, origin = placement
        cold_start = hot_start + 0xC00
        cold_count = 4 if split else 0
        hot_order, cold_order = order[:len(order) - cold_count], order[len(order) - cold_count:]
        regions = ((hot_start, hot_order), (cold_start, cold_order))
        if bounds is None:
            positions = {offset: start + index * 8 for start, part in regions for index, offset in enumerate(part)}
            ends = {offset: start + 4 for offset, start in positions.items()}
            hot_end = hot_start + 8 * len(hot_order)
        else:
            assert not split and set(bounds) == set(order)
            positions = {offset: pair[0] for offset, pair in bounds.items()}
            ends = {offset: pair[1] for offset, pair in bounds.items()}
            assert hot_start == positions[order[0]]
            hot_end = ends[order[-1]]
        order_ids = {offset: index for index, offset in enumerate(hot_order)}
        order_ids.update((offset, 1 + len(hot_order) + i) for i, offset in enumerate(cold_order))
        for offset, block in self.blocks.items():
            symbol, = self.read(block + 0x70, "Q")
            self.put(symbol + 0x18, "Q", base + positions[offset])
            self.put(block + 0x78, "2I", 0x20, 0x20 + ends[offset] - positions[offset])
            self.put(block + 0xA4, "I", order_ids[offset])
            self.put(block + 0xC1, "B", 1)
        self.put(POINTERS, f"{len(order)}Q", *(self.blocks[offset] for offset in order))

        if header is None:
            header = bytes((9, slots * 2, slots, 0x35 if slots else 0)) + bytes(2 * ((slots + 1) & -2))
        assert header[0] in (9, 17, 25) and header[2] == slots and len(header) == 4 + 2 * ((slots + 1) & -2)
        raw_unwind = header
        raw_unwind += struct.pack("<I", PERSONALITY)
        trailer = struct.pack("<3I", *(GS_DATA if gs else (0, 0, 0)))
        raw_scopes = struct.pack("<I", len(scopes)) + b"".join(struct.pack("<4I", *row) for row in original_scopes)
        self.machine.mem_write(IMAGE + RAW_UNWIND, raw_unwind + raw_scopes + trailer)
        self.put(obj + 0x10, "Q", IMAGE + RAW_UNWIND)
        self.put(WRITER + 0x20, "Q", BC)
        self.put(WRITER + 0x38, "QB", base, mode)
        self.put(BC + 0xB0, "Q", FUNCTION_TREE)
        put_address_tree(self, FUNCTION_TREE, ((IMAGE + rva, 0) for rva in (1, PERSONALITY, EXACT_FILTER)))
        cached = SYMBOLS + 0xC0
        put_address_tree(self, CACHE_TREE, ((IMAGE + LOCAL_FILTER, cached),))
        self.put(CACHE, "2Q", CACHE_TREE, 1)
        self.put(SP, "Q", RETURN)
        assert not self.run(PREPARE, RETURN, WRITER, RESULT, OWNER, OUT)
        assert self.read(RESULT, "3Q") == (0, 0, 0)
        assert tuple(self.read(row + 0x20, "Q")[0] for row in rows) == tuple(cached if raw[2] == LOCAL_FILTER else 0 for raw in original_scopes)

        addresses = {LOCAL_FILTER: hot_start + 0x240, EXACT_FILTER: hot_start + 0x210, PERSONALITY: hot_start + 0x1F0}
        if symbol_rvas is not None:
            addresses.update(symbol_rvas)
        filters = {1: 1, LOCAL_FILTER: addresses[LOCAL_FILTER], EXACT_FILTER: addresses[EXACT_FILTER]}
        personality = addresses[PERSONALITY]
        self.put(cached + 0x18, "Q", base + filters[LOCAL_FILTER])
        fn_rvas = (PERSONALITY, EXACT_FILTER)
        entries = put_address_tree(self, PLACEMENT_TREE, ((IMAGE + rva, 0) for rva in fn_rvas), stride=0x480)
        self.put(BC + 0xB0, "Q", PLACEMENT_TREE)
        for index, (rva, placed) in enumerate(zip(fn_rvas, (personality, filters[EXACT_FILTER]), strict=True)):
            symbol, handle = SYMBOLS + index * 0x40, SYMBOLS + 0x400 + index * 8
            self.put(entries[IMAGE + rva] + 0x30, "QI", handle, 1)
            self.put(handle, "Q", symbol)
            self.put(symbol + 0x18, "Q", base + placed)

        cold_end = cold_start + 8 * len(cold_order)
        cold_range = (cold_start, cold_end) if split else (0, 0)
        self.put(FUNCTION_LAYOUT + 0x38, "4I", hot_start, hot_end, *cold_range)
        put_address_tree(self, LAYOUT_TREE, ((FUNCTION, 0),))
        self.put(RELOCATION_HEADER + 0x38, "6Q", RELOCATIONS, RELOCATIONS, RELOCATIONS + 0x200, LAYOUT_TREE, 1, FUNCTION_LAYOUT)
        self.put(WRITER + 0x28, "Q", RELOCATION_HEADER)
        self.put(WRITER + 8, "3Q", FIELD_POINTERS, FIELD_POINTERS, STAGED)
        self.put(OUTPUT_VECTOR, "3Q", DESTINATION, DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        cold_buffer = (COLD_DESTINATION, COLD_DESTINATION, COLD_DESTINATION + COLD_CAPACITY) if split else (0, 0, 0)
        self.put(OUTPUT_MAPPING, "3Q", *cold_buffer)
        self.machine.mem_write(DESTINATION, b"\xcc" * OUTPUT_CAPACITY)
        self.machine.mem_write(COLD_DESTINATION, b"\xcc" * COLD_CAPACITY)
        source = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        owned = set(self.allocations)
        self.ends = []
        self.put(SP, "Q", RETURN)
        self.put(SP + 0x28, "2Q", OUTPUT_VECTOR, OUTPUT_MAPPING)
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP)
        for reg, value in ((x86.UC_X86_REG_RCX, WRITER), (x86.UC_X86_REG_RDX, origin),
                           (x86.UC_X86_REG_R8, OWNER), (x86.UC_X86_REG_R9, OUT)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(EMIT, RETURN, count=140_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN

        spans = []
        for index, (_, end, action, pad) in enumerate(scopes):
            landing = pad or min(offset for offset in offsets if offset >= end)
            members = (offset for offset in order if landing in by_block.get(offset, ()))
            for _, group in groupby(enumerate(members), key=lambda item: order_ids[item[1]] - item[0]):
                part = [offset for _, offset in group]
                spans.append((positions[part[0]], ends[part[-1]], action, index, positions[pad] if pad else 0))
        assert tuple(self.read(symbol + 0x18, "Q")[0] - base for symbol in self.ends) == tuple(row[1] for row in spans)
        ordered = sorted(spans, key=lambda row: (row[1], -row[0]))
        kept = [next(group) for _, group in groupby(ordered, key=lambda row: row[:3])]
        cold_row = struct.pack("<4I", cold_start, cold_end, origin + 12, 0x21 | raw_unwind[3] << 24) if split else b""
        hot_origin = origin + len(cold_row)
        body = bytearray(struct.pack("<3I", hot_start, hot_end, hot_origin + 12))
        body.extend(raw_unwind[:-4] + struct.pack("<I", personality))
        relative_fields = [0, 4, 8, len(body) - 4]
        body.extend(struct.pack("<I", len(kept)))
        for start, end, action, _index, target in kept:
            relative_fields.extend((len(body), len(body) + 4))
            if action != 1:
                relative_fields.append(len(body) + 8)
            if target:
                relative_fields.append(len(body) + 12)
            body.extend(struct.pack("<4I", start, end, filters[action], target))
        body.extend(trailer)
        cold_refs = tuple(origin + field for field in (0, 4, 8)) if split else ()
        expected_refs = cold_refs + tuple(hot_origin + field for field in relative_fields) if mode else ()

        start, last, cap = self.read(OUTPUT_VECTOR, "3Q")
        assert (start, cap) == (DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        data = bytes(self.machine.mem_read(start, last - start))
        first, last_ref, _ = self.read(RELOCATION_HEADER + 0x38, "3Q")
        references = self.read(first, f"{(last_ref - first) // 4}I")
        assert data == body and references == expected_refs, (data.hex(), body.hex(), references, expected_refs)
        fragments = tuple([PlacedBlock(k, positions[k], ends[k]) for k in part] for _, part in regions)
        predicted = place_seh_scopes(tuple(Scope(*row) for row in scopes), offsets, fragments, filters)
        field = 12 + len(raw_unwind)
        count, = struct.unpack_from("<I", data, field)
        assert count == len(predicted)
        assert tuple(struct.iter_unpack("<4I", data[field + 4:field + 4 + 16 * count])) == predicted
        assert self.read(last, "B") == (0xCC,)
        cold_out, cold_limit, cold_capacity = self.read(OUTPUT_MAPPING, "3Q")
        expected_cold = (COLD_DESTINATION, COLD_DESTINATION + len(cold_row), COLD_DESTINATION + COLD_CAPACITY) if split else (0, 0, 0)
        assert (cold_out, cold_limit, cold_capacity) == expected_cold
        cold = bytes(self.machine.mem_read(COLD_DESTINATION, len(cold_row) + 1))
        assert cold == cold_row + b"\xcc"
        assert self.read(WRITER + 8, "2Q") == (FIELD_POINTERS, FIELD_POINTERS)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source
        assert self.allocations.keys() == owned and self.read(control + 8, "2I") == (1, 1)
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert not self.allocations
        return data.hex(), cold_row.hex(), references, spans, kept


def compare(image):
    probe, totals, witnesses, digest = SEHImageProbe(image), Counter(), [], hashlib.sha256()
    orders = (OFFSETS, (0, 32, 7, 40, 12, 48, 25, 55, 63))
    origins = ((0x180010000, 0x500, 0x1940), (0x7FFAABCD0010, 0xA10, 0x4800))
    for gs, mode, slots, split, scopes, order, placement in product(
        (False, True), (False, True), (0, 3), (False, True), (SCOPES, SCOPES[1:]), orders, origins,
    ):
        hot, cold, refs, spans, kept = probe.emit_scopes(scopes, order, gs=gs, mode=mode, slots=slots, split=split, placement=placement)
        result = dict(gs=gs, writer_mode=mode, slots=slots, split=split, scopes=scopes, order=order, placement=placement,
                      hot=hot, cold=cold, reference_rvas=refs, spans=spans, emitted=kept)
        totals.update(replays=1, bytes=(len(hot) + len(cold)) // 2, refs=len(refs), spans=len(spans),
                      emitted=len(kept), duplicate_spans=len(spans) - len(kept))
        digest.update(repr(result).encode("ascii"))
        if slots and mode and gs and scopes == SCOPES and placement == origins[0]:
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["seh-scope-membership.json", "fh3-image-metadata.json"],
                  fixtures=["native SEH load, label binding, membership, cached action preparation and writer return",
                            "supplied final block placements, symbol service and reference vector capacity"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
