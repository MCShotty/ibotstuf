"""Verify the native FH3 writer, including zero and cached unwind actions."""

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

from .audit_intel_fh3_lift import DROP, MAGIC, FH3LiftProbe, WRITER_VTABLE, vtable_entries
from .audit_intel_fh3_writer_binding import ASSIGN, BIND, INSTRUCTIONS, RANGES as BINDING_RANGES
from .audit_intel_fh4_catch_copy import DESTINATION, RELOCATION_HEADER, RELOCATIONS
from .audit_intel_fh4_catch_emission import PLACEMENT_TREE, SYMBOLS, POINTERS as FIELD_POINTERS, STAGED
from .audit_intel_fh4_header import FUNCTION, IMAGE, IMAGE_SIZE, OUT, SP
from .audit_intel_fh4_image_metadata import (
    BLOCK_KIND, BLOCK_POSITIONS, COLD_CAPACITY, COLD_DESTINATION, FUNCTION_LAYOUT, LAYOUT_TREE,
    OUTPUT_CAPACITY, OUTPUT_MAPPING, OUTPUT_VECTOR, PART, PART_INDEX, FH4ImageProbe,
)
from .audit_intel_fh4_lift import GS_DATA, RETURN
from .audit_intel_fh4_type_data import CACHE, CACHE_TREE, PERSONALITY, RAW_UNWIND, RESULT, TYPES
from .audit_intel_fh4_writer_binding import BC, BLOCKS, FUNCTION_TREE, HANDLER, OWNER, POINTERS, WORK, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


PREPARE, EMIT = 0x1283C0, 0x128B60
RANGES = {
    "prepare_fh3_actions_and_catch_types": (PREPARE, 0x12887E),
    "prepare_cached_handler_address": (0x11B6D0, 0x11B743),
    "read_cached_handler_symbol": (0x11BB04, 0x11BB21),
    "return_cached_handler_symbol": (0x11BDF0, 0x11BE0F),
    "emit_unsplit_fh3_metadata": (EMIT, 0x129B01),
    "resize_fh3_staging_buffer": (0x12A290, 0x12A45A),
    "write_fh3_ip_state_transitions": (0x12A4D0, 0x12A799),
}
LOCAL_ACTION, EXACT_ACTION = 0x910, 0x1710
UNWIND = ((-1, 0), (0, LOCAL_ACTION), (1, EXACT_ACTION), (2, 0))
OFFSETS = (0, 7, 10, 15, 32)
IPS = ((7, 1), (8, 2), (10, 3), (32, -1))
DESCRIPTOR = struct.pack("<2Q", IMAGE + 0x1500, 0) + b".typed_fh3\0"


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_entries(image, WRITER_VTABLE + 0x18, 2) == (PREPARE, EMIT)
    for site, operands in (
        (0x1287CA, "r8, r8"), (0x1287CD, "0x1287b9"), (0x1287B4, "0x11b6d0"),
        (0x128E54, "eax, dword ptr [rsi + 4]"), (0x128E61, "0x128e30"), (0x128E6F, "0x11d7e0"),
        (0x11BB18, "rcx, qword ptr [rcx + 0x28]"), (0x12978C, "0x11ea80"),
        (0x12A534, "esi, 0xfffffffe"), (0x12A5D0, "r15d"), (0x12A776, "0x11e230"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


def expected_output(header, raw_unwind, action_rows, try_rows, ips, layout, *, mode, cold):
    start, end, placement, personality, handler = layout
    cold_row = struct.pack("<4I", *cold, placement + 12, 0x21 | raw_unwind[3] << 24) if cold else b""
    cold_refs = tuple(placement + offset for offset in (0, 4, 8)) if cold else ()
    placement += len(cold_row)
    body = bytearray(struct.pack("<3I", start, end, placement + 12))
    fields = [0, 4, 8]
    unwind = bytearray(raw_unwind)
    handler_word = 4 + 2 * ((unwind[2] + 1) & -2)
    fields.extend((len(body) + handler_word, len(body) + handler_word + 4))
    struct.pack_into("<2I", unwind, handler_word, personality, placement + len(body) + len(unwind))
    body.extend(unwind)
    header_at = len(body)
    body.extend(struct.pack("<7Ii2I", *header))

    def write_pointer(field, rva):
        fields.append(field)
        struct.pack_into("<I", body, field, rva)

    if action_rows:
        write_pointer(header_at + 8, placement + len(body))
    if try_rows:
        write_pointer(header_at + 16, placement + len(body) + len(action_rows) * 8)
    ip_pos = len(body) + len(action_rows) * 8 + len(try_rows) * 20 + sum(len(catches) * 20 for *_, catches in try_rows)
    write_pointer(header_at + 24, placement + ip_pos)
    struct.pack_into("<I", body, header_at + 20, len(ips))

    for state, original, bound in action_rows:
        if bound is not None:
            fields.append(len(body) + 4)
        body.extend(struct.pack("<iI", state, original if bound is None else bound))
    catch_pos = len(body) + len(try_rows) * 20
    for low, high, catch_high, catches in try_rows:
        fields.append(len(body) + 16)
        body.extend(struct.pack("<3i2I", low, high, catch_high, len(catches), placement + catch_pos))
        catch_pos += len(catches) * 20
    for *_, catches in try_rows:
        for adjective, type_rva, obj_disp, _handler, frame_disp in catches:
            fields.append(len(body) + 12)
            body.extend(struct.pack("<IIiIi", adjective, type_rva if mode or not type_rva else 64, obj_disp, handler, frame_disp))
    assert len(body) == ip_pos
    for rva, state in ips:
        fields.append(len(body))
        body.extend(struct.pack("<Ii", rva, state))
    refs = cold_refs + tuple(placement + field for field in fields) if mode else ()
    return bytes(body), refs, cold_row


class FH3ImageProbe(FH3LiftProbe, FH4ImageProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *BINDING_RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def emit_fh3(self, *, gs, mode, slots, actions, typed, reordered, storage, cold_part=None, frame_register=0):
        base, start, placement = storage
        end, personality, handler, action_placement = start + 0x60, start + 0xC0, start + 0xE0, start + 0x100
        source_catches = ((6, TYPES[0] if typed else 0, -32, HANDLER, -8), (0, 0, 0, HANDLER, 0))
        tries = ((0, 2, 3, source_catches), (2, 4, 5, ()))
        header = self.prepare_fh3(MAGIC, actions, tries, tuple((FUNCTION + offset, state) for offset, state in IPS),
                                   (FUNCTION, FUNCTION + 0x80))
        obj, control = self.read_fh3(gs=gs, flags=0)
        reader_allocations = set(self.allocations)
        self.put(OUT, "2Q", obj, control)
        raw = bytes((9, slots * 2, slots, frame_register)) + bytes(2 * ((slots + 1) & -2))
        raw += struct.pack("<5I", PERSONALITY, 0x500, *(GS_DATA if gs else (0, 0, 0)))
        self.machine.mem_write(IMAGE + RAW_UNWIND, raw)
        self.put(obj + 0x10, "Q", IMAGE + RAW_UNWIND)
        self.machine.mem_write(IMAGE + TYPES[0], DESCRIPTOR)

        labels, _ = self.seed_associations(set(OFFSETS), FUNCTION, set())
        self.put(WRITER, "Q", WRITER_VTABLE)
        self.put(WRITER + 0x38, "QB", base, mode)
        self.put(OWNER + 0x2B, "B", 1)
        put_address_tree(self, INSTRUCTIONS, ((offset, 0) for offset in OFFSETS))
        self.put(OWNER + 0x2F0, "2Q", INSTRUCTIONS, len(OFFSETS))
        fn_rvas = (PERSONALITY, HANDLER, EXACT_ACTION)
        put_address_tree(self, FUNCTION_TREE, ((IMAGE + rva, 0) for rva in (HANDLER, EXACT_ACTION)))
        self.put(SP, "Q", RETURN)
        assert not self.run(BIND, RETURN, WRITER, OWNER, OUT, 0)

        exact_symbol, local_symbol = SYMBOLS + 0xC0, SYMBOLS + 0x100
        put_address_tree(self, CACHE_TREE, ((IMAGE + PERSONALITY, exact_symbol), (IMAGE + LOCAL_ACTION, local_symbol)))
        root, = self.read(CACHE_TREE + 8, "Q")
        self.put(root + 0x18, "B", 1)
        self.put(CACHE, "2Q", CACHE_TREE, 2)
        self.type_data, self.length_reads, self.symbols = {TYPES[0]: DESCRIPTOR}, [], []
        self.put(SP, "Q", RETURN)
        assert not self.run(PREPARE, RETURN, WRITER, RESULT, OWNER, OUT, instruction_limit=110_000)
        assert self.read(RESULT, "3Q") == (0, 0, 0)
        assert self.read(obj + 0x98, "Q") == (exact_symbol,)
        assert self.length_reads == ([TYPES[0]] if typed and not mode else [])
        unwind = tuple(self.read(row, "iIQ") for row in self.vector(obj + 0x50, 16, set()))
        assert unwind == tuple((state, rva, local_symbol if rva == LOCAL_ACTION else 0) for state, rva in actions)
        if self.symbols:
            assert len(self.symbols) == 1
            type_symbol, = self.symbols
            self.put(type_symbol + 0x18, "Q", base + 64)
            type_record, = self.vector(OWNER + 0x10, 48, set())
            kind, target, first, end_of_type, limit, symbol = self.read(type_record, "B7x5Q")
            assert (kind, target, symbol) == (2, 0, type_symbol)
            padded = (len(DESCRIPTOR) + 7) & -8
            assert end_of_type == limit == first + padded
            assert bytes(self.machine.mem_read(first, padded)) == DESCRIPTOR.ljust(padded, b"\0")
        self.put(local_symbol + 0x18, "Q", base + action_placement)

        self.put(BC + 0xB0, "Q", PLACEMENT_TREE)
        tree = put_address_tree(self, PLACEMENT_TREE, ((IMAGE + rva, 0) for rva in fn_rvas), stride=0x480)
        for index, (rva, relocated) in enumerate(zip(fn_rvas, (personality, handler, handler + 0x10), strict=True)):
            symbol, handle = SYMBOLS + index * 0x40, SYMBOLS + 0x400 + 8 * index
            self.put(tree[IMAGE + rva] + 0x30, "QI", handle, 1)
            self.put(handle, "Q", symbol)
            self.put(symbol + 0x18, "Q", base + relocated)

        blocks = {offset: BLOCKS + index * 0xD0 for index, offset in enumerate(OFFSETS)}
        self.put(OWNER + 0x400, "Q8xQI", PART_INDEX, POINTERS, len(blocks))
        self.put(POINTERS, f"{len(blocks)}Q", *blocks.values())
        self.put(BLOCK_KIND + 0x2B, "B", 1)
        for offset, block in blocks.items():
            self.put(block, "2Q", WORK, WORK + (0 if reordered and offset == 10 else 32))
            self.put(block + 0x68, "2Q", BLOCK_KIND, labels[offset])
        self.put(SP, "Q", RETURN)
        assert not self.run(ASSIGN, RETURN, WRITER, OWNER, OUT, 0)
        states = dict(zip(OFFSETS, (-1, 2, 3, 3, -1), strict=True))
        assert tuple(self.read(block + 0xB4, "i")[0] for block in blocks.values()) == tuple(states.values())
        order = (0, 10, 7, 15, 32) if reordered else OFFSETS
        self.put(POINTERS, f"{len(order)}Q", *(blocks[offset] for offset in order))
        if cold_part:
            cold_start, hot_count = cold_part
            cold = (cold_start, cold_start + 0x40)
            parts = ((start, order[:hot_count]), (cold_start, order[hot_count:]))
        else:
            cold, parts = (), ((start, order),)
        ip, first = [], 0
        for index, (part_start, part_order) in enumerate(parts):
            part = PART + index * 0x20
            self.put(PART_INDEX + index * 8, "Q", part)
            self.put(part, "Q4xII", OWNER + 0x400, first, len(part_order))
            first += len(part_order)
            previous = -2
            for position, offset in zip(BLOCK_POSITIONS, part_order):
                rva = part_start + position
                self.put(labels[offset] + 0x18, "Q", base + rva)
                latest = states[offset]
                if latest != previous and not (reordered and offset == 10):
                    ip.append((rva + 1, latest))
                    previous = latest

        self.put(FUNCTION_LAYOUT + 0x38, "4I", start, end, *(cold or (0, 0)))
        put_address_tree(self, LAYOUT_TREE, ((FUNCTION, 0),))
        self.put(RELOCATION_HEADER + 0x38, "6Q", RELOCATIONS, RELOCATIONS, RELOCATIONS + 0x200, LAYOUT_TREE, 1, FUNCTION_LAYOUT)
        self.put(WRITER + 0x28, "Q", RELOCATION_HEADER)
        self.put(WRITER + 8, "3Q", FIELD_POINTERS, FIELD_POINTERS, STAGED)
        self.put(OUTPUT_VECTOR, "3Q", DESTINATION, DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        cold_buffer = (COLD_DESTINATION, COLD_DESTINATION, COLD_DESTINATION + COLD_CAPACITY) if cold else (0, 0, 0)
        self.put(OUTPUT_MAPPING, "3Q", *cold_buffer)
        self.machine.mem_write(DESTINATION, b"\xcc" * OUTPUT_CAPACITY)
        self.machine.mem_write(COLD_DESTINATION, b"\xcc" * COLD_CAPACITY)
        self.put(SP, "Q", RETURN)
        self.put(SP + 0x28, "2Q", OUTPUT_VECTOR, OUTPUT_MAPPING)
        preexisting_allocations, released = set(self.allocations), self.released
        source_image = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP)
        for reg, value in ((x86.UC_X86_REG_RCX, WRITER), (x86.UC_X86_REG_RDX, placement),
                           (x86.UC_X86_REG_R8, OWNER), (x86.UC_X86_REG_R9, OUT)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(EMIT, RETURN, count=140_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN

        dest, last, cap = self.read(OUTPUT_VECTOR, "3Q")
        assert (dest, cap) == (DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        result = bytes(self.machine.mem_read(dest, last - dest))
        first, end_ref, _ = self.read(RELOCATION_HEADER + 0x38, "3Q")
        reference_rvas = self.read(first, f"{(end_ref - first) // 4}I")
        expected_actions = tuple((state, rva, action_placement if rva == LOCAL_ACTION else None) for state, rva in actions)
        layout = (start, end, placement, personality, handler)
        expected, want_refs, want_cold = expected_output(header, raw, expected_actions, tries, ip, layout, mode=mode, cold=cold)
        assert result == expected and reference_rvas == want_refs, (result.hex(), expected.hex(), reference_rvas, want_refs)
        cold_out, cold_end, cold_limit = self.read(OUTPUT_MAPPING, "3Q")
        if cold:
            assert (cold_out, cold_end, cold_limit) == (COLD_DESTINATION, COLD_DESTINATION + len(want_cold), COLD_DESTINATION + COLD_CAPACITY)
        else:
            assert cold_out == cold_end == cold_limit == 0
        cold_data = bytes(self.machine.mem_read(COLD_DESTINATION, len(want_cold) + 1))
        assert cold_data == want_cold + b"\xcc"
        assert self.read(last, "B") == (0xCC,) and self.read(WRITER + 8, "2Q") == (FIELD_POINTERS, FIELD_POINTERS)
        assert self.allocations.keys() == preexisting_allocations and self.read(control + 8, "2I") == (1, 1)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source_image
        writer_releases = self.released - released
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert self.allocations.keys() == preexisting_allocations - reader_allocations
        return result.hex(), cold_data[:-1].hex(), reference_rvas, ip, writer_releases


def compare(image):
    probe, totals, witnesses, digest = FH3ImageProbe(image), Counter(), [], hashlib.sha256()
    storages = ((0x180010000, 0x201, 0x1940), (0x7FFA12345670, 0x410, 0x4800))
    for gs, mode, slots, actions, typed, reordered, storage in product(
        (False, True), (False, True), (0, 3), ((), UNWIND), (False, True), (False, True), storages,
    ):
        data, _, references, ip, release = probe.emit_fh3(gs=gs, mode=mode, slots=slots, actions=actions, typed=typed,
                                                          reordered=reordered, storage=storage)
        totals.update(replays=1, bytes=len(data) // 2, reference_rvas=len(references), ip_rows=len(ip), released_vectors=release,
                      zero_actions=2 if actions else 0, native_action_rvas=1 if actions else 0, rewritten_actions=1 if actions else 0)
        result = dict(gs=gs, writer_mode=mode, unwind_slots=slots, actions=actions, typed=typed, reordered=reordered,
                      storage=storage, data=data, reference_rvas=references, ip_rows=ip, released_vectors=release)
        digest.update(repr(result).encode("ascii"))
        if slots and actions and typed and storage == storages[0]:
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh3-writer-binding.json", "fh4-image-metadata.json"],
                  fixtures=["native lift, state binding, metadata preparation and writer return",
                            "placed function entries, handler cache hits and supplied assembly symbol service"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
