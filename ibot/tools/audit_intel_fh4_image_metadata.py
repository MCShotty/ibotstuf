"""Replay the original unsplit FH4 writer from lifted data to emitted metadata."""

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

from .audit_intel_fh4_catch_copy import COPY_RANGE, DESTINATION, RELOCATION_HEADER, RELOCATIONS, RANGES as COPY_RANGES
from .audit_intel_fh4_catch_emission import EMIT, FH4CatchEmissionProbe
from .audit_intel_fh4_header import FUNCTION, IMAGE, IMAGE_SIZE, OUT, SP, compress
from .audit_intel_fh4_lift import GS_DATA, RETURN, Catch, encode_unwind
from .audit_intel_fh4_type_data import PERSONALITY, RAW_UNWIND, STATE, TYPES
from .audit_intel_fh4_writer_binding import BLOCKS, HANDLER, LABELS, OWNER, POINTERS, SET_STATE, WORK, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "emit_fh4_metadata": (EMIT, 0x126AEE),
    "resize_output_bytes": (0x034330, 0x0344A6),
    "copy_range_and_export_reference_offsets": COPY_RANGES["copy_range_and_export_reference_offsets"],
    "emit_fh4_runtime_function_rows": (0x11EDC0, 0x11EF1E),
    "check_source_function_rva": (0x11F020, 0x11F0D6),
    "resize_staged_fh4_rows": (0x127360, 0x127536),
    "release_fh4_ip_groups": (0x127610, 0x1276F2),
    "emit_ip_to_state_records": (0x1277F0, 0x127D9E),
    "read_assembly_part": (0x2C2E90, 0x2C2E9B),
    "read_assembly_block_span": (0x2C2C60, 0x2C2C85),
    "is_assembled_block": (0x2C5C40, 0x2C5C5B),
}
OUTPUT_VECTOR, OUTPUT_MAPPING, FUNCTION_LAYOUT, LAYOUT_TREE, PART_INDEX, PART, BLOCK_KIND = (
    WORK + offset for offset in (0xDA00, 0xDA20, 0xD500, 0xDE00, 0xD600, 0xD620, 0xD660)
)
OUTPUT_CAPACITY = 0x400
COLD_DESTINATION, COLD_CAPACITY = WORK + 0xF600, 0x40
BLOCK_POSITIONS = (0, 7, 13, 27, 47)
BLOCK_OFFSETS = (0, 7, 12, 32, 40)
IP_ROWS = ((7, 0), (5, 2), (20, 2), (8, -1))
SOURCE_UNWIND = ((1, 0, 0, 0), (2, 1, HANDLER, 16), (12, 2, HANDLER, 0x4005), (7, 3, HANDLER, 0))
TYPE_DATA = {TYPES[0]: struct.pack("<2Q", IMAGE + 0x1500, 0) + b".typed_fixture\0"}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x12478D, "0x11f020"), (0x124D0C, "0x127360"), (0x126073, "0x1277f0"),
        (0x126376, "0x34330"), (0x1263B2, "0x11edc0"), (0x126497, "0x11d7e0"),
        (0x1264F8, hex(COPY_RANGE)), (0x126532, hex(COPY_RANGE)), (0x1278AC, "esi, dword ptr [r15 + 0xb4]"),
        (0x1278EA, "r14"), (0x1278F0, "rax, rdi"), (0x127C96, "dword ptr [rcx + rdx], 0"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


def expected_metadata(catches, raw_unwind, action_rows, ip_groups, runtime, placement, personality, mode, cold):
    cold_record = struct.pack("<4I", *cold, placement + 12, 0x21 | raw_unwind[3] << 24) if cold else b""
    cold_refs = tuple(placement + offset for offset in (0, 4, 8)) if cold else ()
    placement += len(cold_record)
    start, end = runtime
    output = bytearray(struct.pack("<3I", start, end, placement + 12))
    locations = [0, 4, 8]
    handler_field = 4 + 2 * ((raw_unwind[2] + 1) & -2)
    locations.extend((12 + handler_field, 16 + handler_field))
    unwind = bytearray(raw_unwind)
    struct.pack_into("<2I", unwind, handler_field, personality, placement + 12 + len(unwind))
    output.extend(unwind)
    output.append(0x15 | (8 if action_rows else 0) | (2 if cold else 0))
    output.extend(compress(0x4009))

    def add_pointer():
        offset = len(output)
        locations.append(offset)
        output.extend(bytes(4))
        return offset

    action_field = add_pointer() if action_rows else None
    try_field, ip_field = add_pointer(), add_pointer()
    output.extend(compress(0x210000))
    if action_rows:
        struct.pack_into("<I", output, action_field, placement + len(output))
        encoded = encode_unwind(action_rows)
        offset = len(output) + len(compress(len(action_rows)))
        for next_offset, kind, _, stack_slot in action_rows:
            offset += len(compress(next_offset << 2 | kind))
            if kind:
                locations.append(offset)
                offset += 4
            if kind in (1, 2):
                offset += len(compress(stack_slot))
        output.extend(encoded)
    struct.pack_into("<I", output, try_field, placement + len(output))
    output.extend(compress(1) + b"".join(compress(value) for value in STATE))
    catch_field = add_pointer()
    struct.pack_into("<I", output, catch_field, placement + len(output))
    output.extend(compress(len(catches)))
    for catch, (encoded, offsets) in catches:
        if mode:
            locations.extend(len(output) + offset for offset in offsets[int(bool(catch.type_rva)):])
        output.extend(encoded)
    if cold or ip_groups[0]:
        struct.pack_into("<I", output, ip_field, placement + len(output))
    group_fields = []
    if cold:
        output.extend(compress(len(ip_groups)))
        for part_rva, rows in zip((start, cold[0]), ip_groups, strict=True):
            start_field = add_pointer()
            struct.pack_into("<I", output, start_field, part_rva if rows else 0)
            group_fields.append(add_pointer())
    for index, rows in enumerate(ip_groups):
        if cold:
            struct.pack_into("<I", output, group_fields[index], placement + len(output))
        output.extend(compress(len(rows)))
        output.extend(b"".join(compress(delta) + compress(state + 1) for delta, state in rows))
    refs = cold_refs + tuple(placement + index for index in locations) if mode else ()
    return output.ljust((len(output) + 3) & -4, b"\0"), refs, cold_record


class FH4ImageProbe(FH4CatchEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def zero(self, vm, _address, _size, _data):
        dest, fill, count = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        assert fill == 0
        buffers = ((DESTINATION, OUTPUT_CAPACITY), (COLD_DESTINATION, COLD_CAPACITY))
        assert any(
            start <= dest <= dest + count <= start + size for start, size in (*buffers, *self.allocations.items())
        ), (hex(dest), count)
        vm.mem_write(dest, bytes(count))
        vm.reg_write(x86.UC_X86_REG_RAX, dest)

    def bind_block_states(self, ips, parts, *, base, placements, empty):
        blocks = {offset: BLOCKS + index * 0xD0 for index, offset in enumerate(BLOCK_OFFSETS)}
        for index, (offset, block) in enumerate(blocks.items()):
            self.put(block + 0x70, "Q", LABELS + index * 0x40)
            self.put(block + 0x68, "Q", BLOCK_KIND)
            self.put(block, "2Q", WORK, WORK + (0 if offset == empty else 32))
        self.put(BLOCK_KIND + 0x2B, "B", 1)
        self.put(OWNER + 0x400, "Q8xQI", PART_INDEX, POINTERS, len(blocks))
        self.put(POINTERS, f"{len(blocks)}Q", *blocks.values())
        self.put(SP, "Q", RETURN)
        assert not self.run(SET_STATE, RETURN, WRITER, OWNER, OUT, 0)
        source_state, cumulative, current = {}, 0, -1
        for delta, state in ips:
            cumulative += delta
            source_state[cumulative] = state
        for offset, block in blocks.items():
            current = source_state.get(offset, current)
            assert self.read(block + 0xB4, "i") == (current,)
            source_state[offset] = current
        order = tuple(offset for _, part in parts for offset in part)
        self.put(POINTERS, f"{len(order)}Q", *(blocks[offset] for offset in order))
        groups, first = [], 0
        for index, (start, order) in enumerate(parts):
            part = PART + index * 0x20
            self.put(PART_INDEX + index * 8, "Q", part)
            self.put(part, "Q4xII", OWNER + 0x400, first, len(order))
            first += len(order)
            position, state, rows = start, -1, []
            for offset in order:
                symbol, = self.read(blocks[offset] + 0x70, "Q")
                cursor = placements[offset]
                self.put(symbol + 0x18, "Q", base + cursor)
                latest = source_state[offset]
                if latest != state and offset != empty:
                    rows.append((cursor + 1 - position, latest))
                    position, state = cursor + 1, latest
            groups.append(tuple(rows))
        return tuple(groups)

    def emit_metadata(self, *, gs, mode, slots, active_unwind, active_ip, order, storage, cold_part=None, frame_register=0):
        base, start, placement, personality = storage
        end = start + 0x60
        if cold_part:
            cold_start, hot_count = cold_part
            cold = (cold_start, cold_start + 0x40)
            parts = ((start, order[:hot_count]), (cold_start, order[hot_count:]))
        else:
            cold, parts = (), ((start, order),)
        placements = {offset: start_rva + i for start_rva, part in parts for offset, i in zip(part, BLOCK_POSITIONS)}
        layout = (base, 0x6A0, (placements[7], placements[32]))
        catches = (Catch(0x22, HANDLER, type_rva=TYPES[0], continuations=(7, 32)), Catch(0, HANDLER))
        unwind, ips = (SOURCE_UNWIND if active_unwind else None), (IP_ROWS if active_ip else ())
        clones, _ = self.prepare_types(TYPE_DATA, catches, gs=gs, mode=mode, covered=(), slots=slots,
                                       unwind=unwind, ips=ips, block_offsets=BLOCK_OFFSETS)
        _, packed = self.place_symbols(catches, clones, mode=mode, covered=(), exact_handler=True, layout=layout,
                                      extra_functions=((PERSONALITY, personality),))
        obj, control = self.read(OUT, "2Q")
        raw_unwind = bytes(self.machine.mem_read(IMAGE + RAW_UNWIND, 8 + 2 * ((slots + 1) & -2)))
        raw_unwind = raw_unwind[:3] + bytes([frame_register]) + raw_unwind[4:]
        raw_unwind += struct.pack("<4I", 0x500, *(GS_DATA if gs else (0, 0, 0)))
        self.machine.mem_write(IMAGE + RAW_UNWIND, raw_unwind)
        ip = self.bind_block_states(ips, parts, base=base, placements=placements, empty=12 if order[1] == 32 else -1)

        self.put(FUNCTION_LAYOUT + 0x38, "4I", start, end, *(cold or (0, 0)))
        put_address_tree(self, LAYOUT_TREE, ((FUNCTION, 0),))
        self.put(RELOCATION_HEADER + 0x38, "6Q", RELOCATIONS, RELOCATIONS, RELOCATIONS + 0x200, LAYOUT_TREE, 1, FUNCTION_LAYOUT)
        self.put(WRITER + 0x28, "Q", RELOCATION_HEADER)
        self.put(OUTPUT_VECTOR, "3Q", DESTINATION, DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        cold_buffer = (COLD_DESTINATION, COLD_DESTINATION, COLD_DESTINATION + COLD_CAPACITY) if cold else (0, 0, 0)
        self.put(OUTPUT_MAPPING, "3Q", *cold_buffer)
        self.machine.mem_write(DESTINATION, b"\xcc" * OUTPUT_CAPACITY)
        self.machine.mem_write(COLD_DESTINATION, b"\xcc" * COLD_CAPACITY)
        self.put(SP, "Q", RETURN)
        self.put(SP + 0x30, "Q", OUTPUT_MAPPING)
        allocations, released = set(self.allocations), self.released
        source_image = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        self.put(SP + 0x28, "Q", OUTPUT_VECTOR)
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP)
        for reg, value in ((x86.UC_X86_REG_RCX, WRITER), (x86.UC_X86_REG_RDX, placement),
                           (x86.UC_X86_REG_R8, OWNER), (x86.UC_X86_REG_R9, OUT)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(EMIT, RETURN, count=160_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN

        start_out, end_out, capacity = self.read(OUTPUT_VECTOR, "3Q")
        data = bytes(self.machine.mem_read(start_out, end_out - start_out))
        first, last, _ = self.read(RELOCATION_HEADER + 0x38, "3Q")
        references = self.read(first, f"{(last - first) // 4}I")
        expected, want_refs, want_cold = expected_metadata(
            tuple(zip(catches, packed, strict=True)), raw_unwind,
            tuple((offset, kind, layout[1], slot) for offset, kind, _, slot in unwind or ()), ip,
            (start, end), placement, personality, mode, cold,
        )
        assert data == expected, (data.hex(), expected.hex(), tuple(references), (gs, mode, slots, active_unwind, active_ip))
        assert references == want_refs, (references, want_refs)
        assert (start_out, capacity) == (DESTINATION, DESTINATION + OUTPUT_CAPACITY)
        assert self.read(end_out, "B") == (0xCC,)
        assert self.read(WRITER + 8, "Q")[0] == self.read(WRITER + 0x10, "Q")[0]
        assert self.read(OUT, "2Q") == (obj, control) and self.read(control + 8, "2I") == (1, 1)
        assert self.allocations.keys() == allocations
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source_image
        cold_out, cold_end, cold_limit = self.read(OUTPUT_MAPPING, "3Q")
        if cold:
            assert (cold_out, cold_end, cold_limit) == (COLD_DESTINATION, COLD_DESTINATION + len(want_cold), COLD_DESTINATION + COLD_CAPACITY)
        else:
            assert cold_out == cold_end == cold_limit == 0
        cold_bytes = bytes(self.machine.mem_read(COLD_DESTINATION, len(want_cold) + 1))
        assert cold_bytes == want_cold + b"\xcc", (cold_bytes.hex(), want_cold.hex())
        return data.hex(), cold_bytes[:-1].hex(), references, ip, self.released - released


def compare(image):
    probe, totals, witnesses, digest = FH4ImageProbe(image), Counter(), [], hashlib.sha256()
    orders = (BLOCK_OFFSETS, (0, 32, 7, 12, 40))
    storages = ((0x180010000, 0x201, 0x1940, 0x6B0), (0x7FFA12345670, 0x410, 0x4800, 0x12B0))
    for gs, mode, slots, actions, states, order, storage in product(
        (False, True), (False, True), (0, 3), (False, True), (False, True), orders, storages,
    ):
        data, _, relocations, (ip,), released = probe.emit_metadata(gs=gs, mode=mode, slots=slots, active_unwind=actions,
                                                                   active_ip=states, order=order, storage=storage)
        totals.update(replays=1, bytes=len(data) // 2, reference_rvas=len(relocations), ip_rows=len(ip), released_vectors=released)
        witness = dict(gs=gs, writer_mode=mode, unwind_slots=slots, action_map=actions, ip_map=states, order=order,
                       storage=storage, data=data, references=relocations, ip=ip, released_vectors=released)
        digest.update(repr(witness).encode("ascii"))
        if slots and actions and states and storage == storages[0]:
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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["fh4-type-data.json", "fh4-writer-binding.json", "fh4-catch-emission.json", "fh4-catch-copy.json"],
                  fixtures=["native lifted and bound C++ metadata with supplied placed blocks and symbols",
                            "supplied source unwind bytes and preallocated private output and reference vectors"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
