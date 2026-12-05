"""Rebuild a private compiler image from finalized instruction forms and its source PE."""

from collections import Counter, defaultdict
import hashlib
import struct
from typing import NamedTuple

from ibot.reference.jump_tables import RelativeJumpTable, stage_jump_tables
from ibot.reference.windows_unwind import append_fragment_unwind
from ibot.reference.x86_relaxation import x86_nop_padding
from .llvm19_mc import unlinked_encodings


class FinalBlock(NamedTuple):
    source_offset: int
    fragment: int
    alignment: int
    padding_budget: int
    instructions: tuple


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def llvm_encodings(encoder, forms):
    return [data for data, fixups in unlinked_encodings(encoder, forms)]


def source_unwind(module, order):
    directory = module.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    rows = struct.iter_unpack('<3I', module.get_data(directory.VirtualAddress, directory.Size))
    sources = {begin: unwind for begin, end, unwind in rows}
    headers, handlers = {}, {}
    for rva in order:
        if rva not in sources:
            continue
        location = sources[rva]
        version_flags, _, slots, _ = module.get_data(location, 4)
        size = 4 + 2 * ((slots + 1) & ~1)
        if version_flags >> 3:
            assert version_flags in (9, 17, 25)
            handlers[rva], = struct.unpack('<I', module.get_data(location + size, 4))
            size += 16
        headers[rva] = module.get_data(location, size)
        assert len(headers[rva]) == size
    return headers, handlers


def place_code(functions, order, encoded, *, block_starts=None, code_prefix=b''):
    data, offsets, fragments, gaps = bytearray(code_prefix), {}, {}, Counter()
    source_labels = defaultdict(set)
    retained_gaps = []
    instruction_count = instruction_bytes = over_budget = 0
    assert len(order) == len(functions) and set(order) == functions.keys()
    for blocks in functions.values():
        assert blocks and blocks[0].fragment == 0 and all(b.fragment in (0, 1) for b in blocks)
    for fragment in (0, 1):
        for rva in order:
            for index, block in enumerate(functions[rva]):
                if block.fragment != fragment:
                    continue
                body = b''.join(encoded[i] for i in block.instructions)
                entry = index == 0
                boundary = 16 if entry else block.alignment
                assert boundary in (1, 16)
                gap = -len(data) % boundary
                if block.padding_budget and gap > len(body):
                    gap = 0
                if block_starts is not None:
                    # The relaxation sweep can retain a prior aligned address even
                    # when a fresh layout of the final instruction sizes would drop it.
                    placed_gap = block_starts[rva, index] - len(data)
                    assert placed_gap >= 0
                    if placed_gap != gap:
                        retained_gaps.append(dict(function=rva, block=index, cursor=len(data), body_bytes=len(body),
                                                  boundary=boundary, requested_budget=block.padding_budget,
                                                  recomputed_padding=gap, placed_padding=placed_gap))
                    gap = placed_gap
                if gap:
                    gaps[gap] += 1
                    over_budget += bool(block.padding_budget and gap > block.padding_budget)
                    data.extend(x86_nop_padding(gap, features=2, tuning=0))
                start = len(data)
                offsets[rva, index] = start
                source_labels[rva, rva + block.source_offset].add(start)
                fragments.setdefault((rva, fragment), start)
                data.extend(body)
                instruction_count += len(block.instructions)
                instruction_bytes += len(body)
    positions = b''.join(struct.pack('<3I', rva, index, at) for (rva, index), at in offsets.items())
    stats = dict(blocks=len(offsets), distinct_block_positions=len(set(offsets.values())),
                 block_positions_sha256=sha256(positions), instructions=instruction_count,
                 instruction_bytes=instruction_bytes, padded_gaps=sum(gaps.values()),
                 padding_bytes=sum(n * count for n, count in gaps.items()), gap_lengths=sorted(gaps.items()),
                 optional_gaps_above_requested_budget=over_budget, size=len(data), sha256=sha256(data))
    if retained_gaps:
        stats['retained_gaps'] = retained_gaps
    return data, offsets, fragments, source_labels, stats


def source_tables(module, discovery, source_labels):
    retained = set(discovery['retained_table_jumps'])
    tables = []
    for row in discovery['tables_after_frequency']:
        if row['jump'] not in retained:
            continue
        address = row['table']
        base = row.get('relative_base_rva', 0)
        assert base in (0, address)
        raw = module.get_data(address, 4 * row['slots'])
        targets = []
        for displacement, in struct.iter_unpack('<i', raw):
            if displacement:
                placed, = source_labels[row['owner'], base + displacement]
                targets.append(placed)
            else:
                targets.append(None)
        assert len(targets) == row['slots']
        tables.append(RelativeJumpTable(address, tuple(targets), image_relative=base == 0))
    assert len(tables) == len(retained)
    return tables


def reconstruct(module, functions, order, encoded, discovery, *, block_starts=None, exception_handling=True, code_prefix=b''):
    data, offsets, fragments, labels, code_stats = place_code(functions, order, encoded, block_starts=block_starts,
                                                            code_prefix=code_prefix)
    headers, source_handlers = source_unwind(module, order) if exception_handling else ({}, {})
    stubs = {}
    for handler in dict.fromkeys(source_handlers.values()):
        stubs[handler] = len(data)
        data.extend(bytes.fromhex('ff2500000000'))

    tables = source_tables(module, discovery, labels)
    staged = stage_jump_tables(data, tables)
    prefix = bytearray(staged.data)
    handler_slots = []
    for handler, stub in stubs.items():
        prefix.extend(x86_nop_padding(-len(prefix) % 8, features=2, tuning=0))
        handler_slots.append((handler, stub, len(prefix)))
        prefix.extend(bytes(8))

    # The final fragment owns the alignment before the first jump table or
    # handler pointer. The pointer itself belongs to the data region.
    if staged.table_offsets:
        code_end = staged.table_offsets[0][1]
    elif handler_slots:
        code_end = handler_slots[0][2]
    else:
        code_end = len(data)
    table_bytes = len(staged.data) - code_end if staged.table_offsets else 0
    ends = [*list(fragments.values())[1:], code_end]
    spans = {key: (start, end) for (key, start), end in zip(fragments.items(), ends, strict=True)}
    bounds = {rva: (spans[rva, 0], spans.get((rva, 1))) for rva in order}
    words = {rva: stubs[h] for rva, h in source_handlers.items()}
    final = append_fragment_unwind(prefix, bounds, headers, words, enabled=exception_handling)
    hot_bytes = sum(end - start for (start, end), cold in bounds.values())
    slots = sum(len(t.target_offsets) for t in tables)
    metadata = final.metadata_ranges
    unwind = dict(source_headers=len(headers), source_versions=sorted(Counter(h[0] & 7 for h in headers.values()).items()),
                  plain=len(headers) - len(source_handlers), gs=len(source_handlers), functions_without_entry=len(order)-len(headers),
                  hot_records=sum(a < b for a, b, c, d in metadata), cold_chains=sum(c < d for a, b, c, d in metadata),
                  hot_bytes=sum(b-a for a, b, c, d in metadata), cold_bytes=sum(d-c for a, b, c, d in metadata),
                  size=len(final.payload)-len(prefix), sha256=sha256(final.payload[len(prefix):]),
                  address_word_offsets=len(final.word_offsets))
    result = dict(functions=len(order), code=code_stats, hot_fragments=len(order), hot_bytes=hot_bytes,
                  cold_fragments=len(fragments)-len(order), cold_bytes=code_end-len(code_prefix)-hot_bytes, handler_slots=handler_slots,
                  tables=len(tables), slots=slots, bound_slots=len(staged.relocations), unbound_slots=slots-len(staged.relocations),
                  table_bytes=table_bytes, table_padding_bytes=table_bytes-slots*4,
                  prefix_bytes=len(prefix), prefix_sha256=sha256(prefix), unwind=unwind,
                  image_bytes=len(final.payload), image_sha256=sha256(final.payload))
    return final, offsets, bounds, staged, result
