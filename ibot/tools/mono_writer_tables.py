"""Compare packed switch tables using the compiler's case symbols before reading its output fixups."""

from bisect import bisect_right
from collections import Counter
import hashlib
import struct

from ibot.reference.jump_tables import RelativeJumpTable, stage_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data import FunctionDataProbe


def bound_table_symbols(p, functions):
    def placed(symbol):
        value, = p.get(symbol + 0x18, 'Q') if symbol else (0,)
        return value - p.output if value else None

    result = {}
    for owner, function in functions.items():
        head, size = p.get(function + 0x3a8, '2Q')
        if not size:
            continue
        tables = FunctionDataProbe.read_tree(p, head)
        assert len(tables) == size
        for address, table in tables.items():
            assert p.get(table + 0x30, 'Q') == (address,)
            names = FunctionDataProbe.pointers(p, table + 0x10)
            cases = FunctionDataProbe.pointers(p, table + 0x88)
            start, = {placed(name) for name in names}
            assert start is not None and address - p.loaded not in result
            result[address - p.loaded] = owner, start, tuple(placed(symbol) for symbol in cases)
    return result


def compare_table_output(module, previous, bindings, records, body, linked, layout, external, output_rva):
    kept = set(previous['retained_table_jumps'])
    source_tables = {r['table']: r for r in previous['tables_after_frequency'] if r['jump'] in kept}
    assert source_tables.keys() == bindings.keys()
    fragments = sorted((lo, hi, row[0]) for row in records for lo, hi in (row[3:5], row[5:7]) if lo < hi)
    starts = [lo for lo, _, _ in fragments]

    def owner_at(offset):
        i = bisect_right(starts, offset) - 1
        assert i >= 0 and offset < fragments[i][1]
        return fragments[i][2]

    tables, positions, empty, labels, target_owners = [], [], [], {}, {}
    table_relative = set()
    for address, source in sorted(source_tables.items()):
        owner, placed, targets = bindings[address]
        assert owner == source['owner'] and len(targets) == source['slots']
        raw = module.get_data(address, 4*len(targets))
        words = struct.unpack(f'<{len(targets)}i', raw)
        base = source.get('relative_base_rva', 0)
        assert base in (0, address)
        unbound = [i for i, target in enumerate(targets) if target is None]
        assert unbound == [i for i, word in enumerate(words) if word == 0]
        assert unbound == [i for i, _ in source['zero_replacements']]
        if unbound:
            empty.append(dict(table_rva=address, slot_indices=unbound))
        for word, target in zip(words, targets, strict=True):
            if target is not None:
                assert owner_at(target) == owner
                assert labels.setdefault((owner, base + word), target) == target
        assert placed not in target_owners
        target_owners[placed] = owner
        positions.append((address, placed))
        tables.append(RelativeJumpTable(address, targets, image_relative=base == 0))
        if base:
            table_relative.add(placed)
    assert len(set(labels.values())) == len(labels)

    # The placed case labels come directly from the native compiler's table registry.
    # Intel's completed relocation records provide an independent comparison below.
    start = fragments[-1][1]
    staged = stage_jump_tables(body[:start], tables)
    stop = len(staged.data)
    assert staged.table_offsets == tuple(positions) and staged.data == body[:stop]
    assert staged.relocations == tuple(row for row in layout if row[0] in (5, 6))
    private = bytearray(staged.data)
    assert apply_runtime_relocations(private, staged.relocations, (), 0, output_rva)
    assert private[start:] == linked[start:stop]
    references = [row for row in layout if row[0] == 4 or (row[0] == 1 and row[3] in table_relative)]
    assert {r[3] for r in references} == target_owners.keys()
    for kind, _, _, table, site, field, bias in references:
        assert owner_at(site) == target_owners[table]
        if kind == 4:
            assert struct.unpack_from('<I', linked, field) == (output_rva+table,)
        else:
            assert field + bias + struct.unpack_from('<i', linked, field)[0] == table

    group_end = max(r[10] for r in records)
    trailing = [(row[5], row[3]) for row in external if row[0] == 0 and stop <= row[5] < group_end]
    assert [field for field, _ in trailing] == list(range(stop, group_end, 8))
    assert body[stop:group_end] == bytes(group_end-stop)
    source_map = b''.join(struct.pack('<III', owner, src, dst) for (owner, src), dst in sorted(labels.items()))
    padding = Counter()
    cursor = start
    for (address, placed), table in zip(positions, tables, strict=True):
        padding[body[cursor:placed].hex()] += 1
        cursor = placed + 4*len(table.target_offsets)
    assert cursor == stop
    return dict(tables=len(tables), owners=len(set(target_owners.values())), slots=sum(len(t.target_offsets) for t in tables),
                bound_slots=len(staged.relocations), unbound_slots=empty, distinct_bound_destinations=len(labels),
                source_to_placed_sha256=hashlib.sha256(source_map).hexdigest(), table_base_fields=len(references),
                data_offset=start, table_bytes=stop-start, following_source_pointers=trailing,
                gaps_before_tables=sorted(padding.items()), table_offsets=positions,
                unlinked_sha256=hashlib.sha256(staged.data[start:]).hexdigest(),
                linked_sha256=hashlib.sha256(private[start:]).hexdigest())
