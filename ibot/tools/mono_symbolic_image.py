"""Choose branch widths and form relocation rows from decoded instructions at writer entry."""

from collections import Counter
from typing import NamedTuple

from ibot.reference.direct_call_image import _BlockBody, _Branch, _initial_jump_layout, _jump_layout
from ibot.reference.translation_metadata import apply_runtime_relocations, rebase_static_exception_words
from .llvm19_mc import unlinked_encodings
from .mono_finalized_image import reconstruct, sha256


BRANCH_NAMES = {'JCC_1', 'JCC_4', 'JMP_1', 'JMP_4'}


class SymbolicForm(NamedTuple):
    name: str
    flags: int
    operands: tuple
    target: tuple | None


class InstructionField(NamedTuple):
    start: int
    size: int
    offset: int
    kind: int
    target: tuple


def llvm_variants(forms, encoder):
    indexed = {}
    variants = []
    for form in forms:
        names = (form.name[:-1]+'1', form.name[:-1]+'4') if form.name in BRANCH_NAMES else (form.name,)
        ids = {}
        for name in names:
            key = (name, form.flags, form.operands)
            ids[name] = indexed.setdefault(key, len(indexed))
        variants.append(ids)
    return variants, unlinked_encodings(encoder, indexed)


def block_key(target):
    if target[0] == 'function':
        return target[1], 0
    assert target[0] == 'block'
    return target[1], target[2]


def choose_widths(blocks, flat, forms, variants, encoded, translated_rva):
    block_indices = {key: i for i, key in enumerate(flat)}
    targets, bodies, alignments = Counter(), [], []
    for rva, index in flat:
        block = blocks[rva][index]
        fixed, branches = bytearray(), []
        for form_id in block.instructions:
            form = forms[form_id]
            if form.name in BRANCH_NAMES:
                target = form.target
                external = target[0] == 'source'
                destination = target[1] if external else block_indices[block_key(target)]
                condition = form.operands[1][1] if form.name.startswith('JCC') else None
                branches.append(_Branch(destination, condition, form.name.endswith('1'), external))
                targets[target[0]] += 1
            else:
                fixed.extend(encoded[variants[form_id][form.name]][0])
        bodies.append(_BlockBody(bytes(fixed), (), (), tuple(branches), ()))
        # A function entry always starts with a 16-byte request. Its block can still have an optional budget.
        boundary = 16 if index == 0 else block.alignment
        alignments.append((boundary if boundary > 1 else 0, bool(block.padding_budget)))
    first, sizes = _initial_jump_layout(bodies, alignments)
    initial = {}
    end = 0
    for key, start, size, (boundary, optional) in zip(flat, first, sizes, alignments, strict=True):
        initial[key] = (boundary, start-end, size, start)
        end = start + size
    starts, choices = _jump_layout(bodies, alignments, translated_rva=translated_rva)
    return starts, choices, targets, initial


def finalize(blocks, flat, forms, variants, encoded, starts, choices):
    output = {rva: list(group) for rva, group in blocks.items()}
    decisions, fields = {}, []
    for (rva, index), start, selected in zip(flat, starts, choices, strict=True):
        block = blocks[rva][index]
        cursor, branch_index = start, 0
        instructions = []
        for ordinal, form_id in enumerate(block.instructions):
            form = forms[form_id]
            name = form.name
            if name in BRANCH_NAMES:
                name = name[:-1] + ('1' if selected[branch_index] else '4')
                decisions[rva, index, ordinal] = (form.name, name)
                branch_index += 1
            key = variants[form_id][name]
            data, fixups = encoded[key]
            assert bool(fixups) == (form.target is not None)
            if fixups:
                (offset, kind), = fixups
                fields.append(InstructionField(cursor, len(data), offset, kind, form.target))
            cursor += len(data)
            instructions.append(key)
        assert len(selected) == branch_index
        output[rva][index] = block._replace(instructions=tuple(instructions))
    return output, decisions, fields


def relocation_rows(fields, offsets, staged, handler_slots):
    table_offsets = dict(staged.table_offsets)
    layout, external = [], []
    for field in fields:
        target = field.target
        absolute = target[0] == 'source'
        location = field.start + field.offset
        if target[0] == 'image_relative_table':
            assert field.kind == 132
            layout.append((4, 1, 1, table_offsets[target[1]], field.start, location, 0))
            continue
        if absolute or target[0] == 'packed_data':
            destination = target[1]
        elif target[0] == 'table':
            destination = table_offsets[target[1]]
        else:
            destination = offsets[block_key(target)]
        if field.kind == 4:
            assert absolute
            kind, bias = 0, 0
        else:
            assert field.kind in (6, 128, 129, 130, 131, 136)
            kind = 3 if field.kind == 6 else 1
            bias = field.size - field.offset
        row = (kind, int(not absolute), 1, destination, field.start, location, bias)
        (external if absolute else layout).append(row)
    for handler, stub, slot in handler_slots:
        layout.append((1, 1, 1, slot, stub, stub+2, 4))
        external.append((0, 0, 1, handler, slot, slot, 0))
    layout.extend(staged.relocations)
    return layout, external


def rebuild(module, discovery, blocks, order, forms, encoder, loaded, translated_rva, *,
            exception_handling=True, static_bt=False, data_prefix=b'', data_operands=None):
    built, _ = rebuild_with_ranges(module, discovery, blocks, order, forms, encoder, loaded, translated_rva,
                                   exception_handling=exception_handling, static_bt=static_bt, data_prefix=data_prefix,
                                   data_operands=data_operands)
    return built


def rebuild_with_ranges(module, discovery, blocks, order, forms, encoder, loaded, translated_rva, *,
                        exception_handling=True, static_bt=False, data_prefix=b'', data_operands=None):
    """Return the linked image and the hot and cold ranges used to emit its unwind data."""
    static_bt = bool(static_bt & 0xff)
    if len(data_prefix) % 16:
        raise ValueError('The code following a packed data prefix must start on a 16-byte boundary')
    if data_operands:
        forms = list(forms)
        for index, offset in data_operands.items():
            assert forms[index].target[0] == 'source' and 0 <= offset < len(data_prefix)
            forms[index] = forms[index]._replace(target=('packed_data', offset))
    variants, encoded = llvm_variants(forms, encoder)
    flat = [(rva, i) for fragment in (0, 1) for rva in order
            for i, block in enumerate(blocks[rva]) if block.fragment == fragment]
    starts, choices, targets, initial = choose_widths(blocks, flat, forms, variants, encoded, translated_rva + len(data_prefix))
    if data_prefix:
        starts = [len(data_prefix) + offset for offset in starts]
    finalized, decisions, fields = finalize(blocks, flat, forms, variants, encoded, starts, choices)
    body, offsets, ranges, staged, stats = reconstruct(module, finalized, order, [data for data, fixups in encoded],
                                                      discovery, block_starts=dict(zip(flat, starts, strict=True)),
                                                      exception_handling=exception_handling, code_prefix=data_prefix)
    assert list(offsets.items()) == list(zip(flat, starts, strict=True))
    layout, external = relocation_rows(fields, offsets, staged, stats['handler_slots'])
    linked = bytearray(body.payload)
    if static_bt and exception_handling:
        regions = [(row[i], row[i+1]) for row in body.metadata_ranges for i in (0, 2)]
        rebase_static_exception_words(linked, body.word_offsets, regions, translated_rva)
    original = 0 if static_bt else loaded
    assert apply_runtime_relocations(linked, layout, external, original, original + translated_rva, static=static_bt)
    transition_counts = Counter(decisions.values())
    result = dict(functions=len(order), blocks=len(offsets), instructions=stats['code']['instructions'],
                  llvm_forms_with_width_alternatives=len(encoded), branches=len(decisions),
                  branch_targets=dict(sorted(targets.items())),
                  widths=[[old, new, n] for (old, new), n in sorted(transition_counts.items())],
                  changed_widths=sum(n for (old, new), n in transition_counts.items() if old != new),
                  symbolic_instruction_fields=len(fields), llvm_fixup_kinds=sorted(Counter(f.kind for f in fields).items()),
                  table_slots_with_relocations=len(staged.relocations), handler_jumps=len(stats['handler_slots']),
                  block_positions_sha256=stats['code']['block_positions_sha256'], image_bytes=len(body.payload),
                  unlinked_sha256=sha256(body.payload))
    if 'retained_gaps' in stats['code']:
        result['retained_gaps'] = stats['code']['retained_gaps']
    return (result, decisions, offsets, initial, layout, external, body.payload, bytes(linked)), ranges
