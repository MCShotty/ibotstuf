"""Place hot and cold blocks in one x86-64 section and bind ordinary branches and calls."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .direct_call_image import _block_bodies, _jump_layout
from .inline_module import DirectTarget
from .jump_tables import JumpTableSymbol, RelativeCodeFixup, RelativeJumpTable, stage_jump_tables
from .translation_metadata import apply_runtime_relocations
from .x86_relaxation import pc_relative_displacement, x86_nop_padding
from .x86_shortening import Instruction


class SplitCallImage(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict[tuple[int, int], tuple[int, int]]
    positions: dict[tuple[int, int], int]
    relocations: tuple[tuple[int, ...], ...]


class GuardedSplitCallImage(NamedTuple):
    image: SplitCallImage
    original_relocations: tuple[tuple[int, ...], ...]


class RelativeTableBlocks(NamedTuple):
    source_address: int
    targets: tuple[tuple[int, int] | None, ...]  # Bound (function, block label) or an unbound slot.


def emit_split_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, fragments: Mapping[int, Mapping[int, int]],
    block_symbols: Mapping[int, Mapping[int, int]], block_alignments: Mapping[tuple[int, int], tuple[int, int]],
    secondary_entries: Mapping[int, int] | None = None,
) -> SplitCallImage:
    """Emit a closed set of functions with profile-selected fragments and block alignment.

    Block symbols and fragment numbers refer to decoded block labels. A nonzero
    padding budget marks an alignment as optional in the module writer. Calls
    may name either a function's primary block or a registered secondary block.
    """
    return emit_guarded_split_call_image(functions, order, symbols, encode_fixed, fragments=fragments,
                                         block_symbols=block_symbols, block_alignments=block_alignments,
                                         secondary_entries=secondary_entries, source_rvas={}).image


def emit_guarded_split_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, fragments: Mapping[int, Mapping[int, int]],
    block_symbols: Mapping[int, Mapping[int, int]], block_alignments: Mapping[tuple[int, int], tuple[int, int]],
    source_rvas: Mapping[int, int], secondary_entries: Mapping[int, int] | None = None,
    original_address_tag: int | None = None, translated_rva: int | None = None,
    relative_tables: Mapping[int, RelativeTableBlocks] | None = None,
) -> GuardedSplitCallImage:
    """Bind local transfers and table-relative slots after layout, preserving references to the original image."""
    if len(order) != len(functions) or set(order) != set(functions):
        raise ValueError("The emission order must contain each function once")
    grouped = [(a, label) for a in order for label in functions[a].layout]
    group_index = {key: i for i, key in enumerate(grouped)}
    flat = sorted(grouped, key=lambda key: fragments[key[0]][key[1]])
    final_index = {key: i for i, key in enumerate(flat)}
    local_symbols = {symbol: target for symbol, target in symbols.items() if target.function in functions}
    relative_tables = relative_tables or {}
    table_symbols = {symbol: JumpTableSymbol(t.source_address) for symbol, t in relative_tables.items()}
    if table_symbols.keys() & (source_rvas.keys() | symbols.keys()):
        raise ValueError("A jump table symbol also names a function or original-image address")

    def entry_key(symbol):
        target = local_symbols[symbol]
        label = functions[target.function].entry
        if target.entry_ordinal:
            if secondary_entries is None or symbol not in secondary_entries:
                raise ValueError("Missing registered block for a secondary transfer target")
            label = secondary_entries[symbol]
        key = target.function, label
        if key not in group_index:
            raise ValueError("The registered entry block is absent from its function layout")
        return key

    parsed = {}
    for address in order:
        f = functions[address]
        if f.layout[0] != f.entry or fragments[address][f.entry] != 0:
            raise ValueError("The primary entry must begin the hot fragment")
        bodies = _block_bodies(f, local_symbols, block_symbols[address], encode_fixed, source_rvas, original_address_tag,
                               first_index=len(parsed), entry_index=lambda symbol: group_index[entry_key(symbol)],
                               table_symbols=table_symbols)
        parsed.update(((address, label), body) for label, body in zip(f.layout, bodies, strict=True))

    bodies, alignments = [], []
    for address, label in flat:
        body = parsed[address, label]
        branches = tuple(b if b.original_image else b._replace(target=final_index[grouped[b.target]]) for b in body.branches)
        bodies.append(body._replace(branches=branches))
        boundary, maximum = block_alignments.get((address, label), (1, 0))
        alignments.append((boundary, bool(maximum)))
    starts, forms = _jump_layout(bodies, alignments, translated_rva=translated_rva)
    positions = dict(zip(flat, starts, strict=True))
    output, relocations, originals, fragment_starts = bytearray(), [], [], {}
    table_references = []
    for key, body, start, selected in zip(flat, bodies, starts, forms, strict=True):
        address, label = key
        fragment_starts.setdefault((address, fragments[address][label]), start)
        gap = start - len(output)
        if gap >= 130:
            raise ValueError("Intel's module writer diagnoses padding outside the short-jump range")
        if gap > 32:
            # The module writer uses a short jump past a long run of NOPs.
            output.extend((0xeb, gap - 2))
            gap -= 2
        output.extend(x86_nop_padding(gap, features=2, tuning=0))
        output.extend(body.prefix)
        table_references.extend(replace(ref, instruction_offset=start + ref.instruction_offset) for ref in body.table_references)
        for at, symbol in body.calls:
            relocations.append((1, 1, 1, positions[entry_key(symbol)], start + at, start + at + 1, 4))
        for kind, src, dst, rva, at, field, addend in body.originals:
            originals.append((kind, src, dst, rva, start + at, start + field, addend))
        for branch, short in zip(body.branches, selected, strict=True):
            at = len(output)
            prefix = branch.prefix(short)
            width = 1 if short else 4
            field = at + len(prefix)
            if branch.original_image and not short:
                originals.append((1, 0, 1, branch.target, at, field, width))
            else:
                target = branch.target - translated_rva if branch.original_image else starts[branch.target]
                if branch.original_image and not 0 <= target <= 0x7fffffff:
                    raise ValueError("Short tail target is outside Intel's section-relative relocation range")
                relocations.append((3 if short else 1, 1, 1, target, at, field, width))
            output.extend(prefix + bytes(width))
    ends = (*tuple(fragment_starts.values())[1:], len(output)) if flat else ()
    extents = {key: (start, end) for (key, start), end in zip(fragment_starts.items(), ends, strict=True)}
    unrelocated = bytes(output)
    if relative_tables:
        tables = {}
        for table in relative_tables.values():
            if any(key is not None and key not in positions for key in table.targets):
                raise ValueError("A jump table target is absent from the emitted layout")
            offsets = tuple(positions[key] if key is not None else None for key in table.targets)
            placed = RelativeJumpTable(table.source_address, offsets)
            if tables.setdefault(table.source_address, placed) != placed:
                raise ValueError("Conflicting definitions for the same relative jump table")
        references = sorted((*relocations, *table_references),
                            key=lambda r: r.instruction_offset if isinstance(r, RelativeCodeFixup) else r[4])
        staged = stage_jump_tables(unrelocated, tables.values(), instruction_relocations=references)
        unrelocated, relocations = staged.data, staged.relocations
        output = bytearray(unrelocated)
        if not apply_runtime_relocations(output, relocations, (), 0, 0):
            raise OverflowError("A local displacement exceeds its encoded width")
    else:
        for _, _, _, target, _, field, width in relocations:
            displacement = pc_relative_displacement(target, field, width)
            output[field:field + width] = displacement.to_bytes(width, "little", signed=True)
    image = SplitCallImage(unrelocated, bytes(output), extents, positions, tuple(relocations))
    return GuardedSplitCallImage(image, tuple(originals))
