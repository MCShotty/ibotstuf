"""Place hot and cold blocks in one x86-64 section and bind ordinary branches and calls."""

from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .direct_call_image import _block_bodies, _jump_layout
from .inline_module import DirectTarget
from .x86_relaxation import pc_relative_displacement, x86_nop_padding
from .x86_shortening import Instruction


class SplitCallImage(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict[tuple[int, int], tuple[int, int]]
    positions: dict[tuple[int, int], int]
    relocations: tuple[tuple[int, ...], ...]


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
    if len(order) != len(functions) or set(order) != set(functions):
        raise ValueError("The emission order must contain each function once")
    parsed = {}
    for address in order:
        f = functions[address]
        if f.layout[0] != f.entry or fragments[address][f.entry] != 0:
            raise ValueError("The primary entry must begin the hot fragment")
        bodies = _block_bodies(f, symbols, block_symbols[address], encode_fixed, {}, None)
        parsed.update(((address, label), body) for label, body in zip(f.layout, bodies, strict=True))
    flat = sorted(parsed, key=lambda key: fragments[key[0]][key[1]])
    index = {key: i for i, key in enumerate(flat)}
    bodies, alignments = [], []
    for address, label in flat:
        body = parsed[address, label]
        branches = tuple(b._replace(target=index[address, functions[address].layout[b.target]]) for b in body.branches)
        bodies.append(body._replace(branches=branches))
        boundary, maximum = block_alignments.get((address, label), (1, 0))
        alignments.append((boundary, bool(maximum)))
    starts, forms = _jump_layout(bodies, alignments)
    positions = dict(zip(flat, starts, strict=True))
    output, relocations, fragment_starts = bytearray(), [], {}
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
        for at, symbol in body.calls:
            callee = symbols[symbol]
            if callee.entry_ordinal:
                if secondary_entries is None or symbol not in secondary_entries:
                    raise ValueError("Missing registered block for a secondary call target")
                target = secondary_entries[symbol]
            else:
                target = functions[callee.function].entry
            relocations.append((1, 1, 1, positions[callee.function, target], start + at, start + at + 1, 4))
        for branch, short in zip(body.branches, selected, strict=True):
            at = len(output)
            prefix = branch.prefix(short)
            width = 1 if short else 4
            relocations.append((3 if short else 1, 1, 1, starts[branch.target], at, at + len(prefix), width))
            output.extend(prefix + bytes(width))
    unrelocated = bytes(output)
    for _, _, _, target, _, field, width in relocations:
        displacement = pc_relative_displacement(target, field, width)
        output[field:field + width] = displacement.to_bytes(width, "little", signed=True)
    ends = (*tuple(fragment_starts.values())[1:], len(output)) if flat else ()
    extents = {key: (start, end) for (key, start), end in zip(fragment_starts.items(), ends, strict=True)}
    return SplitCallImage(unrelocated, bytes(output), extents, positions, tuple(relocations))
