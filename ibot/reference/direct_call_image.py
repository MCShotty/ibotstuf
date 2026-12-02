"""Lay out single-fragment x86-64 functions and bind direct calls to their new entry offsets."""

from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .inline_module import DirectTarget, direct_call_target
from .x86_relaxation import pc_relative_displacement, x86_nop_padding
from .x86_shortening import Instruction


class DirectCallImage(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict[int, tuple[int, int]]
    relocations: tuple[tuple[int, ...], ...]


def emit_direct_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, alignment: int = 16,
) -> DirectCallImage:
    """Emit a closed set of functions with direct calls and position-independent fixed instructions.

    The caller supplies encoded bytes for instructions without relocations.
    Functions start at the given boundary. Gaps use the ten-byte x86 NOP
    family. The returned layout records are relative to the section start.
    """
    if len(order) != len(functions) or set(order) != set(functions):
        raise ValueError("The emission order must contain each function once")
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("The function alignment must be a positive power of two")
    output, extents, calls = bytearray(), {}, []
    for address in order:
        function = functions[address]
        output.extend(x86_nop_padding(-len(output) % alignment, features=2, tuning=0))
        start = len(output)
        blocks = {b.label: b for b in function.blocks}
        if function.layout[0] != function.entry:
            raise ValueError("The primary entry must be the first emitted block")
        for label in function.layout:
            for row in blocks[label].code:
                if row.opcode != "CALL64pcrel32":
                    output.extend(encode_fixed(row))
                    continue
                target = direct_call_target(row, symbols)
                if target is None or target.entry_ordinal or target.function not in functions:
                    raise ValueError("The direct call needs a resolved primary entry in this section")
                calls.append((len(output), target.function))
                output.extend(b"\xe8\x00\x00\x00\x00")
        extents[address] = (start, len(output))
    unrelocated = bytes(output)
    relocations = []
    for source, target in calls:
        destination, _ = extents[target]
        field = source + 1
        displacement = pc_relative_displacement(destination, field, 4)
        output[field:field + 4] = displacement.to_bytes(4, "little", signed=True)
        relocations.append((1, 1, 1, destination, source, field, 4))
    return DirectCallImage(unrelocated, bytes(output), extents, tuple(relocations))
