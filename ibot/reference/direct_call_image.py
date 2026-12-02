"""Lay out single-fragment x86-64 functions and bind direct calls and local jumps."""

from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .inline_module import DirectTarget, direct_call_target
from .x86_relaxation import layout_uses_short_branch, pc_relative_displacement, x86_nop_padding
from .x86_shortening import Instruction, prime_operand_count


class DirectCallImage(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict[int, tuple[int, int]]
    relocations: tuple[tuple[int, ...], ...]


class _BlockBody(NamedTuple):
    prefix: bytes
    calls: tuple[tuple[int, int], ...]
    jump: int | None
    short: bool


def _block_bodies(function, symbols, block_symbols, encode_fixed):
    blocks = {b.label: b for b in function.blocks}
    positions = {block_symbols[label]: i for i, label in enumerate(function.layout)} if block_symbols is not None else {}
    bodies = []
    for label in function.layout:
        block = blocks[label]
        prefix, calls, jump, short = bytearray(), [], None, False
        for i, row in enumerate(block.code):
            if row.opcode == "CALL64pcrel32":
                target = direct_call_target(row, symbols)
                if target is None or target.entry_ordinal:
                    raise ValueError("The direct call needs a resolved primary entry in this section")
                calls.append((len(prefix), target.function))
                prefix.extend(b"\xe8\x00\x00\x00\x00")
            elif row.opcode in ("JMP_1", "JMP_4") and block_symbols is not None:
                if i != len(block.code) - 1 or prime_operand_count(row.operands) != 1:
                    raise ValueError("A local unconditional jump must terminate the block and have one target")
                kind, symbol = row.operands[0]
                if kind != 5 or symbol not in positions:
                    raise ValueError("Unresolved local jump target")
                jump, short = positions[symbol], row.opcode == "JMP_1"
            else:
                prefix.extend(encode_fixed(row))
        bodies.append(_BlockBody(bytes(prefix), tuple(calls), jump, short))
    return bodies


def _jump_layout(bodies):
    forms = [b.short for b in bodies]
    starts, sizes, position = [], [], 0
    for body in bodies:
        size = len(body.prefix)
        if body.jump is not None:
            size += 2 if body.short else 5
        starts.append(position)
        sizes.append(size)
        position += size
    changed = True
    while changed:
        changed, position = False, 0
        for i, body in enumerate(bodies):
            delta = position - starts[i]
            starts[i] = position
            if body.jump is not None:
                target = starts[body.jump] + (delta if body.jump > i else 0)
                short = layout_uses_short_branch(position, sizes[i], target)
                if short != forms[i]:
                    forms[i], changed = short, True
                    sizes[i] += -3 if short else 3
            position += sizes[i]
    return starts, forms


def emit_direct_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, alignment: int = 16,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
) -> DirectCallImage:
    """Emit a closed set of functions with direct calls and position-independent fixed instructions.

    The caller supplies encoded bytes for instructions without relocations.
    With block symbols, ordinary local jumps are relaxed before binding the
    calls. Blocks have no internal alignment requests in this composition.
    Functions start at the given boundary. Gaps use the ten-byte x86 NOP
    family. The returned layout records are relative to the section start.
    """
    if len(order) != len(functions) or set(order) != set(functions):
        raise ValueError("The emission order must contain each function once")
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("The function alignment must be a positive power of two")
    output, extents, fixups = bytearray(), {}, []
    for address in order:
        function = functions[address]
        output.extend(x86_nop_padding(-len(output) % alignment, features=2, tuning=0))
        start = len(output)
        if function.layout[0] != function.entry:
            raise ValueError("The primary entry must be the first emitted block")
        bodies = _block_bodies(function, symbols, block_symbols[address] if block_symbols is not None else None, encode_fixed)
        starts, forms = _jump_layout(bodies)
        for body, offset, short in zip(bodies, starts, forms, strict=True):
            for at, callee in body.calls:
                fixups.append((start + offset + at, 4, callee, 0))
            output.extend(body.prefix)
            if body.jump is not None:
                width = 1 if short else 4
                fixups.append((len(output), width, address, starts[body.jump]))
                output.extend((b"\xeb" if short else b"\xe9") + bytes(width))
        extents[address] = (start, len(output))
    unrelocated = bytes(output)
    relocations = []
    for source, width, target, offset in fixups:
        if target not in extents:
            raise ValueError("The direct call needs a resolved primary entry in this section")
        destination = extents[target][0] + offset
        field = source + 1
        displacement = pc_relative_displacement(destination, field, width)
        output[field:field + width] = displacement.to_bytes(width, "little", signed=True)
        relocations.append((3 if width == 1 else 1, 1, 1, destination, source, field, width))
    return DirectCallImage(unrelocated, bytes(output), extents, tuple(relocations))
