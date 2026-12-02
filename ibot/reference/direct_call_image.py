"""Lay out single-fragment x86-64 functions and bind local and original-image references."""

from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from .decoded_call_promotion import REGISTER, RIP, SYMBOL, annotation_value
from .decoded_module import DecodedFunction
from .inline_module import DirectTarget, direct_call_target
from .x86_relaxation import layout_uses_short_branch, pc_relative_displacement, x86_nop_padding
from .x86_shortening import IMMEDIATE, Instruction, prime_operand_count


class DirectCallImage(NamedTuple):
    unrelocated: bytes
    code: bytes
    extents: dict[int, tuple[int, int]]
    relocations: tuple[tuple[int, ...], ...]


class GuardedCallImage(NamedTuple):
    image: DirectCallImage
    original_relocations: tuple[tuple[int, ...], ...]


_SCALAR_MEMORY_LOADS = frozenset(("MOV8rm", "MOV16rm", "MOV32rm", "MOV64rm", "MOVSSrm", "MOVSDrm"))


class _Branch(NamedTuple):
    target: int
    condition: int | None
    short: bool

    def prefix(self, short):
        if self.condition is None:
            return b"\xeb" if short else b"\xe9"
        return bytes((0x70 + self.condition,)) if short else bytes((0x0f, 0x80 + self.condition))


class _BlockBody(NamedTuple):
    prefix: bytes
    calls: tuple[tuple[int, int], ...]
    originals: tuple[tuple[int, ...], ...]
    branches: tuple[_Branch, ...]


def original_guard_operand(row: Instruction, address_tag: int | None) -> int | None:
    """Find the function symbol replaced by an original-address alias in these x86 guards."""
    operands = row.operands[:prime_operand_count(row.operands)]
    if (row.opcode == "MOV64ri" and len(operands) == 2 and operands[1][0] == SYMBOL
            and address_tag is not None and annotation_value(row, address_tag) is not None):
        return 1
    if (row.opcode == "LEA64r" and len(operands) == 6 and operands[1] == (REGISTER, RIP)
            and operands[4][0] == SYMBOL):
        return 4
    return None


def _block_bodies(function, symbols, block_symbols, encode_fixed, source_rvas, address_tag):
    blocks = {b.label: b for b in function.blocks}
    positions = {block_symbols[label]: i for i, label in enumerate(function.layout)} if block_symbols is not None else {}
    bodies = []
    for label in function.layout:
        prefix, calls, originals, branches = bytearray(), [], [], []
        for row in blocks[label].code:
            at = len(prefix)
            operands = row.operands[:prime_operand_count(row.operands)]
            if row.opcode in ("JMP_1", "JMP_4", "JCC_1", "JCC_4") and block_symbols is not None:
                conditional = row.opcode.startswith("JCC")
                if (len(operands) != 1 + int(conditional) or operands[0][0] != SYMBOL or operands[0][1] not in positions
                        or (conditional and (operands[1][0] != IMMEDIATE or not 0 <= operands[1][1] <= 15))):
                    raise ValueError("Invalid local branch destination or condition")
                if branches and (conditional or len(branches) != 1 or branches[0].condition is None):
                    raise ValueError("A conditional may be followed by one unconditional branch")
                branches.append(_Branch(positions[operands[0][1]], operands[1][1] if conditional else None,
                                        row.opcode.endswith("_1")))
                continue
            if branches:
                raise ValueError("Local branches must terminate the block")
            if row.opcode == "CALL64pcrel32":
                target = direct_call_target(row, symbols)
                if target is not None:
                    calls.append((at, operands[0][1]))
                elif target is None and len(operands) == 1 and operands[0][0] == SYMBOL and operands[0][1] in source_rvas:
                    originals.append((1, 0, 1, source_rvas[operands[0][1]], at, at + 1, 4))
                else:
                    raise ValueError("The direct call needs a resolved entry in this section or the source image")
                prefix.extend(b"\xe8\x00\x00\x00\x00")
                continue
            referenced = [i for i, (kind, value) in enumerate(operands) if kind == SYMBOL and value in source_rvas]
            if referenced:
                index = original_guard_operand(row, address_tag)
                if (row.opcode in _SCALAR_MEMORY_LOADS and len(operands) == 6
                        and operands[1:4] == ((REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0))
                        and operands[4][0] == SYMBOL):
                    index = 4
                if referenced != [index]:
                    raise ValueError("Expected an original-address load or RIP-relative memory reference")
                source = source_rvas[operands[index][1]]
                zero = row._replace(operands=(*operands[:index], (IMMEDIATE, 0), *operands[index + 1:]))
                data = encode_fixed(zero)
                relative = index == 4
                field = at + len(data) - (4 if relative else 8)
                originals.append((int(relative), 0, 1, source, at, field, 4 if relative else 0))
            else:
                data = encode_fixed(row)
            prefix.extend(data)
        bodies.append(_BlockBody(bytes(prefix), tuple(calls), tuple(originals), tuple(branches)))
    return bodies


def _jump_layout(bodies, block_alignments=None):
    alignments = block_alignments if block_alignments is not None else [(0, False)] * len(bodies)
    forms = [[branch.short for branch in b.branches] for b in bodies]
    starts, sizes, position = [], [], 0
    for body, (boundary, _) in zip(bodies, alignments, strict=True):
        size = len(body.prefix)
        for branch in body.branches:
            size += len(branch.prefix(branch.short)) + (1 if branch.short else 4)
        if boundary:
            position += -position % boundary
        starts.append(position)
        sizes.append(size)
        position += size
    changed = True
    while changed:
        changed, shortened, position = False, False, 0
        for i, body in enumerate(bodies):
            boundary, optional = alignments[i]
            if boundary:
                padding = -position % boundary
                if not optional or padding <= sizes[i]:
                    position += padding
                if position < starts[i] and not shortened:
                    position = starts[i]
            delta = position - starts[i]
            starts[i] = position
            for j, branch in enumerate(body.branches):
                target = starts[branch.target] + (delta if branch.target > i else 0)
                short = layout_uses_short_branch(position, sizes[i], target)
                if short != forms[i][j]:
                    forms[i][j], changed = short, True
                    shortened |= short
                    difference = 3 if branch.condition is None else 4
                    sizes[i] += -difference if short else difference
            position += sizes[i]
    return starts, forms


def emit_guarded_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, alignment: int = 16,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
    source_rvas: Mapping[int, int], original_address_tag: int | None,
    secondary_entries: Mapping[int, int] | None = None,
) -> GuardedCallImage:
    """Produce local bytes and the original-image relocations from ordinary call guards.

    A secondary public symbol names its owned block through secondary_entries.
    Other local function symbols resolve to the primary entry. An external direct
    call, guard load or scalar RIP-relative load can name a symbol in source_rvas.
    The original addresses become concrete when the consumer supplies both image bases.
    """
    if len(order) != len(functions) or set(order) != set(functions):
        raise ValueError("The emission order must contain each function once")
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("The function alignment must be a positive power of two")
    local_symbols = {symbol: target for symbol, target in symbols.items() if target.function in functions}
    output, extents, block_positions, fixups, originals = bytearray(), {}, {}, [], []
    for address in order:
        function = functions[address]
        output.extend(x86_nop_padding(-len(output) % alignment, features=2, tuning=0))
        start = len(output)
        if function.layout[0] != function.entry:
            raise ValueError("The primary entry must be the first emitted block")
        bodies = _block_bodies(function, local_symbols, block_symbols[address] if block_symbols is not None else None,
                               encode_fixed, source_rvas, original_address_tag)
        starts, forms = _jump_layout(bodies)
        for label, body, offset, selected in zip(function.layout, bodies, starts, forms, strict=True):
            base = start + offset
            block_positions[address, label] = base
            for at, symbol in body.calls:
                callee = local_symbols[symbol]
                if callee.entry_ordinal:
                    if secondary_entries is None or symbol not in secondary_entries:
                        raise ValueError("The direct call needs the registered block for its secondary entry")
                    entry_label = secondary_entries[symbol]
                else:
                    entry_label = functions[callee.function].entry
                fixups.append((base + at, base + at + 1, 4, callee.function, entry_label))
            for kind, src, dst, rva, at, field, addend in body.originals:
                originals.append((kind, src, dst, rva, base + at, base + field, addend))
            output.extend(body.prefix)
            for branch, short in zip(body.branches, selected, strict=True):
                prefix = branch.prefix(short)
                width = 1 if short else 4
                at = len(output)
                fixups.append((at, at + len(prefix), width, address, function.layout[branch.target]))
                output.extend(prefix + bytes(width))
        extents[address] = (start, len(output))
    unrelocated = bytes(output)
    relocations = []
    for source, field, width, target, label in fixups:
        if (target, label) not in block_positions:
            raise ValueError("The registered entry block is absent from its function layout")
        destination = block_positions[target, label]
        displacement = pc_relative_displacement(destination, field, width)
        output[field:field + width] = displacement.to_bytes(width, "little", signed=True)
        relocations.append((3 if width == 1 else 1, 1, 1, destination, source, field, width))
    return GuardedCallImage(DirectCallImage(unrelocated, bytes(output), extents, tuple(relocations)), tuple(originals))


def emit_direct_call_image(
    functions: Mapping[int, DecodedFunction], order: Sequence[int], symbols: Mapping[int, DirectTarget],
    encode_fixed: Callable[[Instruction], bytes], *, alignment: int = 16,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
    secondary_entries: Mapping[int, int] | None = None,
) -> DirectCallImage:
    """Emit a closed set of functions with direct calls and position-independent fixed instructions."""
    return emit_guarded_call_image(functions, order, symbols, encode_fixed, alignment=alignment,
                                   block_symbols=block_symbols, source_rvas={}, original_address_tag=None,
                                   secondary_entries=secondary_entries).image
