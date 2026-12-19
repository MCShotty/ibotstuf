"""Rewrite an ordinary profiled x86-64 indirect call on the shared decoded CFG."""

from collections.abc import Sequence
from dataclasses import replace

from .control_flow import Edge, EdgeKind
from .decoded_module import DecodedBlock, DecodedFunction
from .promotion import CallProfileEntry, TargetProfile, fix_call_promotion_layout
from .x86_shortening import ANNOTATION_MARKER, IMMEDIATE, Instruction, prime_operand_count


REGISTER, SYMBOL = 1, 5
R10, R11, RIP = 0x79, 0x7A, 0x3A
OFFSET_TAG = 6
VALUE_MASK = (1 << 56) - 1


def annotation_value(row: Instruction, tag: int) -> int | None:
    for kind, value in row.operands[prime_operand_count(row.operands) + 1:]:
        if kind == IMMEDIATE and value >> 56 == tag:
            return value & VALUE_MASK
    return None


def set_annotation(row: Instruction, tag: int, value: int) -> Instruction:
    word = (IMMEDIATE, (tag << 56) | value)
    operands = list(row.operands)
    end = prime_operand_count(operands)
    if end == len(operands):
        operands.append((ANNOTATION_MARKER, 0))
    for index in range(end + 1, len(operands)):
        kind, old = operands[index]
        if kind == IMMEDIATE and old >> 56 == tag:
            operands[index] = word
            break
    else:
        operands.append(word)
    return row._replace(operands=tuple(operands))


def call_scratch_register(row: Instruction) -> int | None:
    used = {value for kind, value in row.operands[:prime_operand_count(row.operands)] if kind == REGISTER}
    return next((reg for reg in (R10, R11) if reg not in used), None)


def rewrite_profiled_call(
    function: DecodedFunction, label: int, index: int, ranked: Sequence[CallProfileEntry],
    selected_count: int, new_labels: Sequence[int], *, relative: bool, call_profile_tag: int,
    original_address_tag: int,
) -> DecodedFunction:
    """Consume the selected prefix using Intel's default old-code-sequence builder.

    Generated labels follow builder order (direct arm, next guard or fallback,
    then continuation). The ABI names refer to this build's x86 register catalog.
    Named boolean annotations use their semantic value in the decoded module.
    """
    blocks = {b.label: b for b in function.blocks}
    block = blocks[label]
    source = block.code[index]
    if source.opcode not in ("CALL64r", "CALL64m"):
        raise ValueError("Expected an ordinary indirect call")
    if not 0 <= selected_count <= len(ranked):
        raise ValueError("Selection must be a prefix of the ranked targets")
    register = call_scratch_register(source)
    if not selected_count or register is None:
        return function
    generated = tuple(new_labels)
    if (len(generated) != 2 * selected_count + 1 or len(set(generated)) != len(generated)
            or blocks.keys() & set(generated)):
        raise ValueError("Expected a fresh block label for every generated arm and continuation")
    scratch = (REGISTER, register)
    end = prime_operand_count(source.operands)
    prime = source.operands[:end]
    offset = annotation_value(source, OFFSET_TAG)
    profiles = tuple(TargetProfile(entry.count, entry.misses) for entry in ranked)
    placement = fix_call_promotion_layout(label, block.count, profiles, generated)
    continuation = generated[-1]
    code = {label: block.code[:index], continuation: block.code[index + 1:]}

    def instruction(opcode, operands):
        return Instruction(opcode, source.flags, source.location, operands)

    def located(row):
        return row if offset is None else set_annotation(row, OFFSET_TAG, offset)

    jump = located(instruction("JMP_1", ((SYMBOL, continuation),)))
    guard = label
    for i, target in enumerate(ranked[:selected_count]):
        direct, following = generated[2 * i:2 * i + 2]
        value = (SYMBOL, target.symbol) if target.symbol else (IMMEDIATE, target.address)
        if relative:
            load = instruction("LEA64r", (scratch, (REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0), value, (REGISTER, 0)))
        else:
            load = instruction("MOV64ri", (scratch, value))
            if target.symbol:
                load = set_annotation(load, original_address_tag, 1)
        compare = instruction("CMP64rr" if source.opcode == "CALL64r" else "CMP64rm", (scratch, *prime))
        branch = instruction("JCC_1", ((SYMBOL, following), (IMMEDIATE, 5)))
        code[guard] = (*code.get(guard, ()), located(load), located(compare), located(branch))
        call = instruction("CALL64pcrel32", (value,)) if target.symbol else instruction("CALL64r", (scratch,))
        code[direct] = (located(call),) if i == 0 else (located(call), jump)
        guard = following
    # The native materializer removes the consumed CallProfile from copied calls.
    remaining = tuple(op for op in source.operands[end:] if not (op[0] == IMMEDIATE and op[1] >> 56 == call_profile_tag))
    code[guard] = (located(source._replace(operands=(*prime, *remaining))), jump)
    edges = {key: [] for key in code}
    for edge in placement.added_edges:
        terminator = code[edge.source][-1]
        kind = EdgeKind.FALLTHROUGH
        if terminator.opcode == "JCC_1" and terminator.operands[0] == (SYMBOL, edge.target):
            kind = EdgeKind.TAKEN
        elif terminator.opcode == "JMP_1":
            kind = EdgeKind.JUMP
        edges[edge.source].append(Edge(edge.target, kind, edge.count, edge.misses))
    edges[continuation].extend(block.successors)
    inserted = placement.inserted_blocks
    counts = dict(zip(inserted, placement.block_counts, strict=True))
    counts[label] = block.count
    replacement = tuple(DecodedBlock(key, code[key], counts[key], tuple(edges[key]),
                                     key == continuation and block.dynamic_branch) for key in (label, *inserted))
    owned = function.blocks.index(block)
    physical = function.layout.index(label) + 1
    return replace(function, blocks=(*function.blocks[:owned], *replacement, *function.blocks[owned + 1:]),
                   layout=(*function.layout[:physical], *inserted, *function.layout[physical:]))
