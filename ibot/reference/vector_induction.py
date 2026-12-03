"""Recognize the original vectorizer's loop-header induction definitions from lifted x86 registers."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .vector_exit_values import ExitPhi
from .vector_lift_operands import REGISTER
from .vector_lift_values import BlockValues, CalleeValue, Value, function_value
from .x86_shortening import IMMEDIATE, Instruction, prime_operand_count


class InductionFunction(NamedTuple):
    blocks: Mapping[int, BlockValues]
    rows: Sequence[Sequence[Instruction]]
    stores: Collection[tuple[int, int]]


class Recurrence(NamedTuple):
    initial: CalleeValue
    update: CalleeValue


def definition_leaves(root: CalleeValue, functions: Mapping[int, InductionFunction]) -> frozenset[CalleeValue]:
    pending, visited, leaves = [root], set(), set()
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        value = key.source
        if isinstance(value, ExitPhi):
            incoming = (source for _, source in value.incoming)
        elif isinstance(value, Value) and value.kind == "merge":
            incoming = functions[key.function].blocks[value.block].merges[value.index]
        else:
            leaves.add(key)
            continue
        pending.extend(function_value(key.function, source) for source in incoming)
    return frozenset(leaves)


def zeroing_xor(row: Instruction) -> bool:
    operands = row.operands[:prime_operand_count(row.operands)]
    return bool(operands) and row.opcode.startswith("XOR") and all(
        kind == REGISTER and value == operands[1][1] for kind, value in operands[1:]
    )


def recognize_induction(root: CalleeValue, caller: int, members: Sequence[int],
                        functions: Mapping[int, InductionFunction], opcode_ids: Mapping[str, int]) -> Recurrence | None:
    value = root.source
    if (not members or root.function != caller or not isinstance(value, Value)
            or value.kind != "merge" or value.block != members[0]):
        return None
    leaves = definition_leaves(root, functions)
    if len(leaves) != 2 or any(not isinstance(v.source, Value) or v.source.kind != "instruction" for v in leaves):
        return None
    inside = {v for v in leaves if v.function == caller and v.source.block in members}
    if len(inside) != 1:
        return None
    update, = inside
    initial, = leaves - inside
    start = initial.source
    if not zeroing_xor(functions[initial.function].rows[start.block][start.index]):
        return None
    function = functions[caller]
    b, i = update.source.block, update.source.index
    row = function.rows[b][i]
    reads = function.blocks[b].reads[i]
    if (b, i) in function.stores or root not in (function_value(caller, source) for source in reads):
        return None
    if row.opcode.startswith("INC"):
        return Recurrence(initial, update)
    if 0x203 <= opcode_ids[row.opcode] <= 0x29E:
        if any(kind == IMMEDIATE for kind, _ in row.operands[:prime_operand_count(row.operands)]):
            return Recurrence(initial, update)
    return None
