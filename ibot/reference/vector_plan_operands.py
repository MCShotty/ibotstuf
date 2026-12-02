"""Select the input for a packed operand of an Intel vector plan."""

from collections.abc import Mapping
from typing import NamedTuple


class OperandSelection(NamedTuple):
    operation: str
    part: int
    value: int
    anchor_lane: int | None = None


class UniformityRecipe(NamedTuple):
    kind: int
    opcode: int = 0
    replicate_uniform: bool = False
    operands: tuple[int, ...] = ()


class BroadcastRecipe(NamedTuple):
    block: int
    scalable: bool
    insert_index_bits: int
    insert_lane: int
    shuffle_mask: tuple[int, ...]


def plan_vector_broadcast(width: int, *, scalable: bool, external: bool, current_block: int,
                          preheader: int | None) -> BroadcastRecipe | None:
    """Describe the poison-vector insert and shuffle, or scalar identity at fixed width one."""
    if width < 1:
        raise ValueError("A vector broadcast needs at least one lane")
    if width == 1 and not scalable:
        return None
    block = preheader if external and preheader is not None else current_block
    return BroadcastRecipe(block, scalable, 64, 0, (0,) * width)


def is_uniform_plan_value(value: int, definitions: Mapping[int, UniformityRecipe | None]) -> bool:
    """Classify a plan value before scalar broadcast or per-lane assembly."""
    pending = [(value, False)]
    active, uniform = set(), set()
    while pending:
        key, finished = pending.pop()
        if finished:
            active.remove(key)
            uniform.add(key)
            continue
        if key in uniform:
            continue
        recipe = definitions[key]
        if recipe is not None:
            if recipe.kind == 14:  # VPWidenGEPRecipe
                if key in active:
                    raise ValueError("Widened address recipes contain an operand cycle")
                active.add(key)
                pending.append((key, True))
                pending.extend((operand, False) for operand in reversed(recipe.operands))
                continue
            if recipe.kind == 7:  # VPReplicateRecipe
                if not recipe.replicate_uniform:
                    return False
            elif recipe.kind != 3 or recipe.opcode not in (75, 80, 81):
                return False
        uniform.add(key)
    return True


def select_vector_operand(part: int, packed: Mapping[int, int], scalar_lanes: Mapping[tuple[int, int], int],
                          *, width: int, scalable: bool, uniform: bool, underlying: int | None) -> OperandSelection:
    """Select a cached value or the materialization step for one unrolled part of a VPValue."""
    if part < 0 or width < 1:
        raise ValueError("A vector plan needs a positive width and a nonnegative part")
    single = width == 1 and not scalable
    for candidate in (part, 0) if part else (0,):
        if value := packed.get(candidate):
            return OperandSelection("reuse_packed", candidate, value)
        if first := scalar_lanes.get((candidate, 0)):
            if single:
                return OperandSelection("cache_scalar", candidate, first)
            if uniform or not scalar_lanes.get((candidate, width - 1)):
                return OperandSelection("broadcast_scalar", candidate, first, 0)
            return OperandSelection("assemble_lanes", candidate, first, width - 1)
    if not underlying:
        raise ValueError("The vector plan has no cached value or underlying scalar")
    return OperandSelection("cache_underlying" if single else "broadcast_underlying", 0, underlying)
