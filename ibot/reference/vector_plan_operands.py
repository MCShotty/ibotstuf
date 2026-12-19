"""Select the input for a packed operand of an Intel vector plan."""

from collections.abc import Collection, Mapping, Sequence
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


class UnplacedBroadcast(NamedTuple):
    """The selected preheader has no LLVM instruction to insert before."""

    block: int


def plan_vector_broadcast(
    width: int, *, scalable: bool, external: bool, current_block: int, preheader: int | None,
    preheader_has_terminator: bool = True,
) -> BroadcastRecipe | UnplacedBroadcast | None:
    """Describe the placement attempt, the insert and shuffle, or a scalar identity."""
    if width < 1:
        raise ValueError("A vector broadcast needs at least one lane")
    if width == 1 and not scalable:
        return None
    block = current_block
    if external and preheader is not None:
        if not preheader_has_terminator:
            return UnplacedBroadcast(preheader)
        block = preheader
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


class ScalarPack(NamedTuple):
    insert_before: int
    index_bits: int
    inserted_lanes: tuple[tuple[int, int], ...]
    shuffle_mask: tuple[int, ...]


def plan_cached_lane_pack(selection: OperandSelection, scalar_lanes: Mapping[tuple[int, int], int],
                          block: Sequence[int], phis: Collection[int], *, width: int, scalable: bool) -> ScalarPack:
    """Place and build a packed value from the scalar instructions of one unrolled part."""
    if selection.anchor_lane is None or selection.operation not in ("broadcast_scalar", "assemble_lanes"):
        raise ValueError("Packing requires a selected scalar instruction")
    anchor = scalar_lanes[selection.part, selection.anchor_lane]
    if anchor in phis:
        before = next(inst for inst in block if inst not in phis)
    else:
        before = block[block.index(anchor) + 1]
    if selection.operation == "broadcast_scalar":
        return ScalarPack(before, 64, ((0, selection.value),), (0,) * width)
    if scalable:
        raise ValueError("Per-lane assembly requires a fixed vector width")
    lanes = tuple((i, scalar_lanes[selection.part, i]) for i in range(width))
    return ScalarPack(before, 32, lanes, ())
