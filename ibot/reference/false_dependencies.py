"""Reference rules for Intel's false-dependency breaker."""

from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from enum import Enum
from itertools import chain
from typing import NamedTuple

from .x86_shortening import Instruction, prime_operand_count


REGISTER, SYMBOL = 1, 5
REPEAT_PREFIX = 8
ZEROING_XOR_OPCODES = frozenset({"XOR16rr", "XOR32rr", "XOR64rr"})
MASK32 = (1 << 32) - 1
SCALAR_MERGE_WIDTHS = {
    f"VCVTSI2S{kind}{form}": width
    for kind, width in (("D", 64), ("S", 32))
    for form in ("rm", "rm_Int", "rr", "rr_Int")
}


@dataclass(frozen=True)
class FalseDependencyOptions:
    min_execution_count: int = 10_000
    min_chain_reduction: int = 15
    max_iterations: int = 65_536
    no_register_recovery: bool = False


DEFAULT_OPTIONS = FalseDependencyOptions()


class LaneRange(NamedTuple):
    operand: int
    begin: int
    end: int


class LaneDefinition(NamedTuple):
    target: LaneRange
    sources: tuple[LaneRange, ...]
    copy: bool


class CalleeExit(Enum):
    RETURN = "return"
    NON_RETURNING = "non_returning"
    INTERNAL = "internal"
    REJECT = "reject"


def false_dependency_profile_eligible(count: int, child_entry_counts: Iterable[int],
                                      options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    return count >= options.min_execution_count and all(value == 0 for value in child_entry_counts)


def false_dependency_call_form(row: Instruction, block_count: int) -> tuple[bool, bool]:
    """Return whether the form is eligible and whether it needs symbol resolution."""
    if not block_count:
        return True, False
    count = prime_operand_count(row.operands)
    direct = count == 1 and row.operands[0][0] == SYMBOL
    return direct, direct


def false_dependency_callee_entry(ordinal: int | None, already_known: bool, has_auxiliary_range: bool) -> bool:
    return ordinal == 0 and not already_known and not has_auxiliary_range


def false_dependency_callee_exit(successors: int, *, has_instruction: bool, returns: bool, tail_call: bool,
                                 indirect_branch: bool, jump_table_address: int) -> CalleeExit:
    if not has_instruction:
        return CalleeExit.REJECT
    if returns:
        return CalleeExit.RETURN
    if tail_call or (indirect_branch and not jump_table_address):
        return CalleeExit.REJECT
    return CalleeExit.INTERNAL if successors else CalleeExit.NON_RETURNING


def false_dependency_instruction_ordinals(anchor: int, region: Iterable[Iterable[int]],
                                          callees: Iterable[Iterable[Iterable[int]]]) -> dict[int, int]:
    indices = {anchor: 1}
    blocks = chain(region, chain.from_iterable(callees))
    for ordinal, instruction in enumerate(chain.from_iterable(blocks), start=2):
        indices.setdefault(instruction, ordinal & MASK32)
    return indices


def false_dependency_register_reads(row: Instruction, register_aliases: Mapping[int, Set[int]], *,
                                    explicit_definitions: int, implicit_reads: Iterable[int],
                                    repeat_register: int, prefix_or_cfi: bool) -> frozenset[int]:
    if prefix_or_cfi:
        return frozenset()
    reads = set(implicit_reads)
    if row.flags == REPEAT_PREFIX:
        reads.add(repeat_register)
    zeroing = row.opcode in ZEROING_XOR_OPCODES and row.operands[0][1] == row.operands[2][1]
    if not zeroing:
        operands = row.operands[explicit_definitions:prime_operand_count(row.operands)]
        reads.update(value for kind, value in operands if kind == REGISTER)
    return frozenset(alias for register in reads for alias in register_aliases[register])


def scalar_merge_source(opcode: str) -> LaneRange | None:
    width = SCALAR_MERGE_WIDTHS.get(opcode)
    return LaneRange(1, width, 128) if width else None


def replace_scalar_merge_source(row: Instruction, lanes: LaneRange, xmm15: int) -> Instruction | None:
    if scalar_merge_source(row.opcode) != lanes:
        return None
    kind, _ = row.operands[1]
    return row._replace(operands=(row.operands[0], (kind, xmm15), *row.operands[2:]))


def restore_vector_lanes(source: int, destination: int, begin: int, end: int,
                         legacy_xmm: frozenset[int]) -> Instruction | None:
    if source not in legacy_xmm or destination not in legacy_xmm or begin not in (32, 64) or end != 128:
        return None
    return Instruction("VMOVSSrr" if begin == 32 else "VMOVSDrr", 0, 0,
                       ((1, destination), (1, source), (1, destination)))


def scalar_lane_definitions(opcode: str) -> tuple[LaneDefinition, ...] | None:
    width = SCALAR_MERGE_WIDTHS.get(opcode)
    if width:
        inputs = (LaneRange(-1 if "rm" in opcode else 2, 0, 32),)
    elif opcode in ("VMULSSrr", "VMULSSrr_Int"):
        width, inputs = 32, (LaneRange(1, 0, 32), LaneRange(2, 0, 32))
    elif opcode in ("VCVTTSS2SIrr", "VCVTTSS2SIrr_Int"):
        return (LaneDefinition(LaneRange(0, 0, 32), (LaneRange(1, 0, 32),), False),)
    else:
        return None
    return (LaneDefinition(LaneRange(0, 0, width), inputs, False),
            LaneDefinition(LaneRange(0, width, 128), (LaneRange(1, width, 128),), True))


def can_delay_scalar_restore(row: Instruction, lanes: LaneRange, source: int, destination: int,
                             superregisters: Sequence[int]) -> bool:
    definitions = scalar_lane_definitions(row.opcode)
    if definitions is None:
        return False
    source_parent, destination_parent = superregisters[source], superregisters[destination]

    def overlaps(span: LaneRange, parent: int) -> bool:
        return (span.operand >= 0 and span.begin < lanes.end and span.end > lanes.begin
                and superregisters[row.operands[span.operand][1]] == parent)

    for target, inputs, copy in definitions:
        same_lane_copy = copy and target[1:] == lanes[1:] and overlaps(target, destination_parent)
        if not same_lane_copy and any(overlaps(span, destination_parent) for span in inputs):
            return False
        if overlaps(target, source_parent):
            return False
    return True


def false_dependency_score_eligible(baseline: int, candidate_score: int,
                                    options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    """Compare the simulated score with the original count scaled by the allowed percentage."""
    bound = (baseline * (100 - options.min_chain_reduction)) & MASK32
    return candidate_score <= bound


def false_dependency_iteration_allowed(iterations: int, options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    return iterations < options.max_iterations
