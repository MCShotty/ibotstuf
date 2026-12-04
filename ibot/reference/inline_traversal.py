"""Callsite admission and post-clone accounting for the Intel inliner."""

from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT


# MC instruction descriptor bit 11 in the original x86 backend.
INDIRECT_BRANCH_OPCODES = frozenset((
    'G_BRINDIRECT', 'G_BRJT', 'FARJMP16i', 'FARJMP16m', 'FARJMP32i', 'FARJMP32m', 'FARJMP64m',
    'JMP16m', 'JMP16m_NT', 'JMP16r', 'JMP16r_NT', 'JMP32m', 'JMP32m_NT', 'JMP32r', 'JMP32r_NT',
    'JMP64m', 'JMP64m_NT', 'JMP64m_REX', 'JMP64r', 'JMP64r_NT', 'JMP64r_REX',
))

# The x86 builder's push and pop size switches return zero for every other opcode.
POP_OPCODES = frozenset((
    'POP16r', 'POP16rmm', 'POP16rmr', 'POP32r', 'POP32rmm', 'POP32rmr', 'POP64r', 'POP64rmm', 'POP64rmr',
    'POPA16', 'POPA32', 'POPDS16', 'POPDS32', 'POPES16', 'POPES32', 'POPF16', 'POPF32', 'POPF64',
    'POPFS16', 'POPFS32', 'POPFS64', 'POPGS16', 'POPGS32', 'POPGS64', 'POPSS16', 'POPSS32',
))
PUSH_OPCODES = frozenset((
    'PUSH16i', 'PUSH16i8', 'PUSH16r', 'PUSH16rmm', 'PUSH16rmr', 'PUSH32i', 'PUSH32i8', 'PUSH32r',
    'PUSH32rmm', 'PUSH32rmr', 'PUSH64i32', 'PUSH64i8', 'PUSH64r', 'PUSH64rmm', 'PUSH64rmr',
    'PUSHA16', 'PUSHA32', 'PUSHCS16', 'PUSHCS32', 'PUSHDS16', 'PUSHDS32', 'PUSHES16', 'PUSHES32',
    'PUSHF16', 'PUSHF32', 'PUSHF64', 'PUSHFS16', 'PUSHFS32', 'PUSHFS64', 'PUSHGS16', 'PUSHGS32',
    'PUSHGS64', 'PUSHSS16', 'PUSHSS32',
))


class InlineInstruction(NamedTuple):
    size: int
    pseudo: bool = False
    returns: bool = False
    tail: bool = False
    calls: bool = False
    push_or_pop: bool = False
    accesses_stack_pointer: bool = False


def inline_candidate_summary(blocks, *, admitted, inline_non_leaf):
    """Summarize owned blocks using encoded sizes and instruction predicates."""
    if not admitted:
        return None
    tail_only = any(
        not row.tail and (
            row.calls and not inline_non_leaf
            or not row.push_or_pop and row.accesses_stack_pointer
        )
        for block in blocks for row in block
    )
    size = sum(row.size for block in blocks for row in block if not row.pseudo)
    if len(blocks) == 1:
        final = next((row for row in reversed(blocks[0]) if not row.pseudo), None)
        if final and final.returns and not final.tail:
            size -= final.size
    return size & 0xFFFFFFFF, tail_only


def inline_call_eligible(
    *, call_or_tail, prime_operands, plain_symbol, callee, entry_ordinal,
    caller, candidate, tail_site, block_count, allow_stack_at_tail,
    ignore_trampolines, trampoline,
):
    """Check a decoded instruction against the current candidate table.

    Each candidate contains its instruction size estimate and a flag that
    restricts it to tail calls. The trampoline predicate includes the single
    owned block and single instruction shape check.
    """
    return (
        call_or_tail and prime_operands == 1 and plain_symbol
        and callee is not None and entry_ordinal == 0 and callee != caller
        and candidate is not None
        and (not candidate[1] or allow_stack_at_tail and tail_site)
        and block_count not in (0, UNKNOWN_COUNT)
        and not (ignore_trampolines and trampoline)
    )


def inline_callee_charge(entry_count, returned_block_count):
    """Return the requested profile count and the remaining callee count."""
    requested = 0 if returned_block_count == UNKNOWN_COUNT else returned_block_count
    if entry_count == UNKNOWN_COUNT:
        return requested, entry_count
    return requested, max(0, entry_count - requested)


def remaining_inline_block_profile(entry_count: int, returned_block_count: int, executions: int,
                                   edges: tuple[tuple[int, int], ...]) -> tuple[int, tuple[tuple[int, int], ...]]:
    """Scale one original callee block and its (count, miss) edges after an inline."""
    requested, _ = inline_callee_charge(entry_count, returned_block_count)
    if not requested or entry_count in (0, UNKNOWN_COUNT):
        return executions, edges
    # The DLL converts both operands to binary64 before subtracting and dividing.
    entry = float(entry_count)
    fraction = (entry - float(min(requested, entry_count))) / entry

    def scale(count: int) -> int:
        value = float(count) * fraction
        # Rounding to 2**64 reaches CVTTSD2SI's indefinite result in this binary.
        return 1 << 63 if value >= 1 << 64 else int(value)

    return (scale(0 if executions == UNKNOWN_COUNT else executions),
            tuple((n if n == UNKNOWN_COUNT else scale(n), m if m == UNKNOWN_COUNT else scale(m)) for n, m in edges))
