"""Callsite admission and post-clone accounting for the Intel inliner."""

from .control_flow import UNKNOWN_COUNT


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
