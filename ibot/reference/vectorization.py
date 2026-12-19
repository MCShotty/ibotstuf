"""Opcode rules for the Intel AngelFire forward vectorizer."""

from collections import Counter
from collections.abc import Set
from typing import NamedTuple


SIGNATURE_OPCODES = (
    0x301B, 0x2F28, 0x2D9F, 0x2115, 0x4BA0, 0x2089, 0x301D,
    0x2D9E, 0x454, 0x1416, 0x1E2C, 0x1C7B, 0x9FC,
)
PACKED_OPCODES = frozenset({
    0x13CD, 0x18B0, 0x1C7B, 0x1DE3, 0x203D, 0x20CB, 0x2E8B, 0x2FD3, 0x2FD4, 0x4B57,
})
WIDTH_SENSITIVE_STORE = 0x2EC4


class CandidateInstruction(NamedTuple):
    opcode: int
    is_call: bool = False
    callee: int | None = None


class LoopSelection(NamedTuple):
    blocks: tuple[int, ...]
    histograms: tuple[tuple[tuple[int, int], ...], ...]
    callee_checks: tuple[tuple[bool, int], ...]


def matches_loop_opcode_signature(opcodes: Set[int]) -> bool:
    return all(opcode in opcodes or opcode - 1 in opcodes for opcode in SIGNATURE_OPCODES)


def classify_packed_opcode(opcode: int, width: int) -> int:
    if opcode in PACKED_OPCODES:
        return 0
    if opcode == WIDTH_SENSITIVE_STORE and width == 8:
        return 1
    return -1


def select_loop_candidates(bodies, predecessors, owned_order, eligible, recheck_eligible):
    """Screen self-predecessor occurrences in owned block order."""
    candidates = [block for block in owned_order for pred in predecessors[block] if pred == block]
    histogram, callees = Counter(), set()
    call_count = 0
    screened, histograms, callee_checks = [], [], []
    for block in candidates:
        completed = True
        for opcode, is_call, callee in bodies[block]:
            if is_call:
                if callee is None or callee == 0:
                    completed = False
                    break
                callees.add(callee)
                call_count += 1
                callee_checks.append((False, callee))
                if callee not in eligible:
                    completed = False
                    break
            histogram[opcode] += 1
        if len(callees) == 1 and call_count == 3:
            histograms.append(tuple(sorted(histogram.items())))
            if completed and matches_loop_opcode_signature(histogram.keys()):
                screened.append(block)
    admitted = []
    for block in screened:
        for _, is_call, callee in bodies[block]:
            if is_call:
                callee_checks.append((True, callee))
                if callee not in recheck_eligible:
                    break
        else:
            admitted.append(block)
    return LoopSelection(tuple(admitted), tuple(histograms), tuple(callee_checks))


def collect_abstract_groups(successors, predecessors, owned_order, alternate_entries):
    """Reproduce the vectorizer's forward postorder and reverse-edge grouping."""
    if not owned_order:
        return ()
    entries = {*alternate_entries, owned_order[0]}
    pending = [block for block in owned_order if not predecessors[block] or block in entries]
    queued = set(pending)
    finished, postorder = set(), []
    while pending:
        block = pending[-1]
        child = next((target for target in successors[block] if target not in queued and target not in finished), None)
        if child is not None:
            pending.append(child)
            queued.add(child)
        else:
            pending.pop()
            queued.remove(block)
            finished.add(block)
            postorder.append(block)

    assigned, groups = set(), []
    for seed in reversed(postorder):
        if seed in assigned:
            continue
        assigned.add(seed)
        pending = [seed]
        group = [seed]
        while pending:
            block = pending.pop()
            for parent in predecessors[block]:
                if parent not in assigned:
                    pending.append(parent)
                    assigned.add(parent)
                    group.append(parent)
        groups.append(tuple(group))
    return tuple(groups)
