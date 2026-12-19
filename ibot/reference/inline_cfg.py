"""Copy a returning callee into the caller's decoded control-flow graph."""

from collections.abc import Callable
from dataclasses import replace
from typing import NamedTuple

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_module import DecodedBlock, DecodedFunction
from .inline_traversal import INDIRECT_BRANCH_OPCODES, InlineInstruction
from .x86_shortening import ANNOTATION_MARKER, Instruction, prime_operand_count


SYMBOL = 5
TAIL_TO_CALL = {"JMP_4": "CALL64pcrel32", "JMP32r": "CALL64r", "JMP32m": "CALL64m"}


def copy_inline_instruction(row: Instruction, retained_tags: frozenset[int], *, lower_tail: bool = False) -> Instruction:
    if lower_tail and row.opcode in TAIL_TO_CALL:
        row = row._replace(opcode=TAIL_TO_CALL[row.opcode])
        retained_tags = retained_tags - {4}
    end = prime_operand_count(row.operands)
    if end == len(row.operands) or row.operands[end][0] != ANNOTATION_MARKER:
        return row
    tail = tuple(op for op in row.operands[end + 1:] if ((op[1] >> 56) & 0xFF) in retained_tags)
    return row._replace(operands=(*row.operands[:end + 1], *tail))


class ClonedBlocks(NamedTuple):
    updates: tuple[DecodedBlock, ...]   # Changed call block followed by allocations in creation order.
    registered: tuple[int, ...]        # Cascade queue insertion order.
    resume: int
    cursor: int


def _scale_clone_count(word: int, fraction: float) -> int:
    value = float(word) * fraction
    # The x86 conversion returns the indefinite signed value on overflow.
    return 1 << 63 if value >= 1 << 64 else int(value)


def _local_branch(row, successors, labels):
    if row.opcode not in ("JCC_1", "JCC_4", "JMP_1", "JMP_4") or not row.operands:
        return row
    kind, target = row.operands[0]
    if kind != SYMBOL:
        return row
    if target not in labels:
        # Some decoded inputs keep MC symbol identities separate from CFG labels.
        role = EdgeKind.TAKEN if row.opcode.startswith("JCC") else (
            EdgeKind.FALLTHROUGH if len(successors) == 2 else EdgeKind.JUMP)
        target = next((e.target for e in successors if e.kind == role), None)
    if target not in labels:
        return row
    return row._replace(operands=((SYMBOL, labels[target]), *row.operands[1:]))


def clone_multiblock_call(
    block: DecodedBlock, index: int, callee: DecodedFunction, caller_quality: float,
    describe: Callable[[Instruction], InlineInstruction], retained_tags: frozenset[int], new_label: Callable[[], int],
    *, tail_site: bool = False,
) -> ClonedBlocks:
    """Clone a multiblock callee, preserving the caller's live scan cursor.

    Caller and callee use their decoded primary entry. Candidate and call-site
    admission precede this operation. Block symbols for newly cloned local branches
    are the new block labels. Outgoing edge order follows the callee's logical CFG.
    """
    incoming = {edge.target for source in callee.blocks for edge in source.successors}
    sources = [b for b in callee.blocks if b.label == callee.entry or b.label in incoming]
    prefix, suffix = block.code[:index], block.code[index + 1:]
    entry = new_label() if prefix and callee.entry in incoming else block.label
    if suffix:
        continuation = new_label()
    elif len(block.successors) == 1:
        continuation = block.successors[0].target
    else:
        continuation = next((e.target for e in block.successors if e.target == 0), None)

    labels = {b.label: entry if b.label == callee.entry else new_label() for b in sources}
    full_source = callee.profile_quality == 1.0 and callee.count != UNKNOWN_COUNT
    full_caller = caller_quality == 1.0
    fraction = float(block.count) / float(callee.count) if callee.count not in (0, UNKNOWN_COUNT) else 0.0

    def edge_word(word):
        if not (full_source and full_caller):
            return 0
        return word if word in (None, UNKNOWN_COUNT) else _scale_clone_count(word, fraction)

    copies = {}
    if entry != block.label:
        copies[block.label] = replace(block, code=prefix, successors=(Edge(entry, EdgeKind.FALLTHROUGH, block.count, 0),))
        prefix = ()
    for source in sources:
        label = labels[source.label]
        rows = []
        for row in source.code:
            info = describe(row)
            if not info.pseudo and (tail_site or not info.returns):
                copied = copy_inline_instruction(row, retained_tags, lower_tail=info.tail and not tail_site)
                rows.append(copied if info.tail else _local_branch(copied, source.successors, labels))
        count = source.count if full_source else block.count
        if count == UNKNOWN_COUNT:
            count = 0
        if full_caller:
            count = _scale_clone_count(count, fraction)
        if label == entry:
            count = block.count
        edges = tuple(replace(e, target=labels[e.target], samples=edge_word(e.samples), misses=edge_word(e.misses))
                      for e in source.successors)
        if not tail_site and not edges and continuation is not None and (not rows or rows[-1].opcode != "INT3"):
            edges = (Edge(continuation, EdgeKind.FALLTHROUGH, count, 0),)
        code = (*prefix, *rows) if label == entry else tuple(rows)
        indirect = source.dynamic_branch and bool(code) and code[-1].opcode in INDIRECT_BRANCH_OPCODES
        copies[label] = DecodedBlock(label, code, count, edges, indirect)

    allocations = [entry] if entry != block.label else []
    registered = [entry]
    if suffix:
        copies[continuation] = replace(block, label=continuation, code=suffix)
        registered.append(continuation)
        allocations.append(continuation)
    other_labels = [labels[b.label] for b in sources if b.label != callee.entry]
    registered.extend(other_labels)
    allocations.extend(other_labels)
    updates = tuple(copies[label] for label in (block.label, *allocations))
    if continuation is not None:
        return ClonedBlocks(updates, tuple(registered), continuation, 0)
    return ClonedBlocks(updates, tuple(registered), entry, len(copies[entry].code))
