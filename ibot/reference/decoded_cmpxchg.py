"""Recover the direct zero-accumulator form of Intel's compare-exchange retry-loop rewrite."""

from dataclasses import replace

from .control_flow import UNKNOWN_COUNT, EdgeKind
from .decoded_call_promotion import REGISTER
from .decoded_module import DecodedBlock
from .guarded_block_layout import JCC, JMP, SYMBOL, fix_guarded_branches
from .inline_module import _label_generator
from .loop_analysis import analyze_natural_loops
from .x86_shortening import IMMEDIATE, Instruction


COMPARE = {'CMPXCHG32rm': 'CMP32mi', 'CMPXCHG64rm': 'CMP64mi32'}
EAX = 22


def _direct_retry(block):
    code = block.code[:-1] if block.code and block.code[-1].opcode in JMP else block.code
    if len(code) != 4 or len(block.successors) != 2:
        return None
    zero, lock, exchange, branch = code
    if (zero.opcode != 'XOR32rr' or zero.operands[:3] != ((REGISTER, EAX),) * 3
            or lock.opcode != 'LOCK_PREFIX' or exchange.opcode not in COMPARE or branch.opcode not in JCC):
        return None
    taken, fall = block.successors
    cond = branch.operands[1][1]
    if cond == 5 and taken.target == block.label and fall.target != block.label:
        return zero, lock, exchange, branch, taken, fall
    if cond == 4 and fall.target == block.label and taken.target != block.label:
        return zero, lock, exchange, branch, fall, taken
    return None


def _install(fn, block, plan, peek, retry, fragments):
    zero, lock, exchange, branch, fail, success = plan
    compare = Instruction(COMPARE[exchange.opcode], 0, 0, (*exchange.operands[:5], (IMMEDIATE, 0)))
    mismatch = Instruction('JCC_1', 0, 0, ((SYMBOL, peek), (IMMEDIATE, 5)))
    peek_block = DecodedBlock(peek, (zero, compare, mismatch), UNKNOWN_COUNT,
                              (replace(fail, target=peek, kind=EdgeKind.TAKEN),
                               replace(success, target=retry, kind=EdgeKind.FALLTHROUGH)))
    retry_edges = tuple(replace(e, target=peek) if e.target == block.label else e for e in block.successors)
    retry_block = DecodedBlock(retry, (lock, exchange, branch), UNKNOWN_COUNT, retry_edges)
    original = tuple(replace(b, successors=tuple(replace(e, target=peek) if e.target == block.label else e
                                                 for e in b.successors)) if b.label != block.label else b for b in fn.blocks)
    fragments[peek] = fragments[retry] = fragments[block.label]
    return fix_guarded_branches(replace(fn, blocks=(*original, peek_block, retry_block), layout=(*fn.layout, peek, retry)),
                                fragments=fragments)


def apply_direct_retry_loops(functions, symbols, fragments, threshold):
    """Use the original natural-loop profile gate on single-block zero-accumulator retries."""
    fresh = _label_generator(functions, symbols)
    result, added = dict(functions), []
    for rva, original in sorted(functions.items()):
        if not any(row.opcode in COMPARE for block in original.blocks for row in block.code):
            continue
        counts = {b.label: b.count for b in original.blocks}
        analysis = analyze_natural_loops(original.control_flow(), counts, original.count, original.profile_quality)
        pending = list(analysis.roots)
        fn = original
        while pending:
            loop = pending.pop()
            pending.extend(loop.children)
            if len(loop.blocks) != 1 or loop.blocks[0] == fn.entry:
                continue
            backedges = loop.counts[0]
            if threshold and (backedges == UNKNOWN_COUNT or backedges < threshold):
                continue
            block = next(b for b in fn.blocks if b.label == loop.blocks[0])
            plan = _direct_retry(block)
            if plan is not None:
                peek, retry = fresh(), fresh()
                fn = _install(fn, block, plan, peek, retry, fragments[rva])
                added.append((rva, block.label, peek, retry, backedges))
        result[rva] = fn
    return result, tuple(added)
