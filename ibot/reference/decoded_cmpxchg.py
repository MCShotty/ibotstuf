"""Recover Intel's single-block compare-exchange retry loops with a known accumulator."""

from dataclasses import dataclass, replace

from .control_flow import UNKNOWN_COUNT, Edge, EdgeKind
from .decoded_call_promotion import REGISTER
from .decoded_module import DecodedBlock
from .guarded_block_layout import JCC, JMP, SYMBOL, fix_guarded_branches
from .inline_module import _label_generator
from .loop_analysis import analyze_natural_loops
from .x86_shortening import IMMEDIATE, Instruction


COMPARE = {'CMPXCHG32rm': 'CMP32mi', 'CMPXCHG64rm': 'CMP64mi32'}
EAX, RAX = 22, 51
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
CONSTANT_MOVES = {'MOV32ri': (EAX, MASK32), 'MOV64ri': (RAX, MASK64)}


@dataclass(frozen=True, slots=True)
class _Retry:
    initializer: Instruction
    comparison: Instruction
    locked: tuple[Instruction, ...]
    fail: Edge
    success: Edge


def _accumulator_constant(row):
    if row.opcode == 'XOR32rr' and row.operands[:3] == ((REGISTER, EAX),) * 3:
        return 0
    if row.opcode in CONSTANT_MOVES:
        register, mask = CONSTANT_MOVES[row.opcode]
        if row.operands[0] == (REGISTER, register) and row.operands[1][0] == IMMEDIATE:
            return row.operands[1][1] & mask
    return None


def _full_register_compare(row):
    if row.opcode == 'CMP64i32':
        immediate = row.operands[0]
    elif row.opcode in ('CMP64ri8', 'CMP64ri32') and row.operands[0] == (REGISTER, RAX):
        immediate = row.operands[1]
    else:
        return None
    if immediate[0] == IMMEDIATE:
        return immediate[1] & MASK32
    return None


def _direct_retry(block):
    code = block.code[:-1] if block.code and block.code[-1].opcode in JMP else block.code
    if len(code) not in (4, 5) or len(block.successors) != 2:
        return None
    initializer, lock, exchange = code[:3]
    branch = code[-1]
    if lock.opcode != 'LOCK_PREFIX' or exchange.opcode not in COMPARE or branch.opcode not in JCC:
        return None
    value = _accumulator_constant(initializer)
    if value is None:
        return None
    if len(code) == 5 and (exchange.opcode != 'CMPXCHG64rm' or _full_register_compare(code[3]) != value):
        return None
    taken, fall = block.successors
    cond = branch.operands[1][1]
    if cond == 5 and taken.target == block.label and fall.target != block.label:
        fail, success = taken, fall
    elif cond == 4 and fall.target == block.label and taken.target != block.label:
        fail, success = fall, taken
    else:
        return None
    immediate = ((value + (1 << 31)) & MASK32) - (1 << 31)
    # Intel emits a signed imm32 even when narrowing a full-width expected value changes equality.
    if exchange.opcode == 'CMPXCHG64rm' and (immediate & MASK64) != value:
        return None
    comparison = Instruction(COMPARE[exchange.opcode], 0, 0, (*exchange.operands[:5], (IMMEDIATE, immediate)))
    return _Retry(initializer, comparison, code[1:], fail, success)


def _install(fn, block, plan, peek, retry, fragments):
    mismatch = Instruction('JCC_1', 0, 0, ((SYMBOL, peek), (IMMEDIATE, 5)))
    peek_block = DecodedBlock(peek, (plan.initializer, plan.comparison, mismatch), UNKNOWN_COUNT,
                              (replace(plan.fail, target=peek, kind=EdgeKind.TAKEN),
                               replace(plan.success, target=retry, kind=EdgeKind.FALLTHROUGH)))
    retry_edges = tuple(replace(e, target=peek) if e.target == block.label else e for e in block.successors)
    retry_block = DecodedBlock(retry, plan.locked, UNKNOWN_COUNT, retry_edges)
    original = tuple(replace(b, successors=tuple(replace(e, target=peek) if e.target == block.label else e
                                                 for e in b.successors)) if b.label != block.label else b for b in fn.blocks)
    fragments[peek] = fragments[retry] = fragments[block.label]
    return fix_guarded_branches(replace(fn, blocks=(*original, peek_block, retry_block), layout=(*fn.layout, peek, retry)),
                                fragments=fragments)


def apply_direct_retry_loops(functions, symbols, fragments, threshold):
    """Apply the natural-loop profile gate and preserve full-width equality when emitting a peek."""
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
