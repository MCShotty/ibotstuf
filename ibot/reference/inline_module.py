"""Run iBOT's direct-call inliner on a module of decoded functions."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from itertools import count
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .decoded_call_promotion import annotation_value
from .decoded_module import DecodedFunction, normalize_decoded_function, remove_decoded_nops
from .inline_cfg import ClonedBlocks, clone_multiblock_call, copy_inline_instruction
from .inline_heap import InlineBlockHeap
from .inline_traversal import (
    INDIRECT_BRANCH_OPCODES, InlineInstruction, inline_call_eligible, inline_callee_charge, inline_candidate_summary,
    remaining_inline_block_profile,
)
from .pass_dispatch import DEFAULT_SETTINGS, DispatchResult, PassSite, dispatch_passes
from .x86_shortening import Instruction, prime_operand_count


SYMBOL = 5
TAIL_CALL_TAG = 4
TAIL_CALL_TAGS = (TAIL_CALL_TAG, 5)


class DirectTarget(NamedTuple):
    function: int
    entry_ordinal: int = 0


class InlineOptions(NamedTuple):
    """Constructor defaults for the Intel inliner's traversal and candidate options."""
    top_down: bool = False
    cascade: bool = True
    inline_non_leaf: bool = False
    ignore_trampolines: bool = True
    allow_stack_at_tail: bool = True


class InlineSite(NamedTuple):
    caller: int
    block: int
    location: int
    callee: int
    charged_count: int
    size_change: int


class InlineResult(NamedTuple):
    functions: dict[int, DecodedFunction]
    order: tuple[int, ...]
    heap_pops: tuple[tuple[int, int], ...]
    clones: tuple[InlineSite, ...]


def is_tail_call(instruction: Instruction) -> bool:
    return any(annotation_value(instruction, tag) is not None for tag in TAIL_CALL_TAGS)


def has_indirect_call_targets(instruction: Instruction) -> bool:
    return (instruction.opcode in ("CALL64r", "CALL64m")
            or instruction.opcode == "JMP32r" and is_tail_call(instruction))


def direct_call_target(instruction: Instruction, symbols: Mapping[int, DirectTarget], *,
                       include_tail_calls: bool = False) -> DirectTarget | None:
    """Resolve a direct call or an explicitly requested, tagged direct tail jump."""
    tail = (include_tail_calls and instruction.opcode in ("JMP_1", "JMP_4")
            and is_tail_call(instruction))
    if (instruction.opcode == "CALL64pcrel32" or tail) and prime_operand_count(instruction.operands) == 1:
        kind, symbol = instruction.operands[0]
        if kind == SYMBOL:
            return symbols.get(symbol)
    return None


def call_graph_postorder(outgoing):
    """Intel visits call-graph nodes and their successors in reverse storage order."""
    stack, state, postorder = list(outgoing), {}, []
    while stack:
        address = stack.pop()
        if address not in state:
            state[address] = 1
            stack.append(address)
            stack.extend(target for target in outgoing[address] if target not in state)
        elif state[address] == 1:
            state[address] = 2
            postorder.append(address)
    return postorder


def _function_order(functions, symbols, top_down, indirect_symbols):
    # Intel creates nodes on first encounter while scanning the address-ordered functions and their physical layouts.
    outgoing = {}
    for address in sorted(functions):
        function = functions[address]
        targets = outgoing.setdefault(address, {})
        blocks = {b.label: b for b in function.blocks}
        for label in function.layout:
            for instruction in blocks[label].code:
                target = direct_call_target(instruction, symbols, include_tail_calls=True)
                if target is not None:
                    destinations = (target,)
                elif indirect_symbols is not None and has_indirect_call_targets(instruction):
                    destinations = (symbols[s] for s in indirect_symbols(instruction) if s in symbols)
                else:
                    continue
                for destination in destinations:
                    if destination.function in functions:
                        targets[destination.function] = None
                        outgoing.setdefault(destination.function, {})
    postorder = call_graph_postorder(outgoing)
    order = postorder if top_down else reversed(postorder)
    return tuple(address for address in order if functions[address].eligible and functions[address].has_optimizable_cfg)


def _summary(function, describe, inline_non_leaf=False):
    if not (function.eligible and function.inline_candidate_allowed and function.translatable and not function.excluded):
        return None
    return inline_candidate_summary(
        tuple(tuple(describe(i) for i in b.code) for b in function.blocks), admitted=True, inline_non_leaf=inline_non_leaf,
    )


def _remaining_callee(callee, charged_count):
    charge, left = inline_callee_charge(callee.count, charged_count)
    if not charge or callee.count in (0, UNKNOWN_COUNT):
        return charge, callee
    blocks = []
    for block in callee.blocks:
        counts = tuple((UNKNOWN_COUNT if e.samples is None else e.samples,
                        UNKNOWN_COUNT if e.misses is None else e.misses) for e in block.successors)
        remaining, outgoing = remaining_inline_block_profile(callee.count, charged_count, block.count, counts)
        edges = tuple(replace(e, samples=n if e.samples is not None else None, misses=m if e.misses is not None else None)
                      for e, (n, m) in zip(block.successors, outgoing, strict=True))
        blocks.append(replace(block, count=remaining, successors=edges))
    return charge, replace(callee, count=left, blocks=tuple(blocks))


def _single_block_clone(block, cursor, callee, describe, retained, tail_site):
    body, = callee.blocks
    if body.successors:
        return None
    copied = []
    for row in body.code:
        info = describe(row)
        if not info.pseudo and (tail_site or not info.returns):
            copied.append(copy_inline_instruction(row, retained, lower_tail=info.tail and not tail_site))
    code = (*block.code[:cursor], *copied, *block.code[cursor + 1:])
    return ClonedBlocks((replace(block, code=code),), (block.label,), block.label, cursor + len(copied))


def _label_generator(functions, symbols):
    largest = max((*functions, *symbols, 0))
    for function in functions.values():
        for block in function.blocks:
            largest = max(largest, block.label)
            for row in block.code:
                for kind, symbol in row.operands:
                    if kind == SYMBOL:
                        largest = max(largest, symbol)
    return count(largest + 1).__next__


def inline_decoded_calls(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, top_down: bool = False, cascade: bool = True,
    retained_named_tags: frozenset[int] = frozenset(),
    indirect_symbols: Callable[[Instruction], Sequence[int]] | None = None,
    multiblock: bool = True, ignore_trampolines: bool = True, allow_stack_at_tail: bool = True,
    inline_non_leaf: bool = False,
    on_clone: Callable[[InlineSite, int, Instruction, ClonedBlocks], None] | None = None,
) -> InlineResult:
    """Inline ordinary calls and tagged tail transfers using live profiles.

    The descriptor supplies encoded size and instruction predicates. Named
    annotation IDs refer to NeedOriginalAddress and InlineStack in this module.
    Multiblock clones use logical branch destinations and fresh local symbols.
    """
    current = dict(functions)
    order = _function_order(current, symbols, top_down, indirect_symbols)
    summaries = {addr: _summary(f, describe, inline_non_leaf) for addr, f in current.items()}
    keep = retained_named_tags | {4}
    fresh = _label_generator(current, symbols)
    pops, clones = [], []
    for address in order:
        caller = current[address]
        blocks = {b.label: b for b in caller.blocks}
        layout = list(caller.layout)
        counts = {b.label: b.count for b in caller.blocks}
        heap = InlineBlockHeap(layout, counts)
        while heap:
            label, cursor = heap.pop(), 0
            pops.append((address, label))
            while cursor < len(blocks[label].code):
                block = blocks[label]
                row = block.code[cursor]
                target = direct_call_target(row, symbols, include_tail_calls=True)
                if target is None or target.function not in current:
                    cursor += 1
                    continue
                tail_site = is_tail_call(row)
                callee = current[target.function]
                summary = summaries[target.function]
                sole_body = callee.blocks[0].code if len(callee.blocks) == 1 else ()
                trampoline = len(sole_body) == 1 and sole_body[0].opcode in INDIRECT_BRANCH_OPCODES
                if not inline_call_eligible(
                    call_or_tail=True, prime_operands=1, plain_symbol=True, callee=target.function,
                    entry_ordinal=target.entry_ordinal, caller=address, candidate=summary, tail_site=tail_site,
                    block_count=block.count, allow_stack_at_tail=allow_stack_at_tail,
                    ignore_trampolines=ignore_trampolines, trampoline=trampoline,
                ):
                    cursor += 1
                    continue
                if len(callee.blocks) == 1:
                    result = _single_block_clone(block, cursor, callee, describe, keep, tail_site)
                elif multiblock and all(not b.dynamic_branch or (b.code and is_tail_call(b.code[-1]))
                                        for b in callee.blocks):
                    result = clone_multiblock_call(block, cursor, callee, caller.profile_quality, describe, keep, fresh,
                                                   tail_site=tail_site)
                else:
                    result = None
                if result is None:
                    cursor += 1
                    continue
                for updated in result.updates:
                    blocks[updated.label] = updated
                    counts[updated.label] = updated.count
                layout.extend(b.label for b in result.updates[1:])
                charge, current[target.function] = _remaining_callee(callee, counts[result.resume])
                site = InlineSite(address, label, row.location, target.function, charge, summary[0] - 5)
                clones.append(site)
                if on_clone is not None:
                    on_clone(site, cursor, row, result)
                if cascade:
                    for registered in result.registered:
                        heap.push(registered)
                label, cursor = result.resume, result.cursor
        current[address] = replace(caller, blocks=tuple(blocks.values()), layout=tuple(layout))
        summaries[address] = _summary(current[address], describe, inline_non_leaf)
    return InlineResult(current, order, tuple(pops), tuple(clones))


def inline_single_block_calls(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, top_down: bool = False, cascade: bool = True,
    retained_named_tags: frozenset[int] = frozenset(),
    indirect_symbols: Callable[[Instruction], Sequence[int]] | None = None,
    ignore_trampolines: bool = True, allow_stack_at_tail: bool = True, inline_non_leaf: bool = False,
) -> InlineResult:
    """Inline single-block bodies using the ordinary module inliner."""
    return inline_decoded_calls(functions, symbols, describe, top_down=top_down, cascade=cascade,
                                retained_named_tags=retained_named_tags, indirect_symbols=indirect_symbols, multiblock=False,
                                ignore_trampolines=ignore_trampolines, allow_stack_at_tail=allow_stack_at_tail,
                                inline_non_leaf=inline_non_leaf)


class DispatchedInlining(NamedTuple):
    functions: dict[int, DecodedFunction]
    dispatch: DispatchResult
    inlining: InlineResult | None


def dispatch_decoded_inlining(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], settings: Mapping[str, int] = DEFAULT_SETTINGS, *,
    top_down: bool = False, cascade: bool = True, retained_named_tags: frozenset[int] = frozenset(),
    indirect_symbols: Callable[[Instruction], Sequence[int]] | None = None,
    ignore_trampolines: bool = True, allow_stack_at_tail: bool = True, inline_non_leaf: bool = False,
    on_pass: Callable[[PassSite, Mapping[int, DecodedFunction]], None] | None = None,
    additional_workers: Mapping[str, Callable[[dict[int, DecodedFunction]], dict[int, DecodedFunction]]] | None = None,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
) -> DispatchedInlining:
    """Run NOP removal, both CFG cleanups and ordinary direct inlining in module dispatch order.

    The callback observes the module after each enabled site, including sites
    without an implementation in this composition. Blocks carry decoded code,
    fallthrough edges and both owned and physical order across all four stages.
    """
    current, inlining = dict(functions), None

    def run(site, relativizer):
        nonlocal current, inlining
        if site.name == "RemoveNops":
            current = {address: remove_decoded_nops(f) for address, f in current.items()}
        elif site.name == "NormalizeCFG":
            current = {a: normalize_decoded_function(f, block_symbols[a] if block_symbols is not None else None)
                       for a, f in current.items()}
        elif site.name == "AngelFireInliner":
            inlining = inline_decoded_calls(current, symbols, describe, top_down=top_down, cascade=cascade,
                                            retained_named_tags=retained_named_tags, indirect_symbols=indirect_symbols,
                                            ignore_trampolines=ignore_trampolines, allow_stack_at_tail=allow_stack_at_tail,
                                            inline_non_leaf=inline_non_leaf)
            current = inlining.functions
        elif additional_workers is not None and site.name in additional_workers:
            current = additional_workers[site.name](current)
        if on_pass is not None:
            on_pass(site, current)

    dispatch = dispatch_passes(run, settings)
    return DispatchedInlining(current, dispatch, inlining)
