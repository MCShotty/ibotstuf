"""Run iBOT's ordinary direct-call inlining on decoded, single-block returning callees."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from .decoded_module import DecodedFunction, normalize_decoded_function, remove_decoded_nops
from .inline_heap import InlineBlockHeap
from .inline_traversal import (
    InlineInstruction, inline_call_eligible, inline_callee_charge, inline_candidate_summary, remaining_inline_block_profile,
)
from .pass_dispatch import DEFAULT_SETTINGS, DispatchResult, PassSite, dispatch_passes
from .x86_shortening import ANNOTATION_MARKER, Instruction, prime_operand_count


SYMBOL = 5


class DirectTarget(NamedTuple):
    function: int
    entry_ordinal: int = 0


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


def direct_call_target(instruction: Instruction, symbols: Mapping[int, DirectTarget]) -> DirectTarget | None:
    """Resolve a direct call with one plain-symbol operand, ignoring trailing annotations."""
    if instruction.opcode == "CALL64pcrel32" and prime_operand_count(instruction.operands) == 1:
        kind, symbol = instruction.operands[0]
        if kind == SYMBOL:
            return symbols.get(symbol)
    return None


def _function_order(functions, symbols, top_down, indirect_symbols):
    # Intel creates nodes on first encounter while scanning the address-ordered functions and their physical layouts.
    outgoing = {}
    for address in sorted(functions):
        function = functions[address]
        targets = outgoing.setdefault(address, {})
        blocks = {b.label: b for b in function.blocks}
        for label in function.layout:
            for instruction in blocks[label].code:
                target = direct_call_target(instruction, symbols)
                if target is not None:
                    destinations = (target,)
                elif indirect_symbols is not None and instruction.opcode in ("CALL64r", "CALL64m"):
                    destinations = (symbols[s] for s in indirect_symbols(instruction) if s in symbols)
                else:
                    continue
                for destination in destinations:
                    if destination.function in functions:
                        targets[destination.function] = None
                        outgoing.setdefault(destination.function, {})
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
    order = postorder if top_down else reversed(postorder)
    return tuple(address for address in order if functions[address].eligible)


def _summary(function, describe):
    return inline_candidate_summary(
        tuple(tuple(describe(i) for i in b.code) for b in function.blocks),
        admitted=function.eligible, inline_non_leaf=False,
    )


def _copy_instruction(row, retained_tags):
    end = prime_operand_count(row.operands)
    if end == len(row.operands) or row.operands[end][0] != ANNOTATION_MARKER:
        return row
    tail = tuple(op for op in row.operands[end + 1:] if ((op[1] >> 56) & 0xFF) in retained_tags)
    return row._replace(operands=(*row.operands[:end + 1], *tail))


def inline_single_block_calls(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, top_down: bool = False, cascade: bool = True,
    retained_named_tags: frozenset[int] = frozenset(),
    indirect_symbols: Callable[[Instruction], Sequence[int]] | None = None,
) -> InlineResult:
    """Inline ordinary calls to returning one-block bodies, using the module's live profile counts.

    Inputs contain resolved plain-symbol references. The descriptor callback supplies
    the encoded size and instruction predicates. The named annotation IDs are those
    assigned to NeedOriginalAddress and InlineStack in the current annotation registry.
    """
    current = dict(functions)
    order = _function_order(current, symbols, top_down, indirect_symbols)
    summaries = {addr: _summary(f, describe) for addr, f in current.items()}
    keep = retained_named_tags | {4}
    pops, clones = [], []
    for address in order:
        caller = current[address]
        blocks = {b.label: b for b in caller.blocks}
        heap = InlineBlockHeap(caller.layout, {b.label: b.count for b in caller.blocks})
        while heap:
            label = heap.pop()
            block = blocks[label]
            pops.append((address, label))
            code = list(block.code)
            cursor = 0
            while cursor < len(code):
                row = code[cursor]
                target = direct_call_target(row, symbols)
                if target is None or target.function not in current:
                    cursor += 1
                    continue
                callee = current[target.function]
                summary = summaries[target.function]
                if not inline_call_eligible(
                    call_or_tail=True, prime_operands=1, plain_symbol=True, callee=target.function,
                    entry_ordinal=target.entry_ordinal, caller=address, candidate=summary, tail_site=False,
                    block_count=block.count, allow_stack_at_tail=True, ignore_trampolines=False, trampoline=False,
                ):
                    cursor += 1
                    continue
                if len(callee.blocks) != 1:
                    cursor += 1
                    continue
                body = callee.blocks[0]
                meaningful = [r for r in body.code if not describe(r).pseudo]
                if body.successors or not meaningful or not describe(meaningful[-1]).returns or any(describe(r).tail for r in meaningful):
                    cursor += 1
                    continue
                copied = tuple(_copy_instruction(r, keep) for r in meaningful if not describe(r).returns)
                code[cursor:cursor + 1] = copied
                cursor += len(copied)
                charge, left = inline_callee_charge(callee.count, block.count)
                remaining, _ = remaining_inline_block_profile(callee.count, block.count, body.count, ())
                current[target.function] = replace(callee, count=left, blocks=(replace(body, count=remaining),))
                clones.append(InlineSite(address, label, row.location, target.function, charge, summary[0] - 5))
                if cascade:
                    heap.push(label)
            blocks[label] = replace(block, code=tuple(code))
        current[address] = replace(caller, blocks=tuple(blocks[b.label] for b in caller.blocks))
        summaries[address] = _summary(current[address], describe)
    return InlineResult(current, order, tuple(pops), tuple(clones))


class DispatchedInlining(NamedTuple):
    functions: dict[int, DecodedFunction]
    dispatch: DispatchResult
    inlining: InlineResult | None


def dispatch_decoded_inlining(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], settings: Mapping[str, int] = DEFAULT_SETTINGS, *,
    top_down: bool = False, cascade: bool = True, retained_named_tags: frozenset[int] = frozenset(),
    indirect_symbols: Callable[[Instruction], Sequence[int]] | None = None,
    on_pass: Callable[[PassSite, Mapping[int, DecodedFunction]], None] | None = None,
    additional_workers: Mapping[str, Callable[[dict[int, DecodedFunction]], dict[int, DecodedFunction]]] | None = None,
) -> DispatchedInlining:
    """Run NOP removal, both CFG cleanups and ordinary one-block inlining in module dispatch order.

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
            current = {address: normalize_decoded_function(f) for address, f in current.items()}
        elif site.name == "AngelFireInliner":
            inlining = inline_single_block_calls(current, symbols, describe, top_down=top_down, cascade=cascade,
                                                 retained_named_tags=retained_named_tags, indirect_symbols=indirect_symbols)
            current = inlining.functions
        elif additional_workers is not None and site.name in additional_workers:
            current = additional_workers[site.name](current)
        if on_pass is not None:
            on_pass(site, current)

    dispatch = dispatch_passes(run, settings)
    return DispatchedInlining(current, dispatch, inlining)
