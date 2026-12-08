"""Apply Intel's ordinary indirect-call promotion and direct inlining to a decoded module."""

from collections.abc import Callable, Collection, Mapping
from dataclasses import replace
from itertools import count
from typing import NamedTuple

from .callsite_selection import CallSite, CallSiteProfile, HotCallSites, plan_profiled_calls
from .control_flow import UNKNOWN_COUNT
from .decoded_call_promotion import annotation_value, call_scratch_register, rewrite_profiled_call, set_annotation
from .decoded_jump_promotion import rank_jump_table_targets, rewrite_jump_table_indices, selected_index_guards
from .decoded_block_layout import place_profiled_blocks
from .decoded_function_order import DecodedOrder, order_decoded_functions
from .decoded_liveness import EFLAGS
from .decoded_module import DecodedFunction
from .guarded_block_layout import fix_guarded_branches
from .inline_module import DirectTarget, DispatchedInlining, dispatch_decoded_inlining
from .inline_traversal import InlineInstruction
from .pass_dispatch import DEFAULT_SETTINGS, PassSite
from .promotion import (JUMP_TABLE_SCRATCH_REGISTERS, CallProfileEntry, PromotionOptions, block_admits_promotion,
                        call_promotion_candidates, select_jump_table_register)
from .x86_shortening import ANNOTATION_MARKER, Instruction, prime_operand_count


class PromotionTags(NamedTuple):
    call_profile: int
    do_icp: int
    original_address: int
    by_target_or_index: int
    jt_index_by_target: int


class SourceCall(NamedTuple):
    function: int
    block: int
    index: int


class BoundIndexJump(NamedTuple):
    """One classified PIC dispatch. Locations identify the fetches that can move to its fallback."""
    case_labels: tuple[int, ...]
    index_register: int
    fetch_locations: tuple[int, ...] = ()
    symbol_order: Mapping[int, int] | None = None


class ModuleCallPromotion(NamedTuple):
    functions: dict[int, DecodedFunction]
    selection: HotCallSites
    targets: dict[SourceCall, tuple[CallProfileEntry, ...]]
    generated: dict[SourceCall, tuple[int, ...]]


def promote_module_calls(
    functions: Mapping[int, DecodedFunction], profiles: Mapping[int, tuple[CallProfileEntry, ...]],
    tags: PromotionTags, *, percentage: int | None = None, original_calls: bool = False, relative: bool = False,
    options: PromotionOptions = PromotionOptions(),
    index_jumps: Mapping[tuple[int, int], BoundIndexJump] | None = None,
    jump_live_out: Callable[[DecodedFunction, int], Collection[int]] | None = None,
) -> ModuleCallPromotion:
    """Rank profiled calls and bound PIC dispatches together, then apply their respective target selectors.

    Source coordinates refer to owned blocks and instruction indices at entry.
    Generated labels are fresh across the module. Equal-weight sites share
    the cutoff, independent of the concrete allocation addresses used to break ties.
    Bound tables are keyed by function and original instruction location. An empty
    fetch list leaves the table lookup ahead of the guards. The PE path supplies the original unrefined
    live-out set for the current terminal jump, including earlier rewrites to the function.
    """
    locations, candidates = {}, {}
    jumps, jump_weights = {}, {}
    largest = max((*functions, 0))
    ordinal = 0
    for address in sorted(functions):
        function = functions[address]
        for block in function.blocks:
            largest = max(largest, block.label)
            for index, row in enumerate(block.code):
                for kind, operand in row.operands:
                    if kind == 5:
                        largest = max(largest, operand)
                ordinal += 1
                if not function.eligible or function.count == UNKNOWN_COUNT:
                    continue
                site = CallSite(address, ordinal)
                if row.opcode == "JMP64r" and index_jumps and (address, row.location) in index_jumps:
                    if index + 1 != len(block.code):
                        raise ValueError("Expected the bound jump table at the end of its block")
                    bound = index_jumps[address, row.location]
                    edges = {e.target: (UNKNOWN_COUNT if e.samples is None else e.samples,
                                        UNKNOWN_COUNT if e.misses is None else e.misses) for e in reversed(block.successors)}
                    ranked = rank_jump_table_targets(bound.case_labels, edges, symbol_order=bound.symbol_order)
                    jumps[site] = (SourceCall(address, block.label, index), bound, ranked)
                    jump_weights[site] = sum(t.count for t in ranked) & UNKNOWN_COUNT
                if row.opcode not in ("CALL64r", "CALL64m"):
                    continue
                annotation = annotation_value(row, tags.call_profile)
                if annotation is None:
                    continue
                entries = profiles[annotation]
                for entry in entries:
                    largest = max(largest, entry.symbol)
                locations[site] = SourceCall(address, block.label, index)
                candidates[site] = CallSiteProfile(block.count, entries)
    selection, plans = plan_profiled_calls(functions, candidates, percentage=percentage, original_calls=original_calls,
                                          jump_table_weights=jump_weights, options=options)
    labels = count(largest + 1)
    current = dict(functions)
    split = {}
    generated = {}
    for site, location in locations.items():
        address, original_block, source_index = location
        function = current[address]
        # A previous rewrite in this block moved the unprocessed suffix to its continuation.
        label, consumed = split.get((address, original_block), (original_block, 0))
        index = source_index - consumed
        position = next(i for i, b in enumerate(function.blocks) if b.label == label)
        block = function.blocks[position]
        row = block.code[index]
        original = row
        if site in selection.marked:
            row = set_annotation(row, tags.do_icp, 1)
        ranked = call_promotion_candidates(candidates[site].entries, original_calls=original_calls)
        total = sum(target.count for target in ranked) & UNKNOWN_COUNT
        if total and selection.admits(site) and block_admits_promotion(block.count, options.minimum_block_count):
            if not options.use_mispredicts:
                row = set_annotation(row, tags.by_target_or_index, 0)
            if plans[site]:
                row = set_annotation(row, tags.jt_index_by_target, 0)
        if row != original:
            marked = replace(block, code=(*block.code[:index], row, *block.code[index + 1:]))
            function = replace(function, blocks=(*function.blocks[:position], marked, *function.blocks[position + 1:]))
        if plans[site] and call_scratch_register(row) is not None:
            new = tuple(next(labels) for _ in range(2 * len(plans[site]) + 1))
            function = rewrite_profiled_call(function, label, index, ranked, len(plans[site]), new,
                                             relative=relative, call_profile_tag=tags.call_profile,
                                             original_address_tag=tags.original_address)
            split[address, original_block] = new[-1], source_index + 1
            generated[location] = new
        current[address] = function
    for site, (location, bound, ranked) in jumps.items():
        address, original_block, _ = location
        function = current[address]
        label, _ = split.get((address, original_block), (original_block, 0))
        position = next(i for i, b in enumerate(function.blocks) if b.label == label)
        block = function.blocks[position]
        if site in selection.marked:
            jump = set_annotation(block.code[-1], tags.do_icp, 1)
            block = replace(block, code=(*block.code[:-1], jump))
            function = replace(function, blocks=(*function.blocks[:position], block, *function.blocks[position + 1:]))
        if selection.admits(site) and block_admits_promotion(block.count, options.minimum_block_count):
            groups, guards = selected_index_guards(ranked, jump_weights[site], options)
            if guards and jump_live_out is not None:
                live = jump_live_out(function, label)
                if EFLAGS in live:
                    guards = 0
                elif options.use_mispredicts:
                    jump = block.code[-1]
                    used = {reg for kind, reg in jump.operands[:prime_operand_count(jump.operands)] if kind == 1}
                    _, by_target = select_jump_table_register(bound.index_register, used, live,
                                                              JUMP_TABLE_SCRATCH_REGISTERS, by_target=False)
                    # The miss selector preserves this mode. The default target-address guard option is off.
                    if by_target:
                        guards = 0
            if guards and bound.index_register:
                new = tuple(next(labels) for _ in range(guards))
                fetch = () if options.use_mispredicts else tuple(
                    i for i, row in enumerate(block.code[:-1]) if row.location in bound.fetch_locations)
                function = rewrite_jump_table_indices(function, label, ranked, groups, new,
                                                      index_register=bound.index_register, fetch_rows=fetch)
                generated[location] = new
        current[address] = function
    # Each successful rewrite reruns liveness on this function. Erasing the
    # temporary annotation at pass exit leaves its MC operand delimiter.
    for address in {site.function for site in generated}:
        function = current[address]
        blocks = []
        for block in function.blocks:
            code = tuple(row._replace(operands=(*row.operands, (ANNOTATION_MARKER, 0)))
                         if prime_operand_count(row.operands) == len(row.operands) else row for row in block.code)
            blocks.append(replace(block, code=code))
        current[address] = replace(function, blocks=tuple(blocks))
    return ModuleCallPromotion(current, selection, {locations[site]: entries for site, entries in plans.items()}, generated)


class DispatchedPromotion(NamedTuple):
    module: DispatchedInlining
    promotion: ModuleCallPromotion | None


def dispatch_promoted_inlining(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], profiles: Mapping[int, tuple[CallProfileEntry, ...]],
    tags: PromotionTags, settings: Mapping[str, int] = DEFAULT_SETTINGS, *, percentage: int | None = None,
    options: PromotionOptions = PromotionOptions(),
    original_calls: bool = False, top_down: bool = False, cascade: bool = True, with_block_layout: bool = False,
    index_jumps: Mapping[tuple[int, int], BoundIndexJump] | None = None,
    retained_named_tags: frozenset[int] = frozenset(),
    excluded_from_output: Collection[int] = (),
    on_pass: Callable[[PassSite, Mapping[int, DecodedFunction]], None] | None = None,
    on_function_order: Callable[[DecodedOrder], None] | None = None,
) -> DispatchedPromotion:
    """Run promotion and inlining, optionally placing blocks and reporting the default HFSort ordering."""
    promotion = None

    def promote(module):
        nonlocal promotion
        promotion = promote_module_calls(module, profiles, tags, percentage=percentage, original_calls=original_calls,
                                         relative=bool(settings.get("StaticBT", 0) & 0xff), index_jumps=index_jumps,
                                         options=options)
        return promotion.functions

    def profile_entries(row):
        annotation = annotation_value(row, tags.call_profile)
        return () if annotation is None else profiles[annotation]

    def indirect_symbols(row):
        return tuple(entry.symbol for entry in profile_entries(row) if entry.symbol)

    def order_functions(module):
        on_function_order(order_decoded_functions(module, symbols, describe, indirect_profiles=profile_entries,
                                                 excluded_from_output=excluded_from_output))
        return module

    workers = {"IndirectCallPromotion": promote}
    if on_function_order is not None:
        workers["ReorderFunctions"] = order_functions
    if with_block_layout:
        workers["ReorderBasicBlocks"] = lambda module: {a: place_profiled_blocks(f, describe) for a, f in module.items()}
        workers["FixupBranches"] = lambda module: {a: fix_guarded_branches(f) for a, f in module.items()}
    result = dispatch_decoded_inlining(functions, symbols, describe, settings, top_down=top_down, cascade=cascade,
                                       retained_named_tags=retained_named_tags | {tags.original_address},
                                       indirect_symbols=indirect_symbols, on_pass=on_pass,
                                       additional_workers=workers)
    return DispatchedPromotion(result, promotion)
