"""Build and optimize a selected AMD64 graph with the recovered image-relative switch and promotion rules."""

from dataclasses import replace
from functools import cache

from ..reference.decoded_call_promotion import annotation_value
from ..reference.decoded_jump_promotion import movable_index_fetches
from ..reference.decoded_liveness import primary_register_summaries, raw_block_live_out
from ..reference.indirect_call_module import BoundIndexJump, PromotionTags, promote_module_calls
from ..reference.inline_module import InlineOptions
from ..reference.ntstore import NTSTORE_COUNT_THRESHOLD
from ..reference.prefetch import PrefetchPolicy
from ..reference.promotion import PromotionOptions, block_admits_promotion
from ..reference.vector_lift_operands import llvm_lift_tables
from .decoded_dispatch_inputs import SourceBlock
from .decoded_dispatch_pipeline import indirect_transfer_sites, predict_decoded
from .llvm19_mc import instruction_flags, register_aliases, register_subregisters
from .pe_profile_intake import CALL_PROFILE, PIC_LEA, PIC_RELATED, SOURCE_TAGS, assemble, import_slots


def build_graph(module, scanned, layout, loaded):
    tables = {pc: (t.owner, t.address, t.targets) for pc, t in layout.tables.items()}
    return assemble(layout.groups, layout.edges, tables, layout.tables, layout.functions, scanned.outgoing,
                    import_slots(module), layout.opcodes, loaded,
                    evidence=dict(selected_functions=len(layout.groups)), range_updates=len(scanned.flow.updates))


def bound_promotions(functions, source):
    bound = {}
    for rva, fn in functions.items():
        labels = set(fn.layout)
        tables = []
        for block in fn.blocks:
            if not block.code:
                continue
            jump = block.code[-1]
            table = source.image_switches.get(jump.location)
            if table is None:
                continue
            load, = (row for row in block.code if row.location == table.load)
            kind, index_register = load.operands[3]
            assert kind == 1
            movable = movable_index_fetches(block.code, PIC_RELATED, PIC_LEA, always_move_lea=True)
            bound[rva, jump.location] = BoundIndexJump(tuple(t if t in labels else 0 for t in table.targets),
                                                       index_register, tuple(block.code[i].location for i in movable))
            tables.append(table)
        if tables:
            targets = {label for table in tables for label in table.targets}
            # Local direct branches acquire symbols during disassembly. Table binding then visits the slots.
            order = {}
            for block in source.functions[rva].blocks:
                for row in block.code:
                    if row.operands and row.operands[0][0] == 5 and row.operands[0][1] in targets:
                        order.setdefault(row.operands[0][1], len(order))
            for table in sorted(tables, key=lambda t: t.address):
                for label in table.targets:
                    order.setdefault(label, len(order))
                bound[rva, table.jump] = bound[rva, table.jump]._replace(symbol_order=order)
    return bound


def promotion_liveness(functions, source, tool):
    @cache
    def tables():
        _, descriptors = llvm_lift_tables(tool)
        _, aliases = register_aliases(tool)
        flags = instruction_flags(tool)
        primary = primary_register_summaries(functions, source.symbols, descriptors, aliases, flags,
                                             indirect_profiles=source.profile_entries)
        summaries = {symbol: primary.get(target.function, frozenset()) for symbol, target in source.symbols.items()}
        return descriptors, aliases, register_subregisters(tool), summaries, flags

    previous, masks = None, {}

    def live_out(function, label):
        nonlocal previous, masks
        descriptors, aliases, subs, summaries, flags = tables()
        if previous is not function:
            masks = raw_block_live_out(function, descriptors, aliases, subs, summaries, flags)
            previous = function
        bits = masks[label]
        return frozenset(reg for reg in range(len(aliases)) if bits & (1 << reg))

    return live_out


def predict(source, tool, *, report_cold_sites=False, observe_conversion_input=None, observe_inline_order=None, ntstore=False,
            ntstore_threshold=NTSTORE_COUNT_THRESHOLD, ntstore_predecessor_order=None,
            vector_target=None, vector_align_stack=True, observe_vectorization=None, prefetch: PrefetchPolicy | None = None,
            inline_options: InlineOptions | None = InlineOptions(), static_bt=False, cmpxchg_threshold=None,
            profile_data=None, late_vector_passes=(), devector_hoist=False,
            promotion_options: PromotionOptions = PromotionOptions(), observe_promotion=None):
    """Predict PE dispatch. A prefetch policy enables hint removal and inline_options=None disables inlining.

    A data profiler receives the final normalized graph at MAPAdder entry.
    """
    static_bt = bool(static_bt & 0xff)

    def promote(functions, headers, tags):
        if report_cold_sites:
            sites = indirect_transfer_sites(functions)
            if all(not block_admits_promotion(site['block_count'], promotion_options.minimum_block_count) for site in sites):
                return functions, sites
        eligible = {r: replace(fn, eligible=fn.has_optimizable_cfg) for r, fn in functions.items()}
        bound = bound_promotions(eligible, source)
        first = max(tags.values()) + 1
        assigned = PromotionTags(CALL_PROFILE, *range(first, first + 4))
        tags['NeedOriginalAddress'] = assigned.original_address
        result = promote_module_calls(eligible, source.profiles, assigned, relative=static_bt, index_jumps=bound,
                                      options=promotion_options, jump_live_out=promotion_liveness(eligible, source, tool))
        if observe_promotion is not None:
            observe_promotion(eligible, result)
        # The site indices refer to the graph after NOP removal and CFG normalization.
        source_rows = {(r, b.label): b.code for r, fn in functions.items() for b in fn.blocks}
        for site, generated in result.generated.items():
            offset = annotation_value(source_rows[site.function, site.block][site.index], 6)
            if offset is None:
                offset = headers[site.block].offset
            headers.update((label, SourceBlock(offset=offset)) for label in generated)
        return result.functions, dict(switch_tables=len(bound), profile_sites=len(source.profiles),
                                      ranked_sites=len(result.selection.ranked), budget=result.selection.budget,
                                      marked_sites=len(result.selection.marked), rewritten_sites=len(result.generated),
                                      added_blocks=sum(map(len, result.generated.values())))

    ranks = dict.fromkeys(source.functions, 0xffffffff)
    return predict_decoded(source.functions, dict(source.headers), source.opcodes, ranks, source.symbols,
                           dict(SOURCE_TAGS), source.profile_entries, source.targets.__getitem__, tool,
                           promote=promote, observe_conversion_input=observe_conversion_input,
                           observe_inline_order=observe_inline_order, ntstore=ntstore,
                           ntstore_threshold=ntstore_threshold, ntstore_predecessor_order=ntstore_predecessor_order,
                           vector_target=vector_target, vector_align_stack=vector_align_stack,
                           observe_vectorization=observe_vectorization, prefetch=prefetch,
                           inline_options=inline_options, static_bt=static_bt, cmpxchg_threshold=cmpxchg_threshold,
                           profile_data=profile_data, late_vector_passes=late_vector_passes, devector_hoist=devector_hoist)
