"""Compose the decoded optimization passes and compare their layout and output to Intel's compiler."""

from dataclasses import replace
from functools import cache
from itertools import chain
import json

from ibot.reference.decoded_block_layout import decoded_block_alignments, place_profiled_blocks
from ibot.reference.decoded_cmpxchg import apply_direct_retry_loops
from ibot.reference.decoded_dependency_loops import decoded_dependency_loops
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.decoded_liveness import decoded_live_registers, primary_register_summaries
from ibot.reference.decoded_mispredict import lower_single_arm, screen_function_regions
from ibot.reference.decoded_module import normalize_decoded_function, remove_decoded_nops
from ibot.reference.decoded_nested_mispredict import plan_nested_region, terminal_jcc_index
from ibot.reference.decoded_ntstore import LOOP_ALIGNMENT, apply_decoded_ntstore
from ibot.reference.decoded_region_rewrite import apply_region_rewrites, rewrite_decoded_region_head
from ibot.reference.decoded_scalar_dependency import (DependencyCall, ScalarDependencyRegisters, analyze_register_loop,
                                                     select_dependency_callee)
from ibot.reference.decoded_serialize import replace_static_fences
from ibot.reference.decoded_split import apply_decoded_split
from ibot.reference.false_dependencies import (false_dependency_call_form, false_dependency_callee_entry,
                                               false_dependency_resources, scalar_merge_source)
from ibot.reference.guarded_block_layout import JCC, fix_guarded_branches
from ibot.reference.inline_module import InlineOptions, InlineResult, inline_decoded_calls
from ibot.reference.inline_traversal import INDIRECT_BRANCH_OPCODES
from ibot.reference.late_vector_opcodes import classify_opcodes
from ibot.reference.late_vector_screen import DEVECTOR, REVECTOR, apply_late_pass
from ibot.reference.late_vector_widening import WideningTarget
from ibot.reference.mispredict import branch_is_eligible, region_fits
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.ntstore import NTSTORE_COUNT_THRESHOLD
from ibot.reference.prefetch import PrefetchPolicy, apply_decoded_prefetch
from ibot.reference.promotion import block_admits_promotion
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.wait_instructions import replace_first_tpause
from .audit_intel_zlib_inlining import descriptors, prime
from .audit_intel_zlib_symbolic_writer import COLD_WRITER, EVIDENCE, compare_native_writer
from .audit_package_mono_compiler_intake import binary_functions
from .audit_package_mono_optimization_passes import FRAME, run_passes
from .audit_package_mono_symbolic_writer import input_digest
from .decoded_dispatch_inputs import SourceBlock, stage_fingerprint, symbolic_program
from .decoded_read_vectorizer import apply_read_vectorizer
from .llvm19_mc import (instruction_flags, memory_fold_opcodes, memory_operand_indices, register_aliases,
                        register_parents, register_subregisters, wide_register_opcodes)
from .mono_writer_operands import read_program


def indirect_transfer_sites(functions):
    sites = []
    for rva, fn in functions.items():
        for block in fn.blocks:
            for row in block.code:
                if row.opcode in INDIRECT_BRANCH_OPCODES or row.opcode in ('CALL64m', 'CALL64r'):
                    sites.append(dict(rva=rva, form=row.opcode, block_count=block.count))
    return sites


def checked_promotion_sites(functions):
    sites = indirect_transfer_sites(functions)
    for site in sites:
        assert not block_admits_promotion(site['block_count']), site
    return sites


def branch_conversion_tables(tool):
    roots, desc = llvm_lift_tables(tool)
    widths, aliases = register_aliases(tool)
    return roots, widths, desc, aliases, register_subregisters(tool), instruction_flags(tool), memory_operand_indices(tool)


def late_widening_target(tool, opcodes, flags, memory):
    maps = json.loads((EVIDENCE / 'vector-widening.json').read_bytes())['opcode_maps']
    split = json.loads((EVIDENCE / 'vector-recipes.json').read_bytes())['split_table']['pairs']
    widths, aliases = register_aliases(tool)
    return WideningTarget(opcodes, dict(maps['128_to_256'] + maps['256_to_512']),
                          {wide: half for half, wide in split}, flags, llvm_lift_tables(tool)[1],
                          memory, register_parents(tool)[0], widths, aliases, register_subregisters(tool))


def convert_mispredictions(functions, tool, *, tail_sites=None, symbols=None, indirect_profiles=None):
    conditional = converted = 0
    result = dict(functions)
    tables = folds = None
    summaries = None
    regions_seen = 0
    for rva in sorted(functions):
        fn = functions[rva]
        if not fn.has_optimizable_cfg:
            continue
        candidates = {}
        for original in fn.blocks:
            if len(original.successors) != 2 or not any(row.opcode in JCC for row in reversed(original.code)):
                continue
            conditional += 1
            first, second = original.successors
            if not branch_is_eligible(2, True, original.count, first.samples, second.samples, first.misses):
                continue
            if tables is None:
                tables = branch_conversion_tables(tool)
                folds = memory_fold_opcodes(tool)
            terminal = terminal_jcc_index(original, tables[5])
            if terminal is not None:
                candidates[original.label] = terminal
        if not candidates:
            continue
        _, _, descriptors, aliases, subregisters, flags, _ = tables
        tails = tail_sites.get(rva, ()) if tail_sites is not None else ()
        live, rewrites = None, {}
        for decision in screen_function_regions(fn, candidates, tables, tails):
            head, size = decision.head, decision.size
            if size is None or not region_fits(*size):
                continue
            if live is None:
                if summaries is None and symbols is not None:
                    primary = primary_register_summaries(functions, symbols, descriptors, aliases, flags,
                                                         tail_sites=tail_sites, indirect_profiles=indirect_profiles)
                    summaries = {symbol: primary.get(target.function, frozenset()) for symbol, target in symbols.items()}
                live = decoded_live_registers(fn, descriptors, aliases, subregisters, call_summaries=summaries,
                                              tail_sites=tails, opcode_flags=flags)
            if size[1] == 1:
                region = lower_single_arm(fn, head, *tables, live=live, memory_folds=folds)
                if region is not None:
                    original, _, join, lowered = region
                    rewrites[head] = rewrite_decoded_region_head(original, join.label, lowered, candidates[head])
            elif size[1] == 2:
                lowered_head = plan_nested_region(fn, head, *tables, live=live, memory_folds=folds)
                if lowered_head is not None:
                    rewrites[head] = lowered_head
        installed = apply_region_rewrites(fn, rewrites, regions_seen=regions_seen)
        result[rva] = installed.function
        converted += len(installed.installed_heads)
        regions_seen = installed.regions_seen
    return result, conditional, converted


def scalar_dependency_registers(tool):
    _, descriptors = llvm_lift_tables(tool)
    _, aliases = register_aliases(tool)
    names, roots = register_parents(tool)
    assert len(roots) == len(aliases)
    tracked, _ = false_dependency_resources(names, aliases, ())
    xmm = frozenset(names.index(f'XMM{i}') for i in range(16))
    return ScalarDependencyRegisters(roots, aliases, descriptors, instruction_flags(tool), memory_operand_indices(tool),
                                     tracked, xmm, names.index('XMM15'), names.index('RCX'), names.index('RSP'))


def dependency_call_sites(body, functions, direct, describe):
    sites, summaries = [], []
    valid = True
    for block in body:
        for i, row in enumerate(block.code):
            info = describe(row)
            if info.returns or info.tail:
                valid = False
            if not info.calls:
                continue
            allowed, resolve = false_dependency_call_form(row, block.count)
            if not allowed:
                valid = False
                continue
            if not resolve:
                continue
            target = direct.get(prime(row)[0][1])
            if target is None or target.function not in functions:
                valid = False
                continue
            callee = functions[target.function]
            rows = [inst for b in callee.blocks for inst in b.code]
            sites.append((block.label, i, target))
            summaries.append(dict(rva=target.function, entry=target.entry_ordinal, blocks=len(callee.blocks),
                                  instructions=len(rows), nested_calls=sum(describe(inst).calls for inst in rows)))
    return valid, sites, summaries


def link_dependency_callees(sites, summaries, functions, describe, jump_table_tag):
    callees, calls = {}, []
    for (label, row, target), summary in zip(sites, summaries, strict=True):
        callee = functions[target.function]
        forest, _ = decoded_dependency_loops(callee)
        if not false_dependency_callee_entry(target.entry_ordinal, target.function in callees, bool(forest.roots)):
            return None
        selected = select_dependency_callee(callee, describe, jump_table_tag)
        if selected is None:
            return None
        admitted, retained, returns, nonreturning = selected
        if len(callee.blocks) > 1:
            summary.update(region_blocks=retained, return_sites=returns, nonreturning_exits=nonreturning)
        if not admitted:
            return None
        exits = tuple((callee.blocks[i].label, j) for i, j in returns)
        callees[target.function] = [(i, callee.blocks[i]) for i in retained]
        calls.append(DependencyCall(label, row, callee.entry, exits))
    return callees, calls


def apply_dependency_loops(functions, describe, direct, tool, *, jump_table_tag=None, dominator_cache=None):
    loop_count = 0
    examined = []
    result = dict(functions)
    registers = None
    for rva in functions:
        fn = result[rva]
        if not fn.has_optimizable_cfg:
            continue
        parents = dominator_cache.get(rva) if dominator_cache is not None else None
        forest, candidates = decoded_dependency_loops(fn, dominator_parents=parents)
        if dominator_cache is not None and parents is None:
            dominator_cache[rva] = dict(forest.dominators)
        pending = list(forest.roots)
        while pending:
            loop = pending.pop()
            loop_count += 1
            pending.extend(loop.children)
        blocks = {b.label: b for b in fn.blocks}
        for loop in candidates:
            body = tuple(blocks[label] for label in loop.blocks)
            region = dict(rva=rva, backedges=loop.counts[0], blocks=len(body), instructions=sum(len(b.code) for b in body))
            examined.append(region)
            valid, sites, summaries = dependency_call_sites(body, result, direct, describe)
            if summaries:
                region['callees'] = summaries
            called_blocks = (b for _, _, target in sites for b in result[target.function].blocks)
            if not any(scalar_merge_source(row.opcode) for b in chain(body, called_blocks) for row in b.code):
                continue
            linked = link_dependency_callees(sites, summaries, result, describe, jump_table_tag) if valid else None
            if linked is None:
                region['call_admission'] = 'rejected'
                continue
            callees, calls = linked
            if registers is None:
                registers = scalar_dependency_registers(tool)
            ordinal = {b.label: i for i, b in enumerate(fn.blocks)}
            if len(body) > 1:
                region['block_ordinals'] = [ordinal[b.label] for b in body]
            group = (*body, *(b for retained in callees.values() for _, b in retained))
            if calls:
                region['instruction_blocks'] = [(rva, ordinal[b.label]) for b in body]
                region['instruction_blocks'].extend((owner, i) for owner, retained in callees.items() for i, _ in retained)
            updated, region['scalar'] = analyze_register_loop(group, registers, calls=calls)
            changes = {new.label: new for old, new in zip(group, updated, strict=True) if old is not new}
            blocks.update((key, changes[key]) for key in blocks.keys() & changes)
            for owner, retained in callees.items():
                if any(b.label in changes for _, b in retained):
                    callee = result[owner]
                    result[owner] = replace(callee, blocks=tuple(changes.get(b.label, b) for b in callee.blocks))
        if any(blocks[b.label] is not b for b in fn.blocks):
            result[rva] = replace(fn, blocks=tuple(blocks[b.label] for b in fn.blocks))
    return result, dict(natural_loops=loop_count, admitted_loops=examined)


def predict_through_inlining(functions, headers, symbols, tags, profile_entries, tool, *, promote=None,
                            remove_prefetch=None, optimize_ntstores=None, vectorize_reads=None, peek_cmpxchg=None,
                            observe=lambda name, functions: None, inline_options: InlineOptions | None = InlineOptions()):
    functions = {r: remove_decoded_nops(f) for r, f in functions.items()}
    observe('RemoveNops', functions)
    if remove_prefetch is not None:
        functions = remove_prefetch(functions)
        observe('AngelFireRemovePrefetch', functions)
    if optimize_ntstores is not None:
        functions = optimize_ntstores(functions)
        observe('AngelFireNtStoreOptimizer', functions)
    if vectorize_reads is not None:
        functions = vectorize_reads(functions)
        observe('AngelFireVect', functions)
    functions = {r: normalize_decoded_function(f) for r, f in functions.items()}
    observe('NormalizeCFG', functions)
    if peek_cmpxchg is not None:
        functions = peek_cmpxchg(functions)
        observe('IBTPeekCmpxchg', functions)
    if promote is None:
        promotion = checked_promotion_sites(functions)
    else:
        functions, promotion = promote(functions, headers, tags)
    observe('IndirectCallPromotion', functions)
    describe = descriptors(tool, functions)
    if inline_options is None:
        return InlineResult(functions, (), (), ()), describe, promotion
    kept = frozenset(tags[name] for name in ('NeedOriginalAddress', 'InlineStack') if name in tags)
    inlining = inline_decoded_calls(functions, symbols, describe, retained_named_tags=kept,
                                    indirect_symbols=lambda row: tuple(e.symbol for e in profile_entries(row) if e.symbol),
                                    **inline_options._asdict())
    observe('AngelFireInliner', inlining.functions)
    return inlining, describe, promotion


def predict_decoded(functions, headers, opcodes, ranks, symbols, tags, profile_entries, original_target, tool, *,
                    promote=None, observe_conversion_input=None, observe_inline_order=None, ntstore=False,
                    ntstore_threshold=NTSTORE_COUNT_THRESHOLD, ntstore_predecessor_order=None,
                    vector_target=None, vector_align_stack=True, observe_vectorization=None, prefetch: PrefetchPolicy | None = None,
                    inline_options: InlineOptions | None = InlineOptions(), static_bt=False, cmpxchg_threshold=None,
                    profile_data=None, late_vector_passes=(), devector_hoist=False):
    fragments = {r: {label: headers[label].fragment for label in fn.layout} for r, fn in functions.items()}
    alignment = {label: (h.alignment, h.budget) for label, h in headers.items()}
    stages = []
    prefetch_decisions = None
    ntstore_decisions = None
    vector_decisions = None
    cmpxchg_rewrites = ()
    dominator_cache = {} if ntstore or late_vector_passes else None

    def record(name, graph=None):
        graph = functions if graph is None else graph
        stages.append(dict(name=name, **stage_fingerprint(graph, opcodes, ranks, fragments, alignment)))

    def remove_prefetch(graph):
        nonlocal prefetch_decisions
        result = apply_decoded_prefetch(graph, {label: header.offset for label, header in headers.items()}, prefetch)
        prefetch_decisions = dict(modified_blocks=result.modified_blocks, removed_hints=result.removed_hints,
                                  consumed_entries=result.consumed_entries)
        return result.functions

    def optimize_ntstores(graph):
        nonlocal ntstore_decisions
        result = apply_decoded_ntstore(graph, opcodes, instruction_flags(tool), threshold=ntstore_threshold,
                                       dominator_cache=dominator_cache,
                                       symbols=symbols, block_fragments=fragments,
                                       predecessor_order=ntstore_predecessor_order)
        for change in result.rewrites:
            fragment = fragments[change.rva][change.header]
            fragments[change.rva][change.fallback] = fragment
            headers[change.fallback] = SourceBlock(fragment=fragment, alignment=LOOP_ALIGNMENT)
            alignment[change.header] = (LOOP_ALIGNMENT, alignment[change.header][1])
            alignment[change.fallback] = (LOOP_ALIGNMENT, 0)
        ntstore_decisions = dict(threshold=ntstore_threshold, natural_loops=len(result.attempted),
                                 rewritten_loops=len(result.rewrites),
                                 rewritten_stores=sum(change.stores for change in result.rewrites),
                                 loops=[change._asdict() for change in result.rewrites])
        return result.functions

    def vectorize_reads(graph):
        nonlocal vector_decisions
        result, vector_decisions = apply_read_vectorizer(graph, headers, symbols, opcodes, tool, vector_target,
                                                        align_stack=vector_align_stack)
        for rva, fn in result.items():
            for label in fn.layout:
                if label not in fragments[rva]:
                    header = headers[label]
                    fragments[rva][label] = header.fragment
                    alignment[label] = (header.alignment, header.budget)
        if observe_vectorization is not None:
            observe_vectorization(result, headers)
        return result

    def rewrite_cmpxchg(graph):
        nonlocal cmpxchg_rewrites
        graph, cmpxchg_rewrites = apply_direct_retry_loops(graph, symbols, fragments, cmpxchg_threshold)
        for rva, _, peek, retry, _ in cmpxchg_rewrites:
            for label in (peek, retry):
                headers[label] = SourceBlock(fragment=fragments[rva][label])
                alignment[label] = (1, 0)
        return graph

    record('input')
    inlining, describe, promotion = predict_through_inlining(
        functions, headers, symbols, tags, profile_entries, tool, promote=promote, observe=record,
        remove_prefetch=remove_prefetch if prefetch is not None else None,
        optimize_ntstores=optimize_ntstores if ntstore else None,
        vectorize_reads=vectorize_reads if vector_target is not None else None, inline_options=inline_options,
        peek_cmpxchg=rewrite_cmpxchg if cmpxchg_threshold is not None else None)
    if observe_inline_order is not None:
        observe_inline_order(inlining.order)
    functions = inlining.functions
    if observe_conversion_input is not None:
        observe_conversion_input(functions)
    functions, conditionals, converted = convert_mispredictions(functions, tool, symbols=symbols,
                                                               indirect_profiles=profile_entries)
    record('IBTMispredictOpt')
    functions = {r: place_profiled_blocks(f, describe) for r, f in functions.items()}
    record('ReorderBasicBlocks')
    functions, loops = apply_dependency_loops(functions, describe, symbols, tool, jump_table_tag=tags.get('JumpTableAddress'),
                                             dominator_cache=dominator_cache)
    record('AngelFireFalseDepBreaker')

    def size(row):
        return describe(row).size

    split = {}
    for rva, fn in functions.items():
        original = [headers.get(label, SourceBlock()) for label in fn.layout]
        movable = {label for label, h in zip(fn.layout[1:], original[1:], strict=True) if h.movable}
        indices = [h.fragment for h in original]
        split[rva] = fn
        if fn.has_optimizable_cfg:
            result = apply_decoded_split(fn, size, splittable=movable, existing=indices, block_alignments=alignment)
            split[rva] = result.function
            indices = result.plan.fragments
        fragments[rva] = dict(zip(fn.layout, indices, strict=True))
    functions = split
    record('SplitFunctions')
    ordering = order_decoded_functions(functions, symbols, describe, graph_members={r for r, f in functions.items() if f.state == 2},
                                       indirect_profiles=profile_entries, block_fragments=fragments)
    ranks.update(ordering.placement.indices)
    record('ReorderFunctions')
    functions = {r: fix_guarded_branches(f, fragments=fragments[r]) if f.has_optimizable_cfg else f for r, f in functions.items()}
    record('FixupBranches')
    functions = {r: normalize_decoded_function(f, fragments=fragments[r]) for r, f in functions.items()}
    record('NormalizeCFG')
    if profile_data is not None:
        profile_data(functions)
        record('AngelFireMAPAdder')
        record('ReorderData')
    late_results = {}
    late_pairs = {}
    if late_vector_passes:
        @cache
        def register_tables():
            return register_aliases(tool)

        @cache
        def late_tables():
            return (classify_opcodes(opcodes, wide_register_opcodes(tool)), instruction_flags(tool),
                    memory_operand_indices(tool), register_tables()[1], opcodes, llvm_lift_tables(tool)[1])

        @cache
        def spill_tables():
            _, flags, _, aliases, _, desc = late_tables()
            primary = primary_register_summaries(functions, symbols, desc, aliases, flags, indirect_profiles=profile_entries)
            summaries = {symbol: primary.get(target.function, frozenset()) for symbol, target in symbols.items()}
            return register_subregisters(tool), summaries

        def spill_liveness(fn):
            _, flags, _, aliases, _, desc = late_tables()
            subs, summaries = spill_tables()
            live = decoded_live_registers(fn, desc, aliases, subs, call_summaries=summaries, opcode_flags=flags)
            return register_tables()[0], live.before

        @cache
        def widening_target():
            _, flags, memory, _, _, _ = late_tables()
            return late_widening_target(tool, opcodes, flags, memory)

        if set(late_vector_passes) - {DEVECTOR, REVECTOR}:
            raise ValueError('Unknown late vector pass')
        for name in (DEVECTOR, REVECTOR):
            if name in late_vector_passes:
                functions, attempts, pairs = apply_late_pass(name, functions, dominator_cache, fragments,
                                                            late_tables, widening_target, spill_liveness, symbols=symbols,
                                                            devector_hoist=devector_hoist)
                late_results[name] = [[*row, n] for row, n in sorted(attempts.items())]
                if pairs:
                    late_pairs[name] = pairs
                record(name)
    waits = sum(any(row.opcode == 'TPAUSE' for row in b.code) for f in functions.values() for b in f.blocks)
    functions = {r: replace(f, blocks=tuple(replace(b, code=replace_first_tpause(b.code)) for b in f.blocks))
                 for r, f in functions.items()}
    record('AngelFireTPause')
    if static_bt:
        functions, serialized = replace_static_fences(functions)
        record('AngelFireSerialize')
    for fn in functions.values():
        alignment.update(decoded_block_alignments(fn, size, has_cfg=fn.translatable))
    record('AlignerPass')
    blocks, forms = symbolic_program(functions, headers, fragments, alignment, original_target, tags.get('NeedOriginalAddress'))
    decisions = dict(indirect_transfers=promotion, inlined_sites=len(inlining.clones), conditional_blocks=conditionals,
                     misprediction_regions=converted, false_dependency=loops, wait_replacements=waits)
    if prefetch_decisions is not None:
        decisions['prefetch'] = prefetch_decisions
    if ntstore_decisions is not None:
        decisions['ntstore'] = ntstore_decisions
    if vector_decisions is not None:
        decisions['vectorization'] = vector_decisions
    if static_bt:
        decisions['serialized_fences'] = serialized
    if cmpxchg_threshold is not None:
        decisions['cmpxchg_rewrites'] = cmpxchg_rewrites
    if late_results:
        decisions['late_vector_checks'] = late_results
    if late_pairs:
        decisions['late_vector_pairs'] = late_pairs
    return blocks, forms, ordering.emission.emitted, stages, decisions


def compare_pass_stages(stages, order, actual):
    assert actual['initial'] == stages[0]['shape']
    assert actual['initial_layout_fields']['rank_fragment_alignment_sha256'] == stages[0]['rank_fragment_alignment_sha256']
    for expected, observed in zip(stages[1:], actual['passes'], strict=True):
        assert expected['name'] == observed['name'] and not observed['returned_error']
        assert expected['shape'] == observed['after'], expected['name']
        assert expected['rank_fragment_alignment_sha256'] == observed['layout_fields']['rank_fragment_alignment_sha256'], expected['name']
    assert tuple(actual['final_rank_order']) == order


def verify_native_prediction(machine, image, module, section, predicted, built, ranges, *, settings=DEFAULT_SETTINGS,
                             observed_passes=None, writer_bounds=COLD_WRITER, code_start=0):
    blocks, forms, order, stages, decisions = predicted
    context, = machine.get(FRAME + 0x820, 'Q')
    actual = observed_passes if observed_passes is not None else run_passes(
        machine, image, context, stages[0]['shape'], settings=settings)
    compare_pass_stages(stages, order, actual)
    functions = binary_functions(machine, context)
    requests = {(r, i): (block.alignment, block.padding_budget) for r, group in blocks.items() for i, block in enumerate(group)}
    native_blocks, native_forms, _ = read_program(machine, image, module, context, functions, requests)
    assert blocks == native_blocks and forms == native_forms
    output, checksum, records = compare_native_writer(machine, functions, order, section, built, bounds=writer_bounds,
                                                      static_bt=bool(settings.get('StaticBT', 0) & 0xff), code_start=code_start)
    for row in records:
        assert ranges[row[0]] == ((row[3], row[4]), (row[5], row[6]) if row[5] < row[6] else None)
    return dict(stages=stages, decisions=decisions, function_order=order, symbolic_inputs_sha256=input_digest(blocks, forms),
                writer=output, linked_sha256=checksum, fragment_ranges_compared=len(records))
