"""Rebuild and execute Windows zlib from the decoded program before Intel's first optimization."""

import argparse
from dataclasses import replace
import gc
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ibot.reference.decoded_block_layout import decoded_block_alignments, place_profiled_blocks
from ibot.reference.decoded_dependency_loops import decoded_dependency_loops
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.decoded_module import normalize_decoded_function, remove_decoded_nops
from ibot.reference.decoded_split import apply_decoded_split
from ibot.reference.false_dependencies import scalar_merge_source
from ibot.reference.guarded_block_layout import JCC, fix_guarded_branches
from ibot.reference.inline_module import inline_decoded_calls
from ibot.reference.inline_traversal import INDIRECT_BRANCH_OPCODES
from ibot.reference.mispredict import branch_is_eligible
from ibot.reference.promotion import block_admits_promotion
from ibot.reference.wait_instructions import replace_first_tpause
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_inlining import InlineGraph, descriptors
from .audit_intel_zlib_symbolic_writer import compare_native_writer
from .audit_package_mono_optimization_passes import FRAME, run_passes
from .audit_package_mono_symbolic_writer import input_digest
from .decoded_dispatch_inputs import SourceBlock, opcode_ids, source_blocks, source_resolver, stage_fingerprint, symbolic_program
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .mono_writer_operands import read_program
from .zlib_workload import execute_translated_exports


def checked_promotion_sites(functions):
    sites = []
    for rva, fn in functions.items():
        for block in fn.blocks:
            for row in block.code:
                if row.opcode in INDIRECT_BRANCH_OPCODES or row.opcode in ('CALL64m', 'CALL64r'):
                    sites.append(dict(rva=rva, form=row.opcode, block_count=block.count))
                    assert not block_admits_promotion(block.count), (rva, block.label)
    return sites


def checked_mispredictions(functions):
    conditional = 0
    for fn in functions.values():
        if not fn.has_optimizable_cfg:
            continue
        for block in fn.blocks:
            if len(block.successors) == 2 and any(row.opcode in JCC for row in block.code[-2:]):
                first, second = block.successors
                conditional += 1
                assert not branch_is_eligible(2, True, block.count, first.samples, second.samples, first.misses)
    return conditional


def checked_dependency_loops(functions, describe):
    loop_count = 0
    examined = []
    for rva, fn in functions.items():
        forest, candidates = decoded_dependency_loops(fn)
        pending = list(forest.roots)
        while pending:
            loop = pending.pop()
            loop_count += 1
            pending.extend(loop.children)
        bodies = {b.label: b.code for b in fn.blocks}
        for loop in candidates:
            rows = [row for label in loop.blocks for row in bodies[label]]
            assert not any(describe(row).calls or scalar_merge_source(row.opcode) for row in rows)
            examined.append(dict(rva=rva, backedges=loop.counts[0], blocks=len(loop.blocks), instructions=len(rows)))
    return dict(natural_loops=loop_count, admitted_loops=examined)


def predict(graph, module, tool):
    functions = graph.read()
    capture = graph.capture
    headers = source_blocks(capture)
    original_target = source_resolver(capture, module)
    opcodes = opcode_ids(capture)
    ranks = {rva: capture.machine.get(fn + 0x290, 'I')[0] for rva, fn in capture.functions.items()}
    fragments = {r: {label: headers[label].fragment for label in fn.layout} for r, fn in functions.items()}
    alignment = {label: (h.alignment, h.budget) for label, h in headers.items()}
    stages = []

    def record(name):
        stages.append(dict(name=name, **stage_fingerprint(functions, opcodes, ranks, fragments, alignment)))

    record('input')
    functions = {r: remove_decoded_nops(f) for r, f in functions.items()}
    record('RemoveNops')
    functions = {r: normalize_decoded_function(f) for r, f in functions.items()}
    record('NormalizeCFG')
    promotion = checked_promotion_sites(functions)
    record('IndirectCallPromotion')
    describe = descriptors(tool, functions)
    kept = frozenset(graph.tags[name] for name in ('NeedOriginalAddress', 'InlineStack') if name in graph.tags)
    inlining = inline_decoded_calls(functions, graph.symbols, describe, retained_named_tags=kept,
                                    indirect_symbols=lambda row: tuple(e.symbol for e in graph.profile_entries(row) if e.symbol))
    functions = inlining.functions
    record('AngelFireInliner')
    conditionals = checked_mispredictions(functions)
    record('IBTMispredictOpt')
    functions = {r: place_profiled_blocks(f, describe) for r, f in functions.items()}
    record('ReorderBasicBlocks')
    loops = checked_dependency_loops(functions, describe)
    record('AngelFireFalseDepBreaker')

    def size(row):
        return describe(row).size

    split = {}
    for rva, fn in functions.items():
        original = [headers.get(label, SourceBlock()) for label in fn.layout]
        movable = {label for label, h in zip(fn.layout[1:], original[1:], strict=True) if h.movable}
        tags = [h.fragment for h in original]
        split[rva] = fn
        if fn.has_optimizable_cfg:
            result = apply_decoded_split(fn, size, splittable=movable, existing=tags, block_alignments=alignment)
            split[rva] = result.function
            tags = result.plan.fragments
        fragments[rva] = dict(zip(fn.layout, tags, strict=True))
    functions = split
    record('SplitFunctions')
    ordering = order_decoded_functions(functions, graph.symbols, describe, graph_members={r for r, f in functions.items() if f.state == 2},
                                       indirect_profiles=graph.profile_entries, block_fragments=fragments)
    ranks.update(ordering.placement.indices)
    record('ReorderFunctions')
    functions = {r: fix_guarded_branches(f, fragments=fragments[r]) if f.has_optimizable_cfg else f for r, f in functions.items()}
    record('FixupBranches')
    functions = {r: normalize_decoded_function(f) for r, f in functions.items()}
    record('NormalizeCFG')
    waits = sum(any(row.opcode == 'TPAUSE' for row in b.code) for f in functions.values() for b in f.blocks)
    functions = {r: replace(f, blocks=tuple(replace(b, code=replace_first_tpause(b.code)) for b in f.blocks))
                 for r, f in functions.items()}
    record('AngelFireTPause')
    for fn in functions.values():
        alignment.update(decoded_block_alignments(fn, size, has_cfg=fn.translatable))
    record('AlignerPass')
    blocks, forms = symbolic_program(functions, headers, fragments, alignment, original_target, graph.tags.get('NeedOriginalAddress'))
    decisions = dict(indirect_transfers=promotion, inlined_sites=len(inlining.clones), conditional_blocks=conditionals,
                     misprediction_regions=0, false_dependency=loops, wait_replacements=waits)
    return blocks, forms, ordering.emission.emitted, stages, decisions


def compare_run(image, module, raw, section, decoded, wire, loaded, tool):
    machine, discovery, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    graph = InlineGraph(machine, image)
    blocks, forms, order, stages, decisions = predict(graph, module, tool)
    output_rva = machine.output - loaded
    built, ranges = rebuild_with_ranges(module, discovery['compiler'], blocks, order, forms, tool, loaded, output_rva)
    execution = execute_translated_exports(raw, loaded, built[-1], output_rva, ranges)

    # Intel begins its first pass after prediction, linking and the export checks.
    context, = machine.get(FRAME + 0x820, 'Q')
    actual = run_passes(machine, image, context, stages[0]['shape'])
    assert actual['initial_layout_fields']['rank_fragment_alignment_sha256'] == stages[0]['rank_fragment_alignment_sha256']
    for expected, observed in zip(stages[1:], actual['passes'], strict=True):
        assert expected['name'] == observed['name'] and not observed['returned_error']
        assert expected['shape'] == observed['after'], expected['name']
        assert expected['rank_fragment_alignment_sha256'] == observed['layout_fields']['rank_fragment_alignment_sha256'], expected['name']
    assert tuple(actual['final_rank_order']) == order
    functions = graph.capture.functions
    requests = {(r, i): (block.alignment, block.padding_budget) for r, group in blocks.items() for i, block in enumerate(group)}
    native_blocks, native_forms, _ = read_program(machine, image, module, context, functions, requests)
    assert blocks == native_blocks and forms == native_forms
    output, checksum, records = compare_native_writer(machine, functions, order, section, built)
    for row in records:
        assert ranges[row[0]] == ((row[3], row[4]), (row[5], row[6]) if row[5] < row[6] else None)
    return dict(stages=stages, decisions=decisions, function_order=order, symbolic_inputs_sha256=input_digest(blocks, forms),
                writer=output, linked_sha256=checksum, fragment_ranges_compared=len(records), execution=execution)


def audit(dll, module_path):
    image, module, raw, section, decoded = z.program_inputs(dll, module_path)
    wire = z.verified_workload_profile(raw)
    runs = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in z.BASES:
            runs.append(compare_run(image, module, raw, section, decoded, wire, loaded, tool))
            gc.collect()
    assert len(runs) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256,
                profile_sha256=z.sha(wire), load_addresses=z.BASES, llvm_version=version, result=runs[0],
                scope=['Intel supplies the profiled decoded graph, source symbols, eligibility fields and discovered switch '
                       'table at dispatcher entry. The model computes the pass results and builds and executes the output before Intel runs its first pass.',
                       'This workload exercises inlining, block and function placement, cold splitting, branch repair, both '
                       'cleanups, alignment, and complete image emission. It has no eligible indirect promotion or misprediction rewrite. '
                       'The two loops admitted for false-dependency analysis have no call or eligible scalar merge instruction.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, module), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
