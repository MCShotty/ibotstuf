"""Rebuild the complete shipped Mono translation from its graph before the first default pass."""

import argparse
from dataclasses import replace
from functools import partial
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ..reference.decoded_call_promotion import annotation_value
from ..reference.inline_module import DirectTarget
from ..reference.promotion import CallProfileEntry
from .audit_intel_inline_candidates import FLAGS
from .decoded_dispatch_pipeline import predict_decoded, verify_native_prediction
from .audit_package_mono_compiler_intake import FRAME, block_vector, measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_mono_promotion import capture_stage
from .decoded_dispatch_inputs import SourceBlock, opcode_ids, source_blocks, source_resolver
from .llvm19_mc import build_encoder
from .mono_decoded_order_inputs import profile_symbols
from .mono_promotion_inputs import decoded_stage, predict as predict_promotion
from .mono_symbolic_image import rebuild_with_ranges


def predict(stage, module, profile, discovery, headers, ranks, flags, preserve_nops, symbols, opcodes, resolve, tool):
    functions = {r: replace(fn, preserve_nops=r in preserve_nops, inline_candidate_allowed=not any(flags[r][:4]))
                 for r, fn in decoded_stage(stage).items()}
    profiles = {int(handle): tuple(CallProfileEntry(*row) for row in rows) for handle, rows in stage['profiles'].items()}
    call_profile = stage['tags']['CallProfile']

    def profile_entries(row):
        return profiles.get(annotation_value(row, call_profile), ())

    def promote(cleaned, headers, tags):
        _, _, result, assigned, evidence = predict_promotion(stage, module, profile, discovery, functions=cleaned)
        tags['NeedOriginalAddress'] = assigned.original_address
        owned = {r: {b.label: b for b in fn.blocks} for r, fn in cleaned.items()}
        for site, generated in result.generated.items():
            instruction = owned[site.function][site.block].code[site.index]
            offset = annotation_value(instruction, 6)
            if offset is None:
                offset = headers[site.block].offset
            headers.update((label, SourceBlock(offset=offset)) for label in generated)
        return result.functions, dict(**evidence, ranked_sites=len(result.selection.ranked), budget=result.selection.budget,
                                      marked_sites=len(result.selection.marked), rewritten_sites=len(result.generated),
                                      added_blocks=sum(map(len, result.generated.values())))

    return predict_decoded(functions, dict(headers), opcodes, dict(ranks), symbols, dict(stage['tags']), profile_entries,
                           resolve, tool, promote=promote)


def compare_run(image, module, raw, section, profile, decoded, previous, loaded, *, tool):
    machine = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(machine, image)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    capture = EarlyBlocks(machine, image)
    stage = capture_stage(capture)
    context, = machine.get(FRAME + 0x820, 'Q')
    primary = {r: set(block_vector(machine, fn + 0x30)) for r, fn in capture.functions.items()}
    symbols = {capture.symbol_id(p): DirectTarget(r, int(p not in primary[r]))
               for p, r in profile_symbols(machine, context, capture.functions).items() if r is not None}
    flags = {r: [machine.get(fn + offset, fmt)[0] for offset, fmt, _ in FLAGS] for r, fn in capture.functions.items()}
    ranks = {r: machine.get(fn + 0x290, 'I')[0] for r, fn in capture.functions.items()}
    discovery = previous['compiler']
    result = predict(stage, module, profile, discovery, source_blocks(capture), ranks, flags, capture.preserve_nops,
                     symbols, opcode_ids(capture), source_resolver(capture, module), tool)
    blocks, forms, order, _, _ = result
    built, ranges = rebuild_with_ranges(module, discovery, blocks, order, forms, tool, loaded, machine.output - loaded)
    return verify_native_prediction(machine, image, module, section, result, built, ranges)


def receipt(prior, runs, version):
    assert len(runs) == len(BASES) == 2
    shared = {k: v for k, v in runs[0].items() if k != 'linked_sha256'}
    assert shared == {k: v for k, v in runs[1].items() if k != 'linked_sha256'}
    linked = [dict(loaded=base, sha256=run['linked_sha256']) for base, run in zip(BASES, runs, strict=True)]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], llvm_version=version, result=shared, linked_images=linked,
                scope=['The starting graph, lifting metadata, function and switch registry come from Intel. '
                       'The model reads the Windows PE and shipped BTF0 and computes all subsequent passes and bytes.',
                       'The two profiled loops admitted for false-dependency analysis contain no eligible scalar merge, '
                       'including throughout the only direct callee. No conditional branch clears the misprediction gates.',
                       'The comparisons cover the graph and layout fingerprints at each pass, the final symbolic program, '
                       'branch relaxation, both relocation vectors, every function range and the complete raw and linked output.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        _, prior, runs = measure(args.dll, module, args.tables, args.members, partial(compare_run, tool=tool))
    args.out.write_text(json.dumps(receipt(prior, runs, version), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
