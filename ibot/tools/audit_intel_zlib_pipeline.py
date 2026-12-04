"""Rebuild and execute Windows zlib from the decoded program before Intel's first optimization."""

import argparse
import gc
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_inlining import InlineGraph
from .decoded_dispatch_inputs import opcode_ids, source_blocks, source_resolver
from .decoded_dispatch_pipeline import predict_decoded, verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .zlib_workload import execute_translated_exports


def predict(graph, module, tool):
    functions = graph.read()
    capture = graph.capture
    headers = source_blocks(capture)
    original_target = source_resolver(capture, module)
    opcodes = opcode_ids(capture)
    ranks = {rva: capture.machine.get(fn + 0x290, 'I')[0] for rva, fn in capture.functions.items()}
    return predict_decoded(functions, headers, opcodes, ranks, graph.symbols, graph.tags, graph.profile_entries,
                           original_target, tool)


def compare_run(image, module, raw, section, decoded, wire, loaded, tool):
    machine, discovery, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    graph = InlineGraph(machine, image)
    predicted = predict(graph, module, tool)
    blocks, forms, order, _, _ = predicted
    output_rva = machine.output - loaded
    built, ranges = rebuild_with_ranges(module, discovery['compiler'], blocks, order, forms, tool, loaded, output_rva)
    execution = execute_translated_exports(raw, loaded, built[-1], output_rva, ranges)

    # Intel begins its first pass after prediction, linking and the export checks.
    result = verify_native_prediction(machine, image, module, section, predicted, built, ranges)
    return dict(**result, execution=execution)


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
