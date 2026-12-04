"""Compare enabled forward vectorization with Intel's default measured zlib translation."""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_zlib_compilation as z
from .audit_intel_vectorizer_read_pe import FILTERS, FRAME, LOWER, OPTIONS_GLOBAL, PASS, SETTING, SLOT, STACK_ALIGNMENT
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder, register_aliases
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import execute_translated_exports


def compare(image, module, raw, section, decoded, wire, base, tool, target, baseline):
    source = build(module, section, decoded, wire, tool, base)
    self_loops = sum(edge.target == block.label for fn in source.functions.values()
                     for block in fn.blocks for edge in block.successors)
    assert self_loops > 0
    predicted = predict(source, tool, report_cold_sites=True, vector_target=target)
    blocks, forms, order, _, decisions = predicted
    assert decisions['vectorization'] == []
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
    machine, _, initial = z.initialize_compiler(image, module, raw, section, wire, decoded, base)
    compare_entry(source, InlineGraph(machine, image), module, base)
    settings, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + SLOT, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,) and machine.get(machine.base + STACK_ALIGNMENT, 'B') == (1,)
    machine.put(option + 0x30, 'I', 1)
    events = Counter()

    def visit(vm, pc, size, site):
        events[site] += 1

    machine.watch((*FILTERS, LOWER), visit)
    context, = machine.get(FRAME + 0x820, 'Q')
    passes = run_passes(machine, image, context, initial['compiler']['dispatch_input'], settings={SETTING: 1})
    vector_pass, = (row for row in passes['passes'] if row['name'] == PASS)
    assert not vector_pass['changed_function_rvas'] and not events
    result = verify_native_prediction(machine, image, module, section, predicted, built, ranges, observed_passes=passes)
    execution = execute_translated_exports(raw, base, built[-1], output, ranges)
    assert result['linked_sha256'] == baseline['linked_sha256'] and execution == baseline['execution']
    return dict(selected_functions=len(source.functions), blocks=len(source.headers), self_edges=self_loops,
                changed_functions=vector_pass['changed_function_rvas'], native_filter_or_lowering_visits=sum(events.values()),
                checked_passes=len(passes['passes']), linked_bytes=len(built[-1]), linked_sha256=result['linked_sha256'],
                execution=execution)


def audit(dll, library):
    image, module, raw, section, decoded = z.program_inputs(dll, library)
    wire = z.verified_workload_profile(raw)
    path = Path(__file__).resolve().parents[1] / 'evidence/intel-1.0.10072.1125/zlib-pe-dispatch-image.json'
    baseline = json.loads(path.read_bytes())
    assert baseline['module_sha256'] == z.MODULE_SHA256 and baseline['profile_sha256'] == z.sha(wire)
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        target = target_registers(image, llvm_lift_tables(tool), register_aliases(tool))
        runs = []
        for base in z.BASES:
            runs.append(compare(image, module, raw, section, decoded, wire, base, tool, target, baseline['result']))
            gc.collect()
    assert len(runs) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256,
                profile_sha256=z.sha(wire), load_addresses=z.BASES, result=runs[0])


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2) + '\n')
