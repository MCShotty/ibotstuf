"""Compare an independent Windows PE and BTF0 reconstruction against the original Intel compiler."""

import argparse
import gc
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ..reference.decoded_call_promotion import annotation_value
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_inlining import InlineGraph, prime
from .decoded_dispatch_pipeline import verify_native_prediction
from .decoded_dispatch_inputs import source_blocks, source_resolver
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import CALL_PROFILE, COUNT, INDEX_REGISTER, SOURCE_TAGS, build
from .zlib_workload import execute_translated_exports


def compare_entry(source, graph, module, loaded):
    switch_tags = {key: graph.tags[name] for name, key in SOURCE_TAGS.items()
                   if name in graph.tags and key not in (CALL_PROFILE, COUNT)}
    observed = graph.read(extra_tags=switch_tags.values())
    fields = source_blocks(graph.capture)
    resolve = source_resolver(graph.capture, module)
    locations = {b.label: r + fields[b.label].offset for r, f in observed.items() for b in f.blocks}

    def operands(row, local, external):
        return tuple((k, ('block', local[v]) if v in local else external(v)) if k == 5 else (k, v)
                     for k, v in prime(row))

    def targets(entries, owners):
        return tuple((('function', owners[e.symbol].function) if e.symbol else ('source', e.address - loaded),
                      e.count, e.misses) for e in entries)

    assert source.functions.keys() == observed.keys()
    # Source block labels are PE RVAs. The original graph uses allocated symbols.
    local = {pc: pc for pc in source.headers}
    for rva, fn in source.functions.items():
        ref = observed[rva]
        assert (fn.count, fn.eligible, fn.profile_quality, fn.translatable, fn.state, fn.excluded, fn.preserve_nops,
                fn.inline_candidate_allowed) == (ref.count, ref.eligible, ref.profile_quality, ref.translatable,
                                                ref.state, ref.excluded, ref.preserve_nops, ref.inline_candidate_allowed)
        assert fn.entry == locations[ref.entry] and fn.anchors == {locations[k] for k in ref.anchors}
        assert fn.layout == tuple(locations[k] for k in ref.layout)
        for b, other in zip(fn.blocks, ref.blocks, strict=True):
            assert b.label == locations[other.label] and source.headers[b.label] == fields[other.label]
            assert (b.count, b.dynamic_branch) == (other.count, other.dynamic_branch)
            assert [(e.target, e.kind, e.samples, e.misses) for e in b.successors] == [
                (locations[e.target], e.kind, e.samples, e.misses) for e in other.successors]
            for row, actual in zip(b.code, other.code, strict=True):
                assert (row.opcode, row.flags) == (actual.opcode, actual.flags)
                assert operands(row, local, source.targets.__getitem__) == operands(actual, locations, resolve)
                for tag in (4, 5, 8):
                    assert annotation_value(row, tag) == annotation_value(actual, tag)
                for tag, original_tag in switch_tags.items():
                    handle = annotation_value(actual, original_tag)
                    assert (annotation_value(row, tag) is None) == (handle is None)
                    if handle is not None and tag == INDEX_REGISTER:
                        switch = source.image_switches[row.location]
                        fetch, = (p for p in b.code if p.location == switch.load)
                        assert fetch.operands[3] == (1, graph.capture.machine.get(handle+8, 'H')[0])
                handle = annotation_value(row, COUNT)
                actual_count = annotation_value(actual, graph.tags.get('Count', -1))
                assert (handle is None) == (actual_count is None)
                if handle is not None:
                    assert source.counts[handle] == graph.counts[actual_count]
                actual_profile = annotation_value(actual, graph.tags.get('CallProfile', -1))
                assert (annotation_value(row, CALL_PROFILE) is None) == (actual_profile is None)
                assert targets(source.profile_entries(row), source.symbols) == targets(graph.profile_entries(actual), graph.symbols)


def compare_run(image, module, raw, section, decoded, wire, loaded, tool, *, inspect=None, observe_layout=None,
                observe_conversion_input=None):
    source = build(module, section, decoded, wire, tool, loaded)
    predicted = predict(source, tool, report_cold_sites=True, observe_conversion_input=observe_conversion_input)
    blocks, forms, order, _, _ = predicted
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    if observe_layout is not None:
        observe_layout(blocks, built[2])
    execution = execute_translated_exports(raw, loaded, built[-1], output_rva, ranges)

    # The reference compiler is initialized only after the reconstructed exports have run.
    machine, native, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, loaded)
    assert machine.output == loaded + output_rva
    assert source.evidence['candidates'] == native['scan']['candidates']
    assert source.evidence['admitted'] == native['workers']['admitted'] == native['filters']['structurally_retained']
    assert source.evidence['selected'] == native['filters']['frequency_retained']
    actual_tables = native['compiler']
    assert source.discovery['retained_table_jumps'] == actual_tables['retained_table_jumps']
    for ours, theirs in zip(source.evidence['switches'], actual_tables['tables_after_frequency'], strict=True):
        assert all(ours[k] == theirs[k] for k in ours)
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    extra = inspect(machine, built, ranges) if inspect else {}
    result = verify_native_prediction(machine, image, module, section, predicted, built, ranges)
    return dict(source=source.evidence, **result, execution=execution, **extra)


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
                scope=['The reconstruction reads the Windows zlib PE, the measured BTF0 and upstream LLVM 19.1.7 '
                       'descriptors. It builds and executes the image before invoking the Intel compiler for comparison.',
                       'This input contains runtime-function extents, import thunks and one bounded table-relative switch. '
                       'The measured profile comes from execution of the original zlib exports under x86-64 emulation.'])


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
