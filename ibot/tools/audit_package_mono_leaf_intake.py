"""Reconstruct the profiled Mono functions without unwind entries and compare Intel's pass inputs."""

import argparse
from collections import Counter
from functools import partial
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ..reference.decoded_call_promotion import annotation_value
from ..reference.pe_switch_profile import exception_function_extents
from .audit_intel_inline_candidates import FLAGS
from .audit_intel_zlib_inlining import prime
from .audit_package_mono_compiler_intake import measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_mono_promotion import capture_stage
from .decoded_dispatch_inputs import source_blocks, source_resolver
from .llvm19_mc import build_encoder
from .pe_profile_intake import SOURCE_TAGS, build


def bindings(operands, blocks, external):
    return tuple((kind, ('block', blocks[value]) if value in blocks else external(value)) if kind == 5
                 else (kind, value) for kind, value in operands)


def profile_targets(entries, owners, loaded):
    targets = []
    for symbol, address, count, misses in entries:
        if symbol:
            assert address == 0
            target = ('function', owners[symbol])
        else:
            target = ('source', address - loaded)
        targets.append((target, count, misses))
    return targets


def compare(source, stage, headers, flags, preserve_nops, resolve, read_count, extents, discovery):
    graph = stage['graph']['functions']
    assert source.functions.keys() == graph.keys() - extents.keys()
    locations = {b[1]: r + b[3] for r, record in graph.items() for b in record[6]}
    local = {pc: pc for pc in source.headers}
    annotations = {(r, b, i): dict(pairs) for r, b, i, pairs in stage['annotations'] if r in source.functions}
    owners = {key: target.function for key, target in source.symbols.items()}
    registers = {}
    for fn in source.functions.values():
        for block in fn.blocks:
            for row in block.code:
                if annotation_value(row, SOURCE_TAGS['PICJumpTableRelatedInstr']) is not None and row.opcode == 'MOVSX64rm32':
                    kind, registers[row.location] = prime(row)[3]
                    assert kind == 1
    checked = Counter()
    for rva, fn in source.functions.items():
        count, quality, cfg, state, excluded, layout, blocks = graph[rva]
        assert (fn.count, fn.profile_quality, fn.translatable, fn.state, fn.excluded) == (count, quality, cfg, state, excluded)
        assert (fn.preserve_nops, fn.inline_candidate_allowed) == (rva in preserve_nops, not any(flags[rva][:4]))
        labels = {ordinal: rva + offset for ordinal, _, _, offset, *_ in blocks}
        assert fn.entry == labels[layout[0]] and fn.layout == tuple(labels[b] for b in layout)
        assert fn.anchors == {rva + b[3] for b in blocks if b[2] & 255}
        checked.update(functions=1, inline_candidates=int(fn.inline_candidate_allowed))
        for block, original in zip(fn.blocks, blocks, strict=True):
            ordinal, symbol, _, _, visits, successors, weights, indices = original
            assert block.label == labels[ordinal] and source.headers[block.label] == headers[symbol]
            assert block.count == visits and tuple(e.target for e in block.successors) == tuple(labels[i] for i in successors)
            assert [(e.samples, e.misses) for e in block.successors] == list(weights)
            checked.update(blocks=1, edges=len(successors))
            for i, (row, index) in enumerate(zip(block.code, indices, strict=True)):
                name, mc_flags, operands = stage['graph']['forms'][index]
                assert (row.opcode, row.flags) == (name, mc_flags), (hex(rva), hex(row.location))
                assert bindings(prime(row), local, source.targets.__getitem__) == bindings(operands, locations, resolve)
                checked.update(instructions=1, symbolic_operands=sum(kind == 5 for kind, _ in operands))
                actual = annotations.get((rva, ordinal, i), {})
                for tag in (4, 5, 6, 8):
                    value = annotation_value(row, tag)
                    assert value == actual.get(tag), (hex(row.location), tag, value, actual.get(tag))
                    if value is not None:
                        checked[f'builtin_{tag}'] += 1
                for name, tag in SOURCE_TAGS.items():
                    value = annotation_value(row, tag)
                    handle = actual.get(stage['tags'][name])
                    assert (value is None) == (handle is None), (hex(row.location), name)
                    if value is None:
                        continue
                    checked[name] += 1
                    if name == 'Count':
                        assert source.counts[value] == read_count(handle)
                    elif name == 'CallProfile':
                        our_targets = [(e.symbol, e.address, e.count, e.misses) for e in source.profiles[value]]
                        expected = profile_targets(stage['profiles'][handle], stage['symbols'], stage['loaded'])
                        assert profile_targets(our_targets, owners, stage['loaded']) == expected
                        checked['profile_targets'] += len(expected)
                    elif name == 'JTIndexReg':
                        assert registers[source.image_switches[value].load] == stage['values'][handle]
    expected = {t['jump']: t for t in discovery['tables_after_frequency']
                if t['owner'] in source.functions and t['jump'] in discovery['retained_table_jumps']}
    assert source.image_switches.keys() == expected.keys()
    for table in source.evidence['switches']:
        assert all(expected[table['jump']][k] == v for k, v in table.items())
    removed = {entry['rva'] for entry in source.evidence['boundary_exclusions']}
    assert removed <= set(discovery['boundary_removals'])
    return dict(source=source.evidence, compared=dict(checked))


def compare_run(image, module, raw, section, profile, decoded, previous, loaded, *, tool):
    extents = dict(exception_function_extents(module, section))
    order = json.loads((EVIDENCE / 'package-mono-dispatch-image.json').read_bytes())['result']['function_order']
    # Only the registry of the other functions is needed to classify external call symbols.
    source = build(module, section, decoded, profile, tool, loaded, leaves_only=True,
                   other_functions=[r for r in order if r in extents])
    machine = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(machine, image)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    capture = EarlyBlocks(machine, image)
    stage = capture_stage(capture)
    flags = {r: [machine.get(fn + offset, fmt)[0] for offset, fmt, _ in FLAGS] for r, fn in capture.functions.items()
             if r in source.functions}
    return compare(source, stage, source_blocks(capture), flags, capture.preserve_nops, source_resolver(capture, module),
                   lambda h: machine.get(h + 8, 'Q')[0], extents, previous['compiler'])


def receipt(prior, runs, version):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version, result=runs[0],
                scope=['Inputs are the shipped Windows Mono PE and BTF0. The registered starts of the selected '
                       'unwind-covered functions are supplied solely to distinguish their symbols from source addresses.',
                       'Comparison covers the selected functions without unwind entries, their block and layout vectors, '
                       'instructions, symbolic operands, profile counts and all three bounded image-relative switches. '
                       'For the PIC address and related-instruction markers the comparison verifies their placement.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', type=Path, required=True)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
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
