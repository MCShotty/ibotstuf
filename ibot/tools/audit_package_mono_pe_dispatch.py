"""Compare the Mono PE and BTF0 reconstruction with the recorded original pass, range and image outputs."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE, fingerprint, independent_decode
from .audit_package_mono_symbolic_writer import input_digest
from .audit_package_trace_catalog import read_catalog
from .audit_package_translation_handoff import DEFAULT_FREQUENCY
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_function_admission import scan_profiled_section, select_functions
from .pe_profile_dispatch import build_graph, predict
from .pe_profile_flow import selected_flow
from .xed_section_index import build_scanner


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compare_placement(module, scanned, layout, tool, loaded, index, captures):
    source = build_graph(module, scanned, layout, loaded)
    blocks, forms, order, stages, decisions = predict(source, tool)
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)

    reference = json.loads((EVIDENCE / 'package-mono-dispatch-image.json').read_bytes())
    native = reference['result']
    assert stages == native['stages']
    assert list(order) == native['function_order']
    symbolic = input_digest(blocks, forms)
    assert symbolic == native['symbolic_inputs_sha256']
    for decision, value in decisions.items():
        if decision == 'indirect_transfers':
            assert all(native['decisions'][decision][k] == v for k, v in value.items())
        else:
            assert value == native['decisions'][decision], decision

    writer, _, _, initial, relocations, external, raw, linked = built
    assert all(native['writer'][key] == value for key, value in json.loads(json.dumps(writer)).items())
    initial_hash = sha(b''.join(struct.pack('<6I', *key, *row) for key, row in initial.items()))
    assert initial_hash == native['writer']['initial_descriptors_sha256']
    for key, rows in (('layout_relocations', relocations), ('source_relocations', external)):
        assert len(rows) == native['writer'][key]
        assert sha(b''.join(struct.pack('<6IQ', *row) for row in rows)) == native['writer'][key + '_sha256']
    records = json.loads((EVIDENCE / 'package-mono-image-writer.json').read_bytes())['result']['function_records']['rows']
    assert ranges.keys() == {r[0] for r in records}
    for row in records:
        assert ranges[row[0]] == ((row[3], row[4]), (row[5], row[6]) if row[5] < row[6] else None)
    assert sha(raw) == native['writer']['unlinked_sha256']
    placed = dict(loaded=loaded, sha256=sha(linked))
    assert placed == reference['linked_images'][index]
    if captures is not None:
        assert raw == (captures / f'original-writer-{index}.bin').read_bytes()
        assert linked == (captures / f'original-linked-{index}.bin').read_bytes()

    evidence = source.evidence
    return dict(selected=fingerprint(source.functions), blocks=evidence['blocks'], instructions=evidence['instructions'],
                ordered_edges=evidence['edges'], direct_count_sites=len(source.counts),
                indirect_profile_sites=len(source.profiles), indirect_profile_targets=sum(map(len, source.profiles.values())),
                promotion=decisions['indirect_transfers'], inline_sites=decisions['inlined_sites'],
                stage_fingerprints=stages, function_order=fingerprint(order), range_records=len(ranges),
                symbolic_program_sha256=symbolic, layout_relocations=len(relocations), source_relocations=len(external),
                image_bytes=len(raw), unlinked_sha256=sha(raw)), placed


def prepare_profiled_module(module_path, tables, members, kit, mc, directory):
    module_bytes = module_path.read_bytes()
    assert sha(module_bytes) == MODULE_HASH
    module = pefile.PE(data=module_bytes, fast_load=True)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    member = read_catalog(tables, members)[-1][TRACE + '.bin']['member']
    wire = (members / member).read_bytes()
    identity = json.loads((EVIDENCE / 'package-mono-module-discovery.json').read_bytes())
    assert sha(wire) == identity['shipped_sha256']
    decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    xed = build_scanner(kit, directory)
    versions = tuple(subprocess.check_output([tool, '--version'], text=True).strip() for tool in (xed, mc))
    assert versions == ('v2025.06.08', '19.1.7')
    scanned = scan_profiled_section(module, section, wire, decoded, xed)
    admission = select_functions(module, scanned, decoded[2], DEFAULT_FREQUENCY)
    layout = selected_flow(scanned, admission.retained_extents(), mc)
    return module, wire, scanned, layout, versions


def audit(dll, module_path, tables, members, kit, captures):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    with TemporaryDirectory() as directory:
        mc = build_encoder(Path(directory))
        module, wire, scanned, layout, versions = prepare_profiled_module(module_path, tables, members, kit, mc,
                                                                         Path(directory))
        results, placements = [], []
        for index, loaded in enumerate(BASES):
            result, placed = compare_placement(module, scanned, layout, mc, loaded, index, captures)
            results.append(result)
            placements.append(placed)
            gc.collect()
    assert len(results) == 2 and results[0] == results[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=sha(wire), xed_version=versions[0], llvm_version=versions[1], result=results[0],
                linked_images=placements, scope=[
                    'Selection, LLVM inputs, indirect target profiles, pass decisions and writer inputs are built '
                    'from the AMD64 PE and its shipped BTF0. Each placement is optimized and linked independently.',
                    'The comparison uses the native pass, final program, relocation, function-range and image '
                    'measurements recorded for this Intel build. The Mono workload exercises call and switch promotion, '
                    'inlining, ordering, splitting, branch repair and alignment. Its conditionals and scalar loops '
                    'do not trigger the misprediction and false-dependency rewrites.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', type=Path, required=True)
    cli.add_argument('--xed-kit', type=Path, required=True)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--compare-captures', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    result = audit(args.dll, module, args.tables, args.members, args.xed_kit, args.compare_captures)
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
