"""Compare Windows PE and BTF0 frequency selection and first-pass flow with Intel's Mono translation."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as reg

from ..reference.llvm_x86_decode import decode_source
from ..reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from .audit_package_mono_compiler_intake import measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, EVIDENCE, FILTER, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE, fingerprint
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_ranges_to_edges import WRITE_EDGE
from .audit_package_translation_handoff import DEFAULT_FREQUENCY
from .llvm19_mc import build_encoder, instruction_flags
from .pe_image_switches import image_tables, source_code_ends
from .pe_profile_flow import DiscoveryFlow, discover, lifted_flow
from .pe_profile_intake import candidate_windows, partition
from .xed_section_index import build_scanner, section_index


@dataclass
class ProfileFlow:
    discovery: DiscoveryFlow
    functions: dict
    edges: dict


def project(module, section, profile, decoded, registered, xed, mc):
    mapped = module.get_memory_mapped_image()
    heads, failures = section_index(xed, mapped, section.VirtualAddress, section.Misc_VirtualSize)
    indexed = set(heads)
    root, = struct.unpack_from('<I', profile)
    branches, ranges = profile_vectors(profile, root)
    outgoing, incoming, ranges = attach_sections(BRANCH.iter_unpack(branches), RANGE.iter_unpack(ranges),
                                                 (0,), 0, profile_sections(module, 0))
    _, windows = candidate_windows(module, section, decoded, outgoing, incoming)
    limits = {r: end for r, end, admitted in windows if admitted}
    tables, _ = image_tables(module, mapped, limits, indexed, failures)
    discovery = discover(mapped, limits, indexed, failures, tables, incoming, outgoing, ranges)
    selected = {r: limits[r] for r in sorted(registered)}
    selected_tables = {pc: t for pc, t in tables.items() if t.owner in selected}
    ends, _ = source_code_ends(mapped, selected, selected_tables, failures)
    bodies = {r: decode_source(mc, mapped[r:end], r) for r, end in ends.items()}
    cases = {pc: (t.owner, t.address, t.targets) for pc, t in selected_tables.items()}
    groups, edges = partition(bodies, cases, instruction_flags(mc))
    expanded = discovery.expanded_branches(outgoing)
    functions = {r: lifted_flow(r, blocks, edges, selected_tables, expanded, incoming)
                 for r, blocks in groups.items()}
    return ProfileFlow(discovery, functions, edges)


def rows_fingerprint(rows):
    return fingerprint(value for row in rows for value in row)


def compare(source, native_candidates, native_hottest, native_updates, graph):
    discovery = source.discovery
    assert set(discovery.owners) == set(native_candidates)
    assert native_hottest.keys() <= discovery.hottest.keys()
    assert all(discovery.hottest[r] == count for r, count in native_hottest.items())
    hot = sorted(r for r, count in discovery.hottest.items() if count > DEFAULT_FREQUENCY)
    assert hot == sorted(r for r, count in native_hottest.items() if count > DEFAULT_FREQUENCY)
    updates = sorted(discovery.updates)
    assert updates == sorted(native_updates)
    assert source.functions.keys() == graph['functions'].keys()
    combined, visits, weights = [], [], []
    counts = Counter()
    for r, native in sorted(graph['functions'].items()):
        frequency, active, blocks, edges = source.functions[r]
        assert frequency == native[0] and active == bool(native[2]), hex(r)
        combined.append((r, frequency, int(active)))
        counts.update(functions=1, complete_control_flow=int(active))
        locations = {b[0]: r + b[3] for b in native[6]}
        assert list(blocks) == list(locations.values())
        for b in native[6]:
            pc = r + b[3]
            assert blocks[pc] == b[4], hex(pc)
            assert source.edges[pc] == tuple(locations[i] for i in b[5]), hex(pc)
            assert edges[pc] == tuple(b[6]), hex(pc)
            visits.append((r, pc, blocks[pc]))
            weights.extend((r, pc, dst, count, misses)
                           for dst, (count, misses) in zip(source.edges[pc], edges[pc], strict=True))
    return dict(decoded_functions=fingerprint(sorted(discovery.owners)),
                secondary_functions=sum(r != owner for r, owner in discovery.owners.items()),
                scored_functions=len(native_hottest), scores_sha256=rows_fingerprint(sorted(native_hottest.items()))['sha256'],
                exactly_at_threshold=sum(n == DEFAULT_FREQUENCY for n in native_hottest.values()),
                threshold=DEFAULT_FREQUENCY, above_threshold=fingerprint(hot),
                range_updates=len(updates), range_updates_sha256=rows_fingerprint(updates)['sha256'],
                first_pass=dict(**counts, blocks=len(visits), ordered_edges=len(weights),
                                function_profile_sha256=rows_fingerprint(combined)['sha256'],
                                block_visits_sha256=rows_fingerprint(visits)['sha256'],
                                ordered_edge_profiles_sha256=rows_fingerprint(weights)['sha256']))


def receipt(prior, runs, versions):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES,
                xed_version=versions[0], llvm_version=versions[1], result=runs[0],
                scope=['Discovery starts, frequency decisions and range-to-edge updates are computed from the PE and BTF0.',
                       'The final selected starts are supplied to the first-pass profile comparison. Every function count, '
                       'control-flow flag, block count, ordered edge Count and Miss is compared with the original.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--xed-kit', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module_path = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    registered = json.loads((EVIDENCE / 'package-mono-dispatch-image.json').read_bytes())['result']['function_order']
    with TemporaryDirectory() as directory:
        mc = build_encoder(Path(directory))
        xed = build_scanner(args.xed_kit, Path(directory))
        versions = tuple(subprocess.check_output([t, '--version'], text=True).strip() for t in (xed, mc))
        assert versions == ('v2025.06.08', '19.1.7')
        source = None

        def run(image, module, raw, section, profile, decoded, previous, loaded):
            nonlocal source
            if source is None:
                source = project(module, section, profile, decoded, registered, xed, mc)
            machine = ModuleCompiler(image, module, raw, loaded)
            initialize_handler_cache(machine, image)
            candidates, hottest, updates = [], {}, []

            def capture(vm, pc, size, site):
                if site == WRITE_EDGE:
                    a, b, n = (vm.reg_read(r) for r in (reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8, reg.UC_X86_REG_R9))
                    updates.append((a - loaded, b - loaded, n))
                elif site == FILTER:
                    for r, fn in machine.functions().items():
                        lo, hi = machine.get(fn + 0x40, '2Q')
                        hottest[r] = max((machine.get(machine.get(at, 'Q')[0] + 0x1c0, 'Q')[0]
                                          for at in range(lo, hi, 8)), default=0)
                else:
                    candidates.extend(machine.functions())

            # This is the worker-loop exit, before the section's structural cleanup.
            machine.watch((0x1818bd, WRITE_EDGE, FILTER), capture)
            replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
            return compare(source, candidates, hottest, updates, EarlyBlocks(machine, image).snapshot())

        _, prior, runs = measure(args.dll, module_path, args.tables, args.members, run)
    args.out.write_text(json.dumps(receipt(prior, runs, versions), indent=2) + '\n')


if __name__ == '__main__':
    main()
