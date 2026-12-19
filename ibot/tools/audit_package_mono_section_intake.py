"""Rebuild Mono's selected instruction streams, switch tables and control flow directly from its Windows PE."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from ..reference.direct_function_discovery import decoder_window
from ..reference.llvm_x86_decode import decode_source
from ..reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from .audit_package_mono_compiler_intake import measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE, fingerprint
from .audit_package_mono_optimization_passes import ModuleCompiler
from .decoded_dispatch_inputs import source_resolver
from .llvm19_mc import build_encoder, instruction_flags
from .pe_image_switches import image_tables, source_code_ends
from .pe_profile_intake import bind_instruction, candidate_windows, import_slots, is_import_jump, partition
from .xed_section_index import build_scanner, section_index


@dataclass
class SelectedCode:
    groups: dict
    edges: dict
    tables: dict
    imports: set[int]
    evidence: dict


def project(module, section, decoded, profile, registered, mc, xed):
    mapped = module.get_memory_mapped_image()
    heads, failures = section_index(xed, mapped, section.VirtualAddress, section.Misc_VirtualSize)
    root, = struct.unpack_from('<I', profile)
    branch_bytes, range_bytes = profile_vectors(profile, root)
    outgoing, incoming, _ = attach_sections(BRANCH.iter_unpack(branch_bytes), RANGE.iter_unpack(range_bytes),
                                              (0,), 0, profile_sections(module, 0))
    _, windows = candidate_windows(module, section, decoded, outgoing, incoming)
    admitted = {r: end for r, end, ok in windows if ok}
    limits = {r: admitted[r] for r in sorted(registered)}
    tables, clipped = image_tables(module, mapped, limits, set(heads), failures)
    ends, trimmed = source_code_ends(mapped, limits, tables, failures)
    bodies = {r: decode_source(mc, mapped[r:end], r) for r, end in ends.items()}
    cases = {pc: (t.owner, t.address, t.targets) for pc, t in tables.items()}
    groups, edges = partition(bodies, cases, instruction_flags(mc))
    rows = [dict(owner=t.owner, jump=t.jump, table=t.address, slots=len(t.targets),
                 targets_sha256=fingerprint(t.targets)['sha256'], zero_replacements=[[i, t.upper] for i in t.zeros])
            for t in sorted(tables.values(), key=lambda t: t.jump)]
    evidence = dict(instruction_starts=fingerprint(heads), failure_positions=fingerprint(failures),
                    candidates=fingerprint(r for r, _, _ in windows), admitted=fingerprint(admitted),
                    clipped_windows=sum(decoder_window(r, end, failures)[0] != end for r, end in admitted.items()),
                    source_extents=fingerprint(v for pair in ends.items() for v in pair),
                    trailing_breakpoints_excluded=trimmed, adjacent_tables_clipped=clipped, tables=rows)
    return SelectedCode(groups, edges, tables, import_slots(module), evidence)


def compare(source, graph, resolve, previous):
    evidence = source.evidence
    for key, ref in (('instruction_starts', 'intel_instruction_starts'), ('failure_positions', 'failure_positions'),
                     ('candidates', 'candidates')):
        assert evidence[key] == previous['scan'][ref]
    for key in ('admitted', 'clipped_windows'):
        assert evidence[key] == previous['workers'][key]
    discovery = previous['compiler']
    retained = set(discovery['retained_table_jumps'])
    native_tables = {t['jump']: t for t in discovery['tables_after_frequency'] if t['jump'] in retained}
    assert source.tables.keys() == native_tables.keys()
    for table in evidence['tables']:
        actual = native_tables[table['jump']]
        assert all(actual[k] == v for k, v in table.items()), hex(table['jump'])

    records = graph['functions']
    assert source.groups.keys() == records.keys()
    native_labels = {b[1]: r + b[3] for r, rec in records.items() for b in rec[6]}
    fetches = {t.load: t for t in source.tables.values()}
    starts = {t.address for t in source.tables.values()}
    counts, types = Counter(), Counter()

    def symbol(kind, rva):
        return kind, rva

    for r, blocks in source.groups.items():
        layout, native = records[r][5:]
        labels = {b[0]: r + b[3] for b in native}
        assert tuple(blocks) == tuple(labels.values()) == tuple(labels[i] for i in layout), hex(r)
        counts.update(functions=1, blocks=len(blocks))
        for block in native:
            pc = r + block[3]
            ordered = source.edges[pc]
            assert ordered == tuple(labels[i] for i in block[5]), hex(pc)
            counts['edges'] += len(ordered)
            for src, index in zip(blocks[pc], block[-1], strict=True):
                import_tail = is_import_jump(src, source.imports)
                row, _, _ = bind_instruction(src, blocks, source.groups, starts, symbol, import_tail,
                                             image_switch=fetches.get(src.address))
                name, flags, operands = graph['forms'][index]
                assert (row.opcode, row.flags) == (name, flags), hex(src.address)
                for ours, (kind, value) in zip(row.operands, operands, strict=True):
                    if kind == 5:
                        target = ('block', native_labels[value]) if value in native_labels else resolve(value)
                        expected = target[1] if target[0] == 'block' else target
                        assert ours == (5, expected), hex(src.address)
                        types[target[0]] += 1
                    else:
                        assert ours == (kind, value), hex(src.address)
                        counts['register_or_immediate_operands'] += 1
                counts.update(instructions=1, import_jumps=int(import_tail), image_relative_loads=int(src.address in fetches),
                              breakpoint_instructions=int(name == 'INT3'))
    return dict(source=evidence, compared=dict(counts), symbolic_operands=dict(types))


def receipt(prior, runs, xed_version, llvm_version):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES,
                xed_version=xed_version, llvm_version=llvm_version, result=runs[0],
                scope=['The 601 selected function starts are supplied. The Windows PE and shipped BTF0 determine '
                       'the section index, candidate windows, function ends, switch sites and destinations, source '
                       'instructions, symbols, block boundaries and successor order.',
                       'The original compiler supplies the comparison graph at its first default pass. Profile weights '
                       'and instruction annotations are separate from this comparison.'])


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
        xed_version, llvm_version = (subprocess.check_output([t, '--version'], text=True).strip() for t in (xed, mc))
        assert (xed_version, llvm_version) == ('v2025.06.08', '19.1.7')
        source = None

        def run(image, module, raw, section, profile, decoded, previous, loaded):
            nonlocal source
            if source is None:
                source = project(module, section, decoded, profile, registered, mc, xed)
            machine = ModuleCompiler(image, module, raw, loaded)
            initialize_handler_cache(machine, image)
            replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
            capture = EarlyBlocks(machine, image)
            graph = capture.snapshot()
            return compare(source, graph, source_resolver(capture, module), previous)

        _, prior, runs = measure(args.dll, module_path, args.tables, args.members, run)
    args.out.write_text(json.dumps(receipt(prior, runs, xed_version, llvm_version), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
