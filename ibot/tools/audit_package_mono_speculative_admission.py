"""Compare the optional speculative boundary filter on the shipped Mono PE and BTF0."""

import argparse
from dataclasses import astuple
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_catalog import RETURNED, TABLE_READY, WORKER
from .audit_package_mono_boundary_intake import BoundaryTrace, check_boundary
from .audit_package_mono_compiler_intake import measure
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE, fingerprint
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_mono_profile_flow import rows_fingerprint
from .audit_package_translation_handoff import DEFAULT_FREQUENCY
from .pe_function_admission import scan_profiled_section, select_functions
from .xed_section_index import build_scanner


SPEC_OPTION, UNSAFE_OPTION = 0x240, 0x238


class SpeculativeCompiler(ModuleCompiler):
    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        unsafe, speculative = (self.get(options + offset, 'Q')[0] for offset in (UNSAFE_OPTION, SPEC_OPTION))
        assert self.get(unsafe + 0x30, 'I') == (1,) and self.get(speculative + 0x30, 'I') == (0,)
        self.put(speculative + 0x30, 'I', 1)


def compare_native(image, module, raw, section, wire, decoded, previous, loaded, scanned, predicted):
    compiler = SpeculativeCompiler(image, module, raw, loaded)
    assert compiler.apply_image_relocations(module) == previous['dir64_relocations']
    start, end = section.VirtualAddress, section.VirtualAddress + section.Misc_VirtualSize
    _, profile, outgoing, incoming, _ = compiler.prepare_discovery(module, wire, start, end)
    outgoing = {a - loaded: {b - loaded: value for b, value in group.items()} for a, group in outgoing.items()}
    windows, failures, scan = compiler.scan(module, section, outgoing, {a - loaded for a in incoming}, decoded)
    trace = BoundaryTrace(compiler, section)
    _, workers = compiler.decode(windows, failures)
    filters = compiler.select(profile)
    assert json.loads(json.dumps(scan)) == previous['scan']
    assert workers == previous['workers'] and filters == previous['filters']

    # Supply the native module filename normally carried by the enclosing caller.
    compiler.put(FRAME + 0xe88, 'Q', compiler.path)
    catalog = []
    compiler.watch((WORKER, TABLE_READY), lambda vm, pc, size, site: catalog.append(site))
    compiler.run(FILTERED, RETURNED)
    assert catalog == [WORKER]
    retained = {rva: rva + compiler.get(fn + 8, 'Q')[0] for rva, fn in compiler.functions().items()}
    assert retained == predicted.retained_extents() and tuple(retained) == trace.retained
    boundary = check_boundary(scanned, predicted, trace)
    return dict(candidates=boundary['candidates'], initially_flagged=boundary['initially_flagged'],
                cleared=boundary['cleared'], resized=boundary['resized'], excluded=boundary['excluded'],
                boundary_fields_sha256=boundary['boundary_fields_sha256'], retained=boundary['retained'],
                retained_extents_sha256=rows_fingerprint(retained.items())['sha256'],
                retained_extent_bytes=sum(end - rva for rva, end in retained.items()),
                signature_worker_entered=bool(catalog), signature_table_selected=TABLE_READY in catalog)


def compare_modes(scanned, default, speculative, baseline):
    decisions = default.decisions
    assert decisions.keys() == speculative.decisions.keys()
    fields = rows_fingerprint((rva, *astuple(row)) for rva, row in decisions.items())['sha256']
    assert fields == baseline['boundary_fields_sha256']
    old, new = default.retained_extents(), speculative.retained_extents()
    assert fingerprint(old) == baseline['retained'] and new.items() <= old.items()
    assert [rva for rva, row in decisions.items() if row.excluded] == baseline['excluded']
    excluded = []
    for rva in sorted(old.keys() - new.keys()):
        row = speculative.decisions[rva]
        assert row.excluded and astuple(row)[:-1] == astuple(decisions[rva])[:-1]
        exception_end = scanned.extents[rva]
        excluded.append(dict(rva=rva, decoded_size=row.size, reconciled_size=row.final_size,
                             exception_size=exception_end - rva, preserve_size=row.preserve_size,
                             call_flag=row.calls))
    assert excluded
    assert all(astuple(row)[:-1] == astuple(speculative.decisions[rva])[:-1] for rva, row in decisions.items())
    return dict(default=dict(boundary_fields_sha256=fields, retained=fingerprint(old),
                             retained_extents_sha256=rows_fingerprint(old.items())['sha256'],
                             retained_extent_bytes=sum(end - rva for rva, end in old.items())),
                added_exclusions=excluded, preserved_size_exclusions=sum(row['preserve_size'] for row in excluded))


def audit(dll, module_path, tables, members, kit):
    baseline = json.loads((EVIDENCE / 'package-mono-boundary-intake.json').read_bytes())
    overrides = json.loads((EVIDENCE / 'application-overrides.json').read_bytes())
    preset_targets = {name: row['assignments']['TargetImageList'] for row in overrides['comparison']['witnesses']
                      if row['assignments'].get('DoSpecFilter') for name in row['applications']}
    assert preset_targets.keys() == {'FarCry6', 'NarakaBladepoint'}
    assert all(MODULE.casefold() not in {module.casefold() for module in names} for names in preset_targets.values())
    scanned = predicted = portable = None
    with TemporaryDirectory() as temporary:
        xed = build_scanner(kit, Path(temporary))
        version = subprocess.check_output([xed, '--version'], text=True).strip()
        assert version == 'v2025.06.08'

        def replay(image, module, raw, section, profile, decoded, previous, loaded):
            nonlocal scanned, predicted, portable
            if scanned is None:
                scanned = scan_profiled_section(module, section, profile, decoded, xed)
                default = select_functions(module, scanned, decoded[2], DEFAULT_FREQUENCY)
                predicted = select_functions(module, scanned, decoded[2], DEFAULT_FREQUENCY, speculative=True)
                portable = compare_modes(scanned, default, predicted, baseline['result']['boundary'])
            return compare_native(image, module, raw, section, profile, decoded, previous, loaded, scanned, predicted)

        _, discovery, runs = measure(dll, module_path, tables, members, replay)
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    assert discovery['shipped_sha256'] == baseline['shipped_sha256']
    return dict(dll_sha256=REFERENCE_SHA256, module=MODULE, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=discovery['shipped_sha256'], load_addresses=BASES, xed_version=version,
                settings=dict(DoFilterUnSafe=1, DoSpecFilter_default=0, DoSpecFilter_replay=1,
                              supplied='32-bit option write after the original settings constructor',
                              shipped_preset_targets=preset_targets),
                speculative=runs[0], **portable,
                scope='The comparison stops after boundary exclusions and the module signature worker, before optimization.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--xed-kit', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    source = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, source, args.tables, args.members, args.xed_kit), indent=2) + '\n')
