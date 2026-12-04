"""Compare independently selected PE functions and their first-pass profiles with Intel's Mono compiler."""

import argparse
from dataclasses import asdict, astuple
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ..reference.profile_records import U64_MAX
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_wrapper_profile import FILTERED, RECONCILED, UNSAFE_REMOVED
from .audit_package_mono_compiler_intake import measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE, fingerprint
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_mono_profile_flow import compare_weights, project_selected, rows_fingerprint
from .audit_package_translation_handoff import DEFAULT_FREQUENCY
from .llvm19_mc import build_encoder
from .pe_function_admission import BoundaryDecision, CaseProbe, scan_profiled_section, select_functions
from .pe_image_switches import OutsideCase
from .xed_section_index import build_scanner


OUTBOUND, CASE_MARK = 0x1a419f, 0x1a4818
OUTSIDE_WORD, CASE_TREE = 0x1a52fd, 0x1a590b


class BoundaryTrace:
    def __init__(self, machine, section):
        self.p = machine
        self.start = section.VirtualAddress
        self.end = self.start + section.Misc_VirtualSize
        self.conditions, self.marked = [], []
        self.cases, self.probes = {}, {}
        self.before, self.after, self.retained = {}, {}, ()
        self.active = None
        machine.watch((OUTBOUND, CASE_MARK, OUTSIDE_WORD, CASE_TREE), self.worker)
        machine.watch((FILTERED, RECONCILED, UNSAFE_REMOVED), self.boundaries)

    def worker(self, vm, pc, size, site):
        p, base = self.p, self.p.loaded
        frame = vm.reg_read(x.UC_X86_REG_RBP)
        if site in (OUTBOUND, CASE_MARK):
            owner = p.get(FRAME + 0xb50, 'Q')[0] - base
            jump = p.get(frame + 0x2c8, 'Q')[0] - base
            (self.conditions if site == OUTBOUND else self.marked).append((owner, jump))
        elif site == OUTSIDE_WORD:
            target = vm.reg_read(x.UC_X86_REG_RAX) - base
            self.active = None
            if self.start <= target < self.end:
                inst = p.get(frame + 0x2a0, 'Q')[0]
                self.active = p.get(inst + 0x50, 'Q')[0] - base
                self.cases[self.active] = OutsideCase(p.get(frame + 0x2c0, 'Q')[0] - base,
                                                      vm.reg_read(x.UC_X86_REG_RCX) - base,
                                                      vm.reg_read(x.UC_X86_REG_RDI) - base, target)
        elif self.active is not None:
            segments = []
            begin, end = p.get(frame + 0xc8, '2Q')
            for at in range(begin, end, 32):
                a, b = p.get(at, '2Q')
                pointers = struct.iter_unpack('<Q', vm.mem_read(a, b - a)) if b > a else ()
                segments.append(tuple(p.get(ptr, 'Q')[0] - base for ptr, in pointers))
            root, = p.get(frame + 0xe0, 'Q')
            pending, leaves = [root] if root else [], []
            while pending:
                node = pending.pop()
                target, kind, reason, children = p.get(node, 'Q3I')
                if children:
                    left, right = p.get(node + 0x18, '2Q')
                    pending.extend(child for child in (right, left) if child)
                else:
                    assert kind == 0
                    leaves.append((target if target == U64_MAX else target - base, reason))
            self.probes[self.active] = CaseProbe(tuple(segments), tuple(leaves))
            self.active = None

    def boundaries(self, vm, pc, size, site):
        p = self.p
        if site == FILTERED:
            for r, fn in p.functions().items():
                self.before[r] = (p.get(fn + 8, 'Q')[0], *(bool(p.get(fn + offset, 'B')[0])
                                                            for offset in (0x9a, 0x9f, 0xa0)))
        elif site == RECONCILED:
            self.after = {r: (p.get(fn + 8, 'Q')[0], bool(p.get(fn + 0x9f, 'B')[0]))
                          for r, fn in p.functions().items()}
        else:
            self.retained = tuple(p.functions())


def check_boundary(scanned, prediction, trace):
    expected_cases = {pc: scanned.outside[pc] for pc in prediction.probes}
    assert expected_cases == trace.cases
    assert prediction.probes == trace.probes
    assert sorted(prediction.conditionals) == sorted(trace.conditions)
    positive = sorted((expected_cases[pc].owner, pc) for pc, probe in prediction.probes.items() if probe.marks_window)
    assert positive == sorted(trace.marked)
    decisions = prediction.decisions
    assert decisions.keys() == trace.before.keys() == trace.after.keys()
    for r, decision in decisions.items():
        assert decision == BoundaryDecision(*trace.before[r], *trace.after[r]), hex(r)
    retained = prediction.retained_extents()
    assert list(retained) == list(trace.retained)
    probes = []
    for pc, case in sorted(expected_cases.items()):
        probe = prediction.probes[pc]
        probes.append(dict(jump_rva=pc, **asdict(case),
                           segments=[fingerprint(group) for group in probe.segments],
                           leaf_reasons=[reason for _, reason in probe.leaves],
                           leaf_targets_sha256=fingerprint(target for target, _ in probe.leaves)['sha256'],
                           marks_window=probe.marks_window))
    marked = {r for r, _ in (*positive, *trace.conditions)}
    return dict(candidates=len(decisions), call_flag=sum(d.calls for d in decisions.values()),
                preserve_size=sum(d.preserve_size for d in decisions.values()), marked_windows=len(marked),
                outbound_conditionals=sorted(trace.conditions), case_probes=probes,
                initially_flagged=sum(d.marked for d in decisions.values()),
                cleared=[r for r, d in decisions.items() if d.marked and not d.excluded],
                resized=[r for r, d in decisions.items() if d.size != d.final_size],
                excluded=[r for r, d in decisions.items() if d.excluded],
                boundary_fields_sha256=rows_fingerprint((r, *astuple(d)) for r, d in decisions.items())['sha256'],
                retained=fingerprint(retained))


def receipt(prior, runs, versions):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, xed_version=versions[0],
                llvm_version=versions[1], result=runs[0], scope=[
                    'The reconstruction takes the shipped BTF0 and the Mono PE. It derives function starts, sizes, '
                    'frequency selection, boundary flags and first-pass block and edge profiles.',
                    'The comparison observes the section worker, boundary reconciliation, function removal and the '
                    'graph at the first LLVM pass of the original compiler at two load addresses.'])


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
    with TemporaryDirectory() as directory:
        mc = build_encoder(Path(directory))
        xed = build_scanner(args.xed_kit, Path(directory))
        versions = tuple(subprocess.check_output([t, '--version'], text=True).strip() for t in (xed, mc))
        assert versions == ('v2025.06.08', '19.1.7')
        scanned = prediction = source = None

        def run(image, module, raw, section, profile, decoded, previous, loaded):
            nonlocal scanned, prediction, source
            if scanned is None:
                scanned = scan_profiled_section(module, section, profile, decoded, xed)
                prediction = select_functions(module, scanned, decoded[2], DEFAULT_FREQUENCY)
                source = project_selected(scanned, prediction.retained_extents(), mc)
            p = ModuleCompiler(image, module, raw, loaded)
            initialize_handler_cache(p, image)
            trace = BoundaryTrace(p, section)
            replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
            return dict(boundary=check_boundary(scanned, prediction, trace),
                        first_pass=compare_weights(source, EarlyBlocks(p, image).snapshot()))

        _, prior, runs = measure(args.dll, module_path, args.tables, args.members, run)
    args.out.write_text(json.dumps(receipt(prior, runs, versions), indent=2) + '\n')


if __name__ == '__main__':
    main()
