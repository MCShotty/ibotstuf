"""Verify every inliner decision and cloned block from Intel's shipped Windows Mono profile."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ibot.tools.audit_intel_zlib_inlining import check_trampoline_opcodes, compare_pass
from ibot.tools.audit_package_mono_compiler_intake import measure, replay_compiler
from ibot.tools.audit_package_mono_module_discovery import BASES, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from ibot.tools.audit_package_mono_optimization_passes import ModuleCompiler
from ibot.tools.llvm19_mc import build_encoder


def compare_module(image, module, raw, section, profile, decoded, previous, loaded, encoder):
    machine = ModuleCompiler(image, module, raw, loaded)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    return compare_pass(machine, image, encoder)


def receipt(image, prior, runs, version):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1] and version == '19.1.7'
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version,
                x86_descriptors=check_trampoline_opcodes(image), result=runs[0],
                scope=['The model starts with the original graph and profile annotations at inliner entry, '
                       'after the preceding promotion pass. It predicts candidate changes and scan order, the '
                       'caller and callee at every copied site, scan resumptions and further work registrations.',
                       'The comparison covers Intel’s five counters, owned and physical block order, '
                       'all opcodes and flags, symbolic prime operands, tail-call classifications, block profiles '
                       'and ordered successor profiles.'])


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
        image, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *a: compare_module(*a, tool))
    args.out.write_text(json.dumps(receipt(image, prior, runs, version), indent=2) + '\n')


if __name__ == '__main__':
    main()
