"""Verify all default hot/cold trials and the resulting graph across the shipped Mono profile."""

import argparse
import json
from pathlib import Path

from .audit_intel_zlib_splitting import compare_pass
from .audit_package_mono_module_discovery import BASES, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .mono_profile_pass import compare_profiled_pass


def receipt(prior, runs, version):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1] and version == '19.1.7'
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version, result=runs[0],
                scope=['The model starts with the module immediately before splitting. It uses the decoded instructions, '
                       'execution counts, physical order, existing fragment and eligibility fields, and upstream LLVM instruction sizes.',
                       'The original worker order, every measured fragment assignment and hot/cold size pair, the final '
                       'block flags and fragments, all resulting symbolic instructions and both profile words per edge are compared.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    _, prior, runs, version = compare_profiled_pass(args.dll, module, args.tables, args.members, compare_pass)
    args.out.write_text(json.dumps(receipt(prior, runs, version), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
