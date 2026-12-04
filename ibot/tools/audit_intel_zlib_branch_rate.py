"""Compare Intel's default five-percent branch conversion boundary on an unsigned conditional shift."""

import argparse
import json
from pathlib import Path

from unicorn import x86_const as x

from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_branch_conversion import CompressionBranch, compare_controls


def shift_state(vm):
    r8 = vm.reg_read(x.UC_X86_REG_R8)
    skip = bool(vm.reg_read(x.UC_X86_REG_EFLAGS) & 1)  # Unsigned JB.
    return skip, (r8 if skip else (r8 & 0xffffffff) >> 2, vm.reg_read(x.UC_X86_REG_RSP))


SHIFT = CompressionBranch(0x2990, 0x2a02, 0x2a0d, (x.UC_X86_REG_R8, x.UC_X86_REG_RSP), shift_state)


def audit(dll, library):
    lower, upper = 11_910, 11_911
    result = compare_controls(dll, library, SHIFT, (lower, upper))
    first, second = (result['results'][n]['native_pass'] for n in (lower, upper))
    assert first['head_count'] == second['head_count'] >= first['default_options']['min_execution_count']
    assert (first['taken_samples'], first['fallthrough_samples']) == (second['taken_samples'], second['fallthrough_samples'])
    edge_total = first['taken_samples'] + first['fallthrough_samples']
    assert first['default_options']['min_mispredict_count'] < lower
    percent = first['default_options']['min_known_rate_percent']
    assert first['head_count'] * percent <= lower * 100 < edge_total * percent <= upper * 100
    assert first['rewrites'] == 0 and second['rewrites'] == 1
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
