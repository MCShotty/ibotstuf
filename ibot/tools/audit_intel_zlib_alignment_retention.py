"""Compare Intel's writer and the PE reconstruction when branch relaxation retains optional padding."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_pe_pipeline import compare_run
from .llvm19_mc import build_encoder


PROFILE_BRANCH = 0x121ad
REPETITIONS = 128


def controlled_profiles(module, raw, miss_counts, *, branch=PROFILE_BRANCH, repetitions=REPETITIONS, whole_module=False):
    _, branches, intervals = z.measure_workload(raw, z.PROFILE_BASES[0])
    digest = hashlib.sha512(raw).digest()
    baseline = write_file_hash_profile(z.MODULE, digest, branches, intervals)
    receipt = json.loads((z.EVIDENCE / 'zlib-compilation.json').read_bytes())
    assert z.sha(baseline) == receipt['profile_sha256']
    first, last = next((e.struct.BeginAddress, e.struct.EndAddress) for e in module.DIRECTORY_ENTRY_EXCEPTION
                       if e.struct.BeginAddress <= branch < e.struct.EndAddress)

    def scale(origin, count):
        return count * repetitions if whole_module or first <= origin < last else count

    ranges = [(a, b, scale(a, n)) for a, b, n in intervals]
    (pc, target, taken, _), = (row for row in branches if row[0] == branch)
    controls = {}
    for misses in miss_counts:
        assert 0 <= misses <= scale(pc, taken)
        samples = [(a, b, scale(a, n), misses if a == pc else actual) for a, b, n, actual in branches]
        controls[misses] = write_file_hash_profile(z.MODULE, digest, samples, ranges)
    scope = dict(branch_function=[first, last], scaled_module=True) if whole_module else dict(scaled_function=[first, last])
    return dict(measured_profile_sha256=z.sha(baseline), **scope, factor=repetitions, branch_rva=pc, target_rva=target,
                measured_taken=taken, controlled_taken=scale(pc, taken)), controls


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    source, profiles = controlled_profiles(inputs[1], inputs[2], (9_999,))
    wire = profiles[9_999]
    runs = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in z.BASES:
            runs.append(compare_run(*inputs, wire, loaded, tool))
            gc.collect()
    first, second = runs
    assert first == second and first['decisions']['misprediction_regions'] == 0
    assert any(row['placed_padding'] > row['body_bytes'] for row in first['writer']['retained_gaps'])
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version,
                profile=source, controlled_misses=9_999, profile_sha256=z.sha(wire), load_addresses=z.BASES,
                result=first)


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
