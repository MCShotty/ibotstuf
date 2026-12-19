"""Compare all default passes and execute the optimized zlib functions together under one controlled profile."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_intel_zlib_taken_region import placed_source_blocks
from .decoded_region_observation import observe_regions
from .llvm19_mc import build_encoder
from .zlib_workload import ZlibMachine, exercise_workload


# Source conditionals chosen for the controlled miss counters.
BRANCHES = (0x2A0D, 0xC03B, 0x104C8, 0x10659, 0x10EBE, 0x11F56, 0x121AD)
HEADS = {0x2990: (0x2990,), 0xB700: (0xC02C,), 0x10010: (0x104C0, 0x10657), 0x11A60: (0x11F44, 0x12190)}


def combined_profiles(raw, *, branches_to_control=BRANCHES, repetitions=128, selections=None):
    workload, branches, intervals = z.measure_workload(raw, z.PROFILE_BASES[0])
    identity = hashlib.sha512(raw).digest()
    baseline = write_file_hash_profile(z.MODULE, identity, branches, intervals)
    assert z.sha(baseline) == json.loads((z.EVIDENCE / 'zlib-compilation.json').read_bytes())['profile_sha256']
    visits = {pc: sum(n for a, b, n in intervals if a <= pc <= b) for pc in branches_to_control}
    scaled = [(a, b, n * repetitions) for a, b, n in intervals]
    controls = {}
    for a, b, n, _ in branches:
        if a in visits:
            assert a not in controls
            many = n * repetitions
            controls[a] = dict(target_rva=b, measured_visits=visits[a], measured_taken=n,
                               controlled_misses=min(many, max(10_000, (visits[a] * repetitions + 9) // 10)))
    assert controls.keys() == visits.keys()
    wires = {}
    if selections is None:
        selections = {'baseline': (), 'combined': branches_to_control}
    for mode, enabled in selections.items():
        assert set(enabled) <= controls.keys()
        rows = [(a, b, n * repetitions, controls[a]['controlled_misses'] if a in enabled else m)
                for a, b, n, m in branches]
        wires[mode] = write_file_hash_profile(z.MODULE, identity, rows, scaled)
    return workload['cases'], dict(measured_profile_sha256=z.sha(baseline), repetitions=repetitions, branches=controls), wires


def exercise_regions(raw, loaded, *, linked=b'', output_rva=0, ranges=None, offsets=None, heads=None):
    guest = ZlibMachine(raw, loaded, linked=linked, output_rva=output_rva)
    if heads is None:
        heads = [head for group in HEADS.values() for head in group]
    visits = Counter()

    def enter(vm, pc, size, head):
        visits[head] += 1

    for head in heads:
        address = guest.output + offsets[head] if linked else loaded + head
        guest.vm.hook_add(UC_HOOK_CODE, enter, head, begin=address, end=address)
    if linked:
        def call_selected(vm, pc, size, destination):
            vm.reg_write(x.UC_X86_REG_RIP, destination)

        for rva, (hot, _) in ranges.items():
            if hot[0] < hot[1]:
                pc = loaded + rva
                guest.vm.hook_add(UC_HOOK_CODE, call_selected, guest.output + hot[0], begin=pc, end=pc)
    cases = exercise_workload(guest)
    assert set(visits) == set(heads)
    return dict(head_visits=dict(sorted(visits.items())), cases=cases)


def check_absolute_fields(built, loaded):
    normalized = bytearray(built[-1])
    fields = []
    for kind, _, _, target, _, position, _ in built[5]:
        if kind == 0:
            assert struct.unpack_from('<Q', normalized, position) == (loaded + target,)
            struct.pack_into('<Q', normalized, position, target)
            fields.append([position, target])
    assert fields
    return dict(address_fields=fields, rebased_to_zero_sha256=z.sha(normalized))


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, _, raw = inputs[:3]
    cases, profile, wires = combined_profiles(raw)
    reports, placements = {}, {mode: [] for mode in wires}
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in z.BASES:
            original = exercise_regions(raw, loaded)
            assert original['cases'] == cases
            for mode, wire in wires.items():
                offsets = {}

                def locate(blocks, placed):
                    for owner, heads in HEADS.items():
                        offsets.update(placed_source_blocks(blocks, placed, owner, heads))

                def inspect(machine, built, ranges):
                    replay = exercise_regions(raw, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                              ranges=ranges, offsets=offsets)
                    assert replay == original
                    # The hot loops repeatedly allocate and free small dependency-analysis records.
                    machine.reuse_heap_blocks = True
                    return dict(conversion=observe_regions(machine, image, tool), workload=replay,
                                absolute_references=check_absolute_fields(built, loaded))

                result = compare_run(*inputs, wire, loaded, tool, inspect=inspect, observe_layout=locate)
                trace = result['conversion']
                assert trace['compared_functions'] == result['writer']['functions'] == 36
                assert trace['installed'] == result['decisions']['misprediction_regions']
                if mode == 'combined':
                    admitted = {r['head_rva'] for r in trace['regions']}
                    assert admitted == {head for group in HEADS.values() for head in group}
                    rejected, = (r for r in trace['regions'] if not r['installed'])
                    assert rejected['head_rva'] == 0x10657 and rejected['unsupported'] == 1 and trace['installed'] == 5
                else:
                    assert not trace['regions'] and trace['installed'] == 0
                placements[mode].append(dict(loaded=loaded, sha256=result.pop('linked_sha256')))
                if mode in reports:
                    assert result == reports[mode]
                else:
                    reports[mode] = result
                gc.collect()
    assert all(left['sha256'] != right['sha256']
               for left, right in zip(placements['baseline'], placements['combined'], strict=True))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version,
                load_addresses=z.BASES, profile=profile, profile_sha256={k: z.sha(w) for k, w in wires.items()},
                results=reports, linked_images=placements)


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
