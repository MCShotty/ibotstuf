"""Trace a threshold-qualified zlib region through all nine stages and Intel's direct-predicate rejection."""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE, x86_const as x

from ibot.reference import mispredict as mp
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_alignment_retention import controlled_profiles
from .audit_intel_zlib_pe_pipeline import compare_run
from .decoded_region_observation import observe_regions
from .llvm19_mc import build_encoder
from .zlib_workload import ZlibMachine, decompression_outputs


OWNER, HEAD, BRANCH, ARM, JOIN = 0x10010, 0x10657, 0x10659, 0x106B0, 0x1065B


def placed_source_blocks(blocks, offsets, owner, rvas):
    result = {}
    for rva in rvas:
        index, = (i for i, block in enumerate(blocks[owner]) if block.source_offset == rva-owner)
        result[rva] = offsets[owner, index]
    return result


def run_shared_arm(raw, module, loaded, *, linked=b'', output_rva=0, positions=None):
    guest = ZlibMachine(raw, loaded, linked=linked, output_rva=output_rva)
    sites = {rva: loaded+rva for rva in (HEAD, ARM, JOIN)}
    if linked:
        for rva, length in ((HEAD, BRANCH-HEAD), (ARM, 8), (JOIN, 7)):
            offset = positions[rva]
            assert linked[offset:offset+length] == module.get_data(rva, length)
            sites[rva] = guest.output + offset
    counts, decisions = Counter(), bytearray()
    pending = None
    arm_seen = False

    def enter(vm, pc, size, _):
        counts['function_entries'] += 1
        if linked:
            vm.reg_write(x.UC_X86_REG_RIP, guest.output + positions[OWNER])

    def head(vm, pc, size, _):
        nonlocal pending, arm_seen
        assert pending is None
        rax, rcx, r8d, sp = (vm.reg_read(r) for r in (x.UC_X86_REG_RAX, x.UC_X86_REG_RCX,
                                                       x.UC_X86_REG_R8D, x.UC_X86_REG_RSP))
        taken = bool(rax & 0xffffffff)
        if taken:
            rcx = (rax-1) & r8d
            rax = (rax+rcx) & 0xffffffff
        pending = taken, (rax, rcx, sp)
        arm_seen = False
        counts['taken' if taken else 'fallthrough'] += 1
        decisions.append(taken)

    def arm(vm, pc, size, _):
        nonlocal arm_seen
        if pending is None:
            counts['arm_from_other_predecessors'] += 1
        else:
            assert pending[0] and not arm_seen
            arm_seen = True

    def join(vm, pc, size, _):
        nonlocal pending
        if pending is None:
            return
        taken, expected = pending
        assert arm_seen == taken
        assert expected == tuple(vm.reg_read(r) for r in (x.UC_X86_REG_RAX, x.UC_X86_REG_RCX, x.UC_X86_REG_RSP))
        pending = None

    for pc, callback in ((loaded+OWNER, enter), (sites[HEAD], head), (sites[ARM], arm), (sites[JOIN], join)):
        guest.vm.hook_add(UC_HOOK_CODE, callback, begin=pc, end=pc)
    streams = []
    for output in decompression_outputs(guest):
        assert pending is None
        streams.append(output)
    assert all(counts[key] for key in ('taken', 'fallthrough', 'arm_from_other_predecessors'))
    return dict(counts=dict(sorted(counts.items())), decisions_sha256=z.sha(decisions), outputs=streams)


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    profile, wires = controlled_profiles(module, raw, (9_999, 10_000), branch=BRANCH, repetitions=32)
    assert profile['scaled_function'][0] == OWNER and profile['target_rva'] == ARM
    assert sum(a != b for a, b in zip(*wires.values(), strict=True)) == 1
    result = {}
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in z.BASES:
            source = run_shared_arm(raw, module, loaded)
            for misses, wire in wires.items():
                positions = {}
                def locate(blocks, offsets):
                    positions.update(placed_source_blocks(blocks, offsets, OWNER, (OWNER, HEAD, ARM, JOIN)))

                def inspect(machine, built, ranges):
                    assert positions[OWNER] == ranges[OWNER][0][0]
                    run = run_shared_arm(raw, module, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                         positions=positions)
                    assert run == source
                    return dict(decompression=run, placed_blocks=positions, conversion=observe_regions(machine, image, tool))

                current = compare_run(*inputs, wire, loaded, tool, inspect=inspect, observe_layout=locate)
                trace = current['conversion']
                assert trace['installed'] == current['decisions']['misprediction_regions'] == 0
                if misses == 10_000:
                    region, = trace['regions']
                    assert (region['function_rva'], region['head_rva'], region['edges'][0][2]) == (OWNER, HEAD, misses)
                    assert region['stages'] == list(mp.CONVERSION_STAGES) and region['stage_results'] == [True]*9
                    assert region['stack_records'] == 2 and region['stack_accepted']
                    assert region['predicates'] == ['jcc'] and region['unsupported'] == 1
                    assert not region['lowered'] and not region['installed']
                else:
                    assert not trace['regions']
                if misses in result:
                    assert result[misses] == current
                else:
                    result[misses] = current
                gc.collect()
    low, high = result.values()
    assert low['writer'] == high['writer'] and low['linked_sha256'] == high['linked_sha256']
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version,
                load_addresses=z.BASES, profile=profile, profile_sha256={n: z.sha(w) for n, w in wires.items()}, results=result)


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
