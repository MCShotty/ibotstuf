"""Run both sides of Intel's branch-conversion threshold on a measured Windows compression routine."""

import argparse
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict
import gc
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple
import zlib

import capstone
from unicorn import UC_HOOK_CODE, x86_const as x

from ibot.reference import mispredict as mp
from ibot.reference.decoded_mispredict import convert_profiled_arm
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_admission import OPTIONS, REWRITE
from .audit_intel_mispredict_stages import METHODS
from .audit_intel_zlib_alignment_retention import PROFILE_BRANCH, REPETITIONS, controlled_profiles
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .decoded_dispatch_pipeline import branch_conversion_tables
from .llvm19_mc import build_encoder
from .zlib_workload import ZlibMachine, workload_inputs


class CompressionBranch(NamedTuple):
    head: int
    prefix_start: int
    branch: int
    result_registers: tuple[int, ...]
    expected_at_join: Callable


def add_and_move_state(vm):
    rax, edx, r11, sp, flags = (vm.reg_read(r) for r in
        (x.UC_X86_REG_RAX, x.UC_X86_REG_EDX, x.UC_X86_REG_R11, x.UC_X86_REG_RSP, x.UC_X86_REG_EFLAGS))
    skip = bool(flags & 0x80) == bool(flags & 0x800)  # Signed JGE.
    return skip, (rax if skip else edx, r11 if skip else (r11 + 1) & 0xffffffff, sp)


ADD_AND_MOVE = CompressionBranch(0x12190, 0x12190, PROFILE_BRANCH,
                                 (x.UC_X86_REG_RAX, x.UC_X86_REG_R11, x.UC_X86_REG_RSP), add_and_move_state)


def observe_pass(machine, image, owner, head_rva, tool, expect_conversion):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    (entry, end), = ((int(k), v['return_rva']) for k, v in sites.items() if v['name'] == 'IBTMispredictOpt')
    workers = {row[2]: name for row, name in zip(METHODS, mp.CONVERSION_STAGES, strict=True)}
    options = {k: machine.get(machine.base + opt.storage, 'B' if opt.width == 1 else 'I')[0]
               for k, opt in OPTIONS.items()}
    assert options == asdict(mp.DEFAULT_OPTIONS)
    report = dict(default_options=options, stages=[], rewrites=0)
    capture = before = None

    def observe(vm, pc, size, site):
        nonlocal capture, before
        if site == entry:
            capture = EarlyBlocks(machine, image)
            before = decoded(capture.snapshot(), capture.preserve_nops)
        elif site == end:
            capture.register_blocks()
            after = decoded(capture.snapshot(), capture.preserve_nops)
            assert before.keys() == after.keys()
            fn, _, metadata = before[owner]
            head, = (b for b in fn.blocks if owner + metadata[b.label][2] == head_rva)
            taken, fall = head.successors
            report.update(head_count=head.count, taken_samples=taken.samples, taken_misses=taken.misses,
                          fallthrough_samples=fall.samples, blocks_before=len(fn.blocks),
                          blocks_after=len(after[owner][0].blocks), compared_functions=len(before))
            eligible = mp.branch_is_eligible(2, True, head.count, taken.samples, fall.samples, taken.misses)
            assert eligible == expect_conversion
            expected = fn
            if eligible:
                expected = convert_profiled_arm(fn, head.label, *branch_conversion_tables(tool))
            for r, (original, _, _) in before.items():
                assert (expected if r == owner else original) == after[r][0], hex(r)
            changed = next(b for b in expected.blocks if b.label == head.label)
            report['exit_edges'] = [[owner + metadata[e.target][2], e.samples, e.misses] for e in changed.successors]
            if eligible:
                report['replacement'] = [row.opcode for row in changed.code[len(head.code)-1:]]
            assert report['stages'] == (list(mp.CONVERSION_STAGES) if eligible else [])
            assert report['rewrites'] == int(eligible)
        elif site == REWRITE:
            report['rewrites'] += 1
        else:
            report['stages'].append(workers[site])

    machine.watch((entry, end, REWRITE, *workers), observe)
    return report


def run_compression(raw, module, loaded, owner, target, control, *, body=b'', output_rva=0, hot=None, observe=None):
    guest = ZlibMachine(raw, loaded, linked=body, output_rva=output_rva)
    condition_pc, join_pc = loaded + control.branch, loaded + target
    snippet = None
    if body:
        # Locate the original comparison and the first instructions of the join in the linked function.
        prefix = module.get_data(control.prefix_start, control.branch - control.prefix_start)
        join_prefix = module.get_data(target, 7)
        start, finish = hot
        assert body.count(prefix, start, finish) == 1
        condition = body.index(prefix, start, finish) + len(prefix)
        scan_end = min(finish, condition + 100)
        if body.count(join_prefix, condition, scan_end) == 1:
            join = body.index(join_prefix, condition, scan_end)
        else:
            assert body.count(join_prefix, start, finish) == 1
            join = body.index(join_prefix, start, finish)
        condition_pc, join_pc = guest.output + condition, guest.output + join
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        code = body[condition:join]
        if join < condition:
            branch = next(cs.disasm(body[condition:condition+15], condition))
            assert branch.mnemonic.startswith('j')
            code = bytes(branch.bytes)
        rows = list(cs.disasm(code, condition))
        assert rows and sum(r.size for r in rows) == len(code)
        snippet = dict(offset=condition, join_offset=join, x64=code.hex(), instructions=[r.mnemonic for r in rows])

    entered = 0
    at_join = None
    outcomes = Counter()
    sequence = bytearray()
    def entry(vm, pc, size, _):
        nonlocal entered
        entered += 1
        if body:
            # Supply the linked implementation of this one zlib routine inside the CPU emulator.
            vm.reg_write(x.UC_X86_REG_RIP, guest.output + hot[0])

    def compare_state(vm, pc, size, _):
        nonlocal at_join
        if pc == condition_pc:
            assert at_join is None
            skip, at_join = control.expected_at_join(vm)
            outcomes['skip' if skip else 'execute'] += 1
            sequence.append(skip)
        else:
            assert pc == join_pc and at_join == tuple(vm.reg_read(r) for r in control.result_registers)
            at_join = None

    guest.vm.hook_add(UC_HOOK_CODE, entry, begin=loaded + owner, end=loaded + owner)
    for at in (condition_pc, join_pc):
        guest.vm.hook_add(UC_HOOK_CODE, compare_state, begin=at, end=at)
    if observe is not None:
        observe(guest.vm, condition_pc, join_pc)
    streams = []
    for name, data in workload_inputs().items():
        source = guest.buffer(data)
        for level in (0, 1, 6, 9):
            capacity = 64 + 2 * len(data)
            dest = guest.allocate(capacity)
            length = guest.buffer(struct.pack('<I', capacity))
            assert guest.call('compress2', dest, length, source, len(data), level) == 0
            packed = bytes(guest.vm.mem_read(dest, guest.uint32(length)))
            assert zlib.decompress(packed) == data and at_join is None
            streams.append([name, level, z.sha(packed)])
    assert outcomes['execute'] and outcomes['skip']
    return dict(calls=entered, outcomes=dict(outcomes), outcome_sequence_sha256=z.sha(sequence), streams=streams), snippet


def compare_controls(dll, library, control, miss_counts, *, repetitions=REPETITIONS, trace=None):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    profile, wires = controlled_profiles(module, raw, miss_counts, branch=control.branch, repetitions=repetitions)
    owner, _ = profile['scaled_function']
    target = profile['target_rva']
    low, high = wires.values()
    assert len(low) == len(high) and sum(a != b for a, b in zip(low, high, strict=True)) == 1
    result = {}

    def execute(loaded, converted=False, **kwargs):
        stats = {}
        def observe(vm, decision, join):
            trace(vm, decision, join, converted, stats)
        public, snippet = run_compression(raw, module, loaded, owner, target, control,
                                          observe=observe if trace is not None else None, **kwargs)
        return public, (dict(code=snippet, memory=stats) if trace is not None else snippet)

    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for loaded in z.BASES:
            source_execution, source_region = execute(loaded)
            for misses, wire in wires.items():
                eligible = misses == max(miss_counts)
                def inspect(machine, built, ranges):
                    executed, snippet = execute(loaded, eligible, body=built[-1], output_rva=machine.output - loaded,
                                                hot=ranges[owner][0])
                    assert executed == source_execution
                    extra = dict(compression=executed, linked_region=snippet,
                                 native_pass=observe_pass(machine, image, owner, control.head, tool, eligible))
                    if trace is not None:
                        extra['source_region'] = source_region
                        if not eligible:
                            assert snippet['memory'] == source_region['memory']
                    return extra

                current = compare_run(*inputs, wire, loaded, tool, inspect=inspect)
                assert current['decisions']['misprediction_regions'] == current['native_pass']['rewrites'] == int(eligible)
                assert current['native_pass']['taken_misses'] == misses
                if loaded == z.BASES[0]:
                    result[misses] = current
                else:
                    assert current == result[misses]
                gc.collect()
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version, profile=profile,
                load_addresses=z.BASES, profile_sha256={k: z.sha(w) for k, w in wires.items()}, results=result)


def audit(dll, library):
    result = compare_controls(dll, library, ADD_AND_MOVE, (9_999, 10_000))
    prior = json.loads((z.EVIDENCE / 'zlib-alignment-retention.json').read_bytes())
    assert prior['profile_sha256'] == result['profile_sha256'][9_999]
    assert all(json.loads(json.dumps(result['results'][9_999][k])) == v for k, v in prior['result'].items())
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
