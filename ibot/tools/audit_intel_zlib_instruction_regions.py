"""Compare opcode screening and the resulting linked Windows zlib image with Intel's initialized compiler."""

import argparse
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.decoded_mispredict import instruction_rejection, region_decisions
from ibot.reference.guarded_block_layout import JCC
from ibot.reference.mispredict import branch_is_eligible
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_admission import SIZE_GATE
from .audit_intel_profiled_mispredict_branches import REGION_CALL
from .audit_intel_zlib_combined_regions import check_absolute_fields, combined_profiles, exercise_regions
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_intel_zlib_taken_region import placed_source_blocks
from .audit_package_mono_early_cfg import EarlyBlocks
from .decoded_dispatch_pipeline import branch_conversion_tables
from .decoded_region_observation import observe_regions, snapshot_with_tail_sites
from .llvm19_mc import build_encoder


SCREENED = (0xB7C8, 0xB900, 0xB931, 0x105D4, 0x11D3B, 0x11F42, 0x121BC)
NEIGHBOR = 0x121AD
HEADS = {0xB700: (0xB7C5, 0xB8F8, 0xB92E), 0x10010: (0x105B0,),
         0x11A60: (0x11D21, 0x11F3A, 0x12190, 0x121B5)}
CHECKED_INSTRUCTION, CACHED_BLOCK = 0x85BF8B, 0x85BF5B


def pass_range():
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    return next((int(k), v['return_rva']) for k, v in sites.items() if v['name'] == 'IBTMispredictOpt')


def observe_screening(machine, image, tool):
    start, end = pass_range()
    tables = branch_conversion_tables(tool)
    roots, _, descriptors, _, _, flags, memory = tables
    blocks, locators, predicted, rows = {}, {}, {}, []
    current = tails = None

    def observe(vm, pc, size, site):
        nonlocal current, tails
        if site == start:
            capture = EarlyBlocks(machine, image)
            functions, tails = snapshot_with_tail_sites(capture)
            for owner, (fn, _, metadata) in functions.items():
                locators.update((ptr, (owner, label)) for ptr, label in capture.labels[owner].items())
                blocks.update(((owner, b.label), b) for b in fn.blocks)
                if not fn.has_optimizable_cfg:
                    continue
                candidates = []
                for b in fn.blocks:
                    if len(b.successors) == 2 and any(row.opcode in JCC for row in b.code[-2:]):
                        first, second = b.successors
                        if branch_is_eligible(2, True, b.count, first.samples, second.samples, first.misses):
                            candidates.append(b.label)
                if candidates:
                    for label, fail, measured in region_decisions(fn, candidates, tables, tails.get(owner, ())):
                        predicted[owner, label] = dict(head_rva=owner+metadata[label][2], rejection=fail, size=measured)
        elif site == REGION_CALL:
            key = locators[vm.reg_read(x.UC_X86_REG_RDX)]
            current = predicted.pop(key)
            current.update(function_rva=key[0], checked=[], cached=[], observed_size=None)
            rows.append(current)
        elif site in (CHECKED_INSTRUCTION, CACHED_BLOCK):
            ptr = vm.reg_read(x.UC_X86_REG_RSI)
            owner, label = locators[ptr]
            assert owner == current['function_rva']
            verdict = bool(vm.reg_read(x.UC_X86_REG_AL))
            if site == CACHED_BLOCK:
                current['cached'].append((label, verdict))
                return
            begin, = machine.get(ptr, 'Q')
            index, remainder = divmod(vm.reg_read(x.UC_X86_REG_RBX) - begin, 32)
            assert not remainder
            row = blocks[owner, label].code[index]
            op = row.opcode
            reason = instruction_rejection(row, roots, descriptors[op], flags[op], memory.get(op),
                                           tail_call=(label, index) in tails.get(owner, ()))
            assert verdict == (reason is None)
            current['checked'].append((label, index, op, reason))
        elif site == SIZE_GATE:
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            current['observed_size'] = (machine.get(sp+0xe0, 'I')[0], machine.get(sp+0xe8, 'I')[0])
        elif site == end:
            assert not predicted, predicted
            for rec in rows:
                assert rec['size'] == rec['observed_size'], rec
                failures = [r for r in rec['checked'] if r[3] is not None]
                cached_failures = [label for label, ok in rec['cached'] if not ok]
                if cached_failures:
                    assert not failures and cached_failures == [rec['rejection'][0]]
                else:
                    assert failures == ([rec['rejection']] if rec['rejection'] else []), rec

    machine.watch((start, REGION_CALL, CHECKED_INSTRUCTION, CACHED_BLOCK, SIZE_GATE, end), observe)
    return rows


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, _, raw = inputs[:3]
    all_sites = (*SCREENED, NEIGHBOR)
    _, profile, wires = combined_profiles(raw, branches_to_control=all_sites, repetitions=2048,
                                         selections={'screened': SCREENED, 'plus_neighbor': all_sites})
    heads = [head for group in HEADS.values() for head in group]
    results, placements = {}, {mode: [] for mode in wires}
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        for loaded in z.BASES:
            original = exercise_regions(raw, loaded, heads=heads)
            for mode, wire in wires.items():
                offsets = {}

                def layout(blocks, positions):
                    for owner, rvas in HEADS.items():
                        offsets.update(placed_source_blocks(blocks, positions, owner, rvas))

                def inspect(machine, built, ranges):
                    replay = exercise_regions(raw, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                              ranges=ranges, offsets=offsets, heads=heads)
                    assert replay == original, (original['head_visits'], replay['head_visits'])
                    machine.reuse_heap_blocks = True
                    return dict(workload=replay, placed_blocks=offsets, screening=observe_screening(machine, image, tool),
                                conversion=observe_regions(machine, image, tool),
                                absolute_references=check_absolute_fields(built, loaded))

                result = compare_run(*inputs, wire, loaded, tool, inspect=inspect, observe_layout=layout)
                observed = {r['head_rva']: r for r in result['screening']}
                stages = {r['head_rva']: r for r in result['conversion']['regions']}
                active = mode == 'plus_neighbor'
                assert observed.keys() == stages.keys() == set(heads) - (set() if active else {0x12190})
                for head, op in {0xB7C5: 'SHL32rCL', 0xB8F8: 'SHL32rCL', 0xB92E: 'SHL32rCL',
                                 0x11D21: 'CMOV32rr', 0x11F3A: 'MOVQI2PQIrm'}.items():
                    assert observed[head]['rejection'][2] == op and not stages[head]['stages']
                assert all(observed[head]['size'] == (10, 3) for head in (0x105B0, 0x121B5))
                assert result['conversion']['installed'] == result['decisions']['misprediction_regions'] == int(active)
                if active:
                    assert observed[0x12190]['size'] == (2, 1) and stages[0x12190]['installed']
                placements[mode].append(dict(loaded=loaded, sha256=result.pop('linked_sha256')))
                if mode in results:
                    assert results[mode] == result
                results[mode] = result
                gc.collect()
    assert all(a['sha256'] != b['sha256'] for a, b in zip(*placements.values(), strict=True))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, load_addresses=z.BASES,
                profile=profile, profile_sha256={k: z.sha(w) for k, w in wires.items()}, results=results, linked_images=placements)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
