"""Compare opcode screening and the resulting linked Windows zlib image with Intel's initialized compiler."""

import argparse
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from unicorn import x86_const as x

from ibot.reference.decoded_mispredict import instruction_rejection, region_decisions
from ibot.reference.guarded_block_layout import JCC
from ibot.reference.inline_module import is_tail_call
from ibot.reference.mispredict import branch_is_eligible
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_admission import SIZE_GATE
from .audit_intel_mispredict_region_entry import ENTRY
from .audit_intel_profiled_mispredict_branches import ENUMERATE, HAS_JOIN, NO_JOIN, REGION_CALL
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
CHECKED_BLOCK, CACHED_HEAD, HEAD_RETURN, REGION_RETURN = 0x85BFB0, 0x85CA55, 0x85CFF8, 0x85C6E1
SEEN_HEAD, PATH_DECLINED = 0x85CB84, 0x85C1F8


def pass_range():
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    return next((int(k), v['return_rva']) for k, v in sites.items() if v['name'] == 'IBTMispredictOpt')


class ScreeningFailure(NamedTuple):
    kind: str
    instruction: tuple[int, int, str, str] | None = None
    head_ordinal: int | None = None


class FunctionScreening:
    """Trace the source of rejected regions through one function's screening caches."""

    def __init__(self):
        self.blocks, self.heads = {}, {}
        self.active = []
        self.failure = None

    def enter(self, ordinal):
        if not self.active:
            self.failure = None
        self.active.append(ordinal)

    def block_result(self, ordinal, accepted, rejection, *, cached):
        if cached:
            assert rejection is None
            rejection = self.blocks[ordinal]
        else:
            assert ordinal not in self.blocks
            self.blocks[ordinal] = rejection
        assert accepted == (rejection is None)
        if rejection is not None:
            assert self.failure is None and rejection[0] == ordinal
            self.failure = ScreeningFailure('cached_block' if cached else 'instruction', rejection)

    def cached_head(self, accepted):
        ordinal = self.active[-1]
        previous = self.heads[ordinal]
        assert accepted == (previous is None)
        if previous is not None:
            assert self.failure is None
            self.failure = ScreeningFailure('cached_head', previous.instruction, ordinal)

    def leave(self, accepted):
        ordinal = self.active.pop()
        if accepted:
            assert self.failure is None
        elif self.failure is None:
            self.failure = ScreeningFailure('structural', head_ordinal=ordinal)
        previous = self.heads.setdefault(ordinal, self.failure)
        assert (previous is None) == accepted
        if previous is not None:
            assert previous.instruction == self.failure.instruction


def observe_native_screening(machine, image, *, inspect_input=None):
    """Read the original worker verdicts and recover the origins of cached decisions."""
    from .audit_intel_mispredict_instruction_suitability import REJECTIONS, WORKER

    start, end = pass_range()
    locators, owners, rows = {}, {}, {}
    capture = functions = current = manager = decisions = worker_site = rejection = None

    def record(kind, ordinal, result=None):
        current['events'].append((kind, ordinal, result, len(decisions.active)))

    def observe(vm, pc, size, site):
        nonlocal capture, functions, current, manager, decisions, worker_site, rejection
        register = vm.reg_read
        if site == start:
            capture = EarlyBlocks(machine, image)
            functions, tails = snapshot_with_tail_sites(capture)
            owners.update((ptr, owner) for owner, ptr in capture.functions.items())
            locators.update((ptr, (owner, label)) for owner, labels in capture.labels.items()
                            for ptr, label in labels.items())
            if inspect_input is not None:
                inspect_input(functions, tails)
        elif site == ENUMERATE:
            assert current is None and rejection is None
            manager = register(x.UC_X86_REG_RCX)
            assert machine.get(manager+0x20, 'I') == machine.get(manager+0x38, 'I') == (0,)
            decisions = FunctionScreening()
        elif site == REGION_CALL:
            assert current is None and register(x.UC_X86_REG_RCX) == manager
            key = locators[register(x.UC_X86_REG_RDX)]
            owner, ordinal = key
            assert key not in rows and owner == owners[machine.get(manager+0x60, 'Q')[0]]
            offset = functions[owner][2][ordinal][2]
            current = dict(function_rva=owner, head_ordinal=ordinal,
                           head_rva=owner+offset if offset != 0xffffffff else None,
                           checked=[], cached=[], events=[], size=None)
            rows[key] = current
        elif site == end:
            assert current is None and rejection is None
        elif current is None:
            return
        elif site == ENTRY:
            owner, ordinal = locators[register(x.UC_X86_REG_RDX)]
            assert owner == current['function_rva'] and register(x.UC_X86_REG_RCX) == manager
            if not decisions.active:
                assert ordinal == current['head_ordinal']
            decisions.enter(ordinal)
            record('entry', ordinal)
        elif site == CACHED_HEAD:
            accepted, = machine.get(register(x.UC_X86_REG_RAX), 'B')
            assert accepted in (0, 1)
            decisions.cached_head(bool(accepted))
            record('cached_head', decisions.active[-1], bool(accepted))
        elif site in (HAS_JOIN, NO_JOIN):
            join = register(x.UC_X86_REG_RAX)
            assert bool(join) == (site == HAS_JOIN)
            if join:
                owner, join = locators[join]
                assert owner == current['function_rva']
            record('join', decisions.active[-1], join if site == HAS_JOIN else None)
        elif site == SEEN_HEAD:
            record('seen', decisions.active[-1])
        elif site == PATH_DECLINED:
            record('path_declined', decisions.active[-1])
        elif site == HEAD_RETURN:
            node = register(x.UC_X86_REG_RAX)
            if node:
                assert locators[machine.get(node, 'Q')[0]] == (current['function_rva'], decisions.active[-1])
            record('entry_return', decisions.active[-1], bool(node))
            decisions.leave(bool(node))
        elif site == WORKER:
            worker_site = None
        elif site in REJECTIONS:
            worker_site = site
        elif site == CHECKED_INSTRUCTION:
            ptr = register(x.UC_X86_REG_RSI)
            owner, ordinal = locators[ptr]
            assert owner == current['function_rva'] and rejection is None
            begin, = machine.get(ptr, 'Q')
            inst = register(x.UC_X86_REG_RBX)
            index, remainder = divmod(inst - begin, 32)
            assert not remainder and index >= 0
            block = functions[owner][0].blocks[ordinal]
            opcode = capture.names[machine.get(inst, 'I')[0]]
            assert block.label == ordinal and block.code[index].opcode == opcode
            reason = None if register(x.UC_X86_REG_AL) else REJECTIONS[worker_site]
            checked = (ordinal, index, opcode, reason)
            current['checked'].append(checked)
            if reason is not None:
                rejection = checked
        elif site in (CACHED_BLOCK, CHECKED_BLOCK):
            owner, ordinal = locators[register(x.UC_X86_REG_RSI)]
            assert owner == current['function_rva']
            accepted = bool(register(x.UC_X86_REG_AL))
            cached = site == CACHED_BLOCK
            if cached:
                current['cached'].append((ordinal, accepted))
            decisions.block_result(ordinal, accepted, rejection, cached=cached)
            record('cached_block' if cached else 'block', ordinal, accepted)
            rejection = None
        elif site == REGION_RETURN:
            assert not decisions.active and rejection is None
            accepted = bool(register(x.UC_X86_REG_RAX))
            current['failure'] = decisions.failure
            assert accepted == (decisions.failure is None)
            if not accepted:
                current = None
        elif site == SIZE_GATE:
            assert current['failure'] is None
            sp = register(x.UC_X86_REG_RSP)
            current['size'] = (machine.get(sp+0xe0, 'I')[0], machine.get(sp+0xe8, 'I')[0])
            current = None

    machine.watch((start, end, ENUMERATE, REGION_CALL, ENTRY, CACHED_HEAD, HAS_JOIN, NO_JOIN, SEEN_HEAD,
                   PATH_DECLINED, HEAD_RETURN, WORKER, *REJECTIONS, CHECKED_INSTRUCTION, CACHED_BLOCK,
                   CHECKED_BLOCK, REGION_RETURN, SIZE_GATE), observe)
    return rows


def compare_screened_instructions(function, checks, tables, tail_sites=()):
    roots, _, descriptors, _, _, flags, memory = tables
    for ordinal, index, opcode, observed in checks:
        block = function.blocks[ordinal]
        row = block.code[index]
        assert row.opcode == opcode, (block.label, index, row.opcode, opcode)
        predicted = instruction_rejection(row, roots, descriptors[opcode], flags[opcode], memory.get(opcode),
                                          tail_call=(block.label, index) in tail_sites or is_tail_call(row))
        assert observed == predicted, (ordinal, index, opcode, observed, predicted)


def observe_screening(machine, image, tool):
    _, end = pass_range()
    tables = branch_conversion_tables(tool)
    predicted, rows = {}, []
    functions = tails = None

    def inspect_input(originals, tail_sites):
        nonlocal functions, tails
        functions, tails = originals, tail_sites
        for owner, (fn, _, metadata) in functions.items():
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

    observed = observe_native_screening(machine, image, inspect_input=inspect_input)

    def observe(vm, pc, size, site):
        assert predicted.keys() == observed.keys(), (predicted.keys() - observed.keys(),
                                                     observed.keys() - predicted.keys())
        for key, actual in observed.items():
            owner, _ = key
            predicted_row = predicted[key]
            failure = actual['failure']
            assert (predicted_row['head_rva'], predicted_row['size'], predicted_row['rejection']) == (
                actual['head_rva'], actual['size'], failure.instruction if failure else None), (key, actual)
            compare_screened_instructions(functions[owner][0], actual['checked'], tables, tails.get(owner, ()))
            rows.append(dict(predicted_row, function_rva=owner, checked=actual['checked'],
                             cached=actual['cached'], observed_size=actual['size']))

    machine.watch((end,), observe)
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
