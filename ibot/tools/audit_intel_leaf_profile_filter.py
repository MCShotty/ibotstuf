"""Apply measured taken branches and fallthrough ranges to the original section's discovered functions."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_profile_counts import CountBlock, expand_decoded_ranges
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from ibot.reference.profile_records import U64_MAX
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_leaf_candidate_discovery import CALLER_SITE, START, TAIL_SITES, decoded_transfers
from .audit_intel_leaf_decode_windows import DecodeWindowProbe, FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_distance_score import EVIDENCE, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_ranges_to_edges import EXPAND, WRITE_EDGE
from .audit_package_translation_handoff import DEFAULT_FREQUENCY


EMPTY_FUNCTION_INDEX = 0x18dca5


def measured_transfers(image, raw, extents, heads):
    """Record direct transfers in the slice, return/range records in extents and visits at selected heads."""
    def owner(pc):
        return next((a for a, b in extents if a <= pc < b), None)

    _, _, ends, _ = decoded_transfers(raw, START)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    returns = {i.address + i.size: i.address for i in md.disasm(raw, START)
               if i.mnemonic == 'ret' and owner(i.address) is not None}
    solver = ExtTSPLayoutProbe(image)
    branches, ranges, visits, arcs = Counter(), Counter(), Counter(), Counter()
    previous_head = {}
    previous_transfer = first = None

    def block(vm, pc, size, _):
        nonlocal previous_transfer, first
        if previous_transfer is not None:
            src, target, conditional = previous_transfer
            if target is None or pc == target:
                branches[src, pc] += 1
                if first is not None:
                    assert owner(first) == owner(src) and first <= src
                    ranges[first, src] += 1
                first = pc if owner(pc) is not None else None
            else:
                assert conditional and ends.get(pc) == previous_transfer
        after = pc + size
        previous_transfer = (returns[after], None, False) if after in returns else ends.get(after)

    def visit(vm, pc, size, _):
        entry = owner(pc)
        visits[pc] += 1
        if pc != entry:
            arcs[previous_head[entry], pc] += 1
        previous_head[entry] = pc

    solver.machine.hook_add(UC_HOOK_BLOCK, block)
    for pc in heads:
        solver.machine.hook_add(UC_HOOK_CODE, visit, begin=pc, end=pc)
    for eighths in solver_workloads(image, solver):
        assert first is None
        yield eighths, dict(branches), tuple(sorted((a, b, n) for (a, b), n in ranges.items())), dict(visits), dict(arcs)
        for counter in (branches, ranges, visits, arcs):
            counter.clear()
        previous_transfer = None
        previous_head.clear()


def measured(image, raw):
    prior_caller = json.loads((EVIDENCE / 'profiled-tail-layout.json').read_bytes())
    prior_child = json.loads((EVIDENCE / 'profiled-distance-score.json').read_bytes())
    archived = json.loads((EVIDENCE / 'leaf-candidate-discovery.json').read_bytes())['measured']
    heads = {BEGIN + h for h in prior_caller['source']['block_offsets']}
    heads.update(CHILD + h for h in prior_child['block_offsets'])
    capture = measured_transfers(image, raw, ((CHILD, CHILD_END), (BEGIN, END)), heads)
    _, _, terminals, _ = decoded_transfers(raw, START)
    direct_sites = {source for source, _, _ in terminals.values()}
    for profile, old, caller in zip(capture, archived, prior_caller['workloads'], strict=True):
        eighths, branches, _, visits, _ = profile
        assert eighths == old['eighths'] == caller['taken_eighths']
        rows = sorted((a, b, n) for (a, b), n in branches.items() if a in direct_sites)
        assert hashlib.sha256(b''.join(struct.pack('<3Q', *row) for row in rows)).hexdigest() == old['records_sha256']
        assert [visits.get(BEGIN + h, 0) for h in prior_caller['source']['block_offsets']] == caller['block_visits']
        assert sum(n for (src, _), n in branches.items() if src not in direct_sites) == visits[BEGIN]
        yield profile


def native_blocks(probe, function, loaded):
    graph, = probe.get(function + 0x80, 'Q')
    sentinel, groups = probe.get(graph + 0xC8, '2Q')
    node, = probe.get(sentinel, 'Q')
    weights = {}
    while node != sentinel:
        key, lo, hi = probe.get(node + 16, '3Q')
        group = {}
        for pos in range(lo, hi, 8):
            edge, = probe.get(pos, 'Q')
            child, _, samples = probe.get(edge + 8, '3Q')
            dest = probe.get(child + 0x198, 'Q')[0] - loaded
            assert dest not in group
            group[dest] = samples
        assert key not in weights
        weights[key] = group
        node, = probe.get(node, 'Q')
    assert len(weights) == groups
    lo, hi, _ = probe.get(function + 0x40, '3Q')
    blocks, samples = [], []
    for pos in range(lo, hi, 8):
        ptr, = probe.get(pos, 'Q')
        start, length = probe.get(ptr + 0x198, '2Q')
        head, = probe.get(ptr, 'Q')
        last, = probe.get(head + 8, 'Q')
        assert head != last
        inst, = probe.get(last + 0x10, 'Q')
        branch = probe.get(inst + 0x50, 'Q')[0] - loaded
        group = weights.get(ptr, {})
        blocks.append(CountBlock(start - loaded, start - loaded + length, branch, tuple(group),
                                 probe.get(ptr + 0x1C0, 'Q')[0]))
        samples.append(tuple(group.values()))
    assert blocks and blocks == sorted(blocks, key=lambda b: b.start)
    return blocks, tuple(samples)


class ProfileFilter(DecodeWindowProbe):
    def attach_ranges(self, profile, loaded, ranges):
        data = b''.join(struct.pack('<3Q', loaded + a, loaded + b, n) for a, b, n in ranges)
        storage = self.reserve(len(data))
        self.vm.mem_write(storage, data)
        self.put(profile + 0x30, '3Q', storage, storage + len(data), storage + len(data))

    def apply(self, raw, loaded, extents, rows, ranges, visits, arcs, use_ranges, *, instruction_steps=False):
        _, before = self.decode(raw, loaded, extents, rows)
        profile, = self.get(FRAME + 0x2A8, 'Q')
        shared = self.reserve(16)
        self.put(shared, '2Q', profile, 0)
        self.put(FRAME + 0xBF8, 'Q', shared)
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        threshold, addresses = self.reserve(0x38), self.reserve(0x50)
        self.put(options + 0x1D0, 'Q', threshold)
        self.put(threshold + 0x30, 'I', DEFAULT_FREQUENCY)
        self.put(FRAME + 0x2BC, 'I', DEFAULT_FREQUENCY)
        self.put(options + 0xF0, 'Q', addresses)
        self.put(addresses + 0x30, '16x2Q', 0, 15)
        if ranges:
            self.attach_ranges(profile, loaded, ranges)

        self.run(0x1818BD, 0x181450)
        self.put(FRAME + 0xDC0, 'Q', self.vm.reg_read(reg.UC_X86_REG_RBX))  # End of the one-section iterator.
        empty = self.base + EMPTY_FUNCTION_INDEX
        hook = self.vm.hook_add(UC_HOOK_CODE, lambda vm, pc, size, data: vm.emu_stop(), begin=empty, end=empty)
        try:
            self.vm.emu_start(self.base + 0x181450, self.base + EXPAND, count=180_000_000)
        finally:
            self.vm.hook_del(hook)
        self.post_decode_stop = self.vm.reg_read(reg.UC_X86_REG_RIP) - self.base
        functions = {a - loaded: ptr for a, ptr in self.read_index(FRAME + 0xC0)}
        assert functions.keys() <= before.keys()
        if self.post_decode_stop == EMPTY_FUNCTION_INDEX:
            assert not functions
            return dict(decoded=len(before), after_structural_filter=0, retained_rvas=(),
                        range_edge_writes=0, range_edge_executions=0, scoring=[])
        assert self.post_decode_stop == EXPAND
        model, all_writes = {}, []
        for entry, ptr in functions.items():
            blocks, _ = native_blocks(self, ptr, loaded)
            writes, weights, counts = expand_decoded_ranges(blocks, rows, ranges)
            all_writes.extend(writes)
            model[entry] = blocks, weights, counts

        actual = []

        def committed(vm, pc, size, _):
            a, b, samples = (vm.reg_read(r) for r in (reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8, reg.UC_X86_REG_R9))
            actual.append((a - loaded, b - loaded, samples))

        site = self.base + WRITE_EDGE
        self.vm.hook_add(UC_HOOK_CODE, committed, begin=site, end=site)
        incoming = RecordAttachmentProbe.read_tree(self, profile + 0x20)
        self.run(EXPAND, 0x18312C)
        assert actual == all_writes
        expected_outgoing = {}
        for (a, b), count in rows.items():
            expected_outgoing.setdefault(loaded + a, {})[loaded + b] = count, 0
        for a, b, count in all_writes:
            targets = expected_outgoing.setdefault(loaded + a, {})
            old_count, miss = targets.get(loaded + b, (0, U64_MAX))
            targets[loaded + b] = (old_count + count) & U64_MAX, miss
        assert RecordAttachmentProbe.read_tree(self, profile + 0x10) == expected_outgoing
        assert RecordAttachmentProbe.read_tree(self, profile + 0x20) == incoming

        scoring, expected_retained = [], []
        for entry, ptr in functions.items():
            blocks, weights, counts = model[entry]
            updated, actual_weights = native_blocks(self, ptr, loaded)
            assert [b.initial_count for b in updated] == list(counts) and actual_weights == weights
            if max(counts) > DEFAULT_FREQUENCY:
                expected_retained.append(entry)
            if entry in (BEGIN, CHILD):
                missing_executions = sum(
                    abs(samples - arcs.get((block.branch if instruction_steps else block.start, dst), 0))
                    for block, group in zip(blocks, weights, strict=True)
                    for dst, samples in zip(block.successors, group, strict=True)
                )
                visit_differences = [(b.start - entry, c, visits.get(b.start, 0))
                                     for b, c in zip(blocks, counts, strict=True) if c != visits.get(b.start, 0)]
                if use_ranges:
                    assert not missing_executions and not visit_differences
                scoring.append(dict(rva=entry, offsets=[b.start - entry for b in blocks], counts=counts,
                                    difference_from_measured_visits=visit_differences,
                                    missing_edge_executions=missing_executions,
                                    maximum=max(counts), retained=entry in expected_retained))

        self.run(0x18312C, 0x183558)
        survived = tuple(a - loaded for a, _ in self.read_index(FRAME + 0xC0))
        assert survived == tuple(expected_retained)
        return dict(decoded=len(before), after_structural_filter=len(functions), retained_rvas=survived,
                    range_edge_writes=len(actual), range_edge_executions=sum(n for _, _, n in actual), scoring=scoring)


def compare(image):
    extents = exception_function_extents(image, image.get_section_by_rva(BEGIN))
    end = extent_at(extents, CALLER_SITE)[1]
    selected = tuple((a, b) for a, b in extents if START <= a < end)
    raw = image.get_data(START, end - START)
    changed = bytearray(raw)
    struct.pack_into('<i', changed, 0x86B8CC + 1 - START, CHILD - 0x86B8CC - 5)
    profiles = tuple(measured(image, raw))
    results = []
    for loaded in BASES:
        cases = []
        for eighths, branches, ranges, visits, arcs in profiles:
            for extra in (False, True):
                for use_ranges in (False, True):
                    probe = ProfileFilter(image)
                    data = bytes(changed) if extra else raw
                    out = probe.apply(data, loaded, selected, branches, ranges if use_ranges else (), visits, arcs, use_ranges)
                    lookup = {row['rva']: row for row in out['scoring']}
                    assert lookup[BEGIN]['retained'] and (CHILD in lookup) == extra
                    if extra:
                        assert lookup[CHILD]['retained'] == (visits[CHILD] > DEFAULT_FREQUENCY)
                    cases.append(dict(eighths=eighths, other_owner_jump=extra, ranges_attached=use_ranges, **out))
                    del probe
                    gc.collect()
        results.append(cases)
    assert results[0] == results[1]
    return dict(sha256=REFERENCE_SHA256, default_frequency=DEFAULT_FREQUENCY, loaded=BASES,
                replays=sum(map(len, results)), cases=results[0],
                measured_profiles=[dict(eighths=k, calls=visits[BEGIN], tails=[branches.get((s, CHILD), 0) for s in TAIL_SITES],
                                        range_rows=ranges) for k, branches, ranges, visits, _ in profiles],
                scope=['Observed taken direct transfers throughout the scanned slice, plus both scoring functions’ returns',
                       'Fallthrough intervals between successive taken transfers inside the scoring pair',
                       'Checked every native successor slot, block maximum, outgoing profile word and removal decision'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    args.out.write_text(json.dumps(compare(image), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
