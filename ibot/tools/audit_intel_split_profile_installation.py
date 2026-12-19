"""Replay native cdsplit through final fragment installation and x86 sizing."""

import argparse
from collections import Counter
import hashlib
from itertools import accumulate, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_splitting import cold_split_profile_eligible, cold_split_size_improves
from .audit_intel_cold_function_split import ALIGNMENT, METRICS, REORDER, SPLIT, THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_split_exception_layout import RANGES as SORT_RANGES
from .audit_intel_split_pipeline import CONTEXT, MEASURE, expected_measurement
from .audit_intel_split_profile_cut import DEFAULTS
from .audit_intel_split_profile_measurement import STRATEGY
from .audit_intel_split_profile_selection import NativeSplitSelectionProbe, block_sizes, fixture
from .audit_intel_split_scheduler import STRATEGIES
from .audit_intel_x86_shortening import map_ranges


CDSPLIT_TABLE = STRATEGIES["cdsplit"]
SIZE_RESULT = STRATEGY + 0x200


class ProfileInstallationProbe(NativeSplitSelectionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (SORT_RANGES["stable_insertion_sort"],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CDSPLIT_TABLE, CDSPLIT_TABLE + 32),), UC_PROT_READ, reuse_pages=True)
        slots = struct.unpack("<4Q", read_rva(image, CDSPLIT_TABLE, 32))
        self.put(CDSPLIT_TABLE, "4Q", *(slot - image.OPTIONAL_HEADER.ImageBase for slot in slots))
        self.put(CONTEXT + 0x424, "B", 1)
        self.put(REORDER, "B", 1)

    def install(self, functions, target, edges, weights, align, granularity, threshold):
        self.prepare_selection(functions, target, edges, weights, align)
        self.put(STRATEGY, "Q", CDSPLIT_TABLE)
        self.put(METRICS, "4Q", 0, 0, 0, 0)
        self.put(ALIGNMENT, "I", granularity)
        self.put(THRESHOLD, "I", threshold)
        self.call(SPLIT, ((UC_X86_REG_RCX, METRICS), (UC_X86_REG_RDX, self.pointer),
                         (UC_X86_REG_R8, STRATEGY)), count=1_500_000)
        stored, length = self.get(self.pointer + 0x410, "QI")
        ordered = self.get(stored, f"{length}Q")
        indices = {pointer: i for i, pointer in enumerate(self.blocks)}
        layout = tuple((indices[block], self.get(block + 0xBC, "I")[0]) for block in ordered)
        assert tuple(self.get(block + 0xA4, "I")[0] for block in ordered) == tuple(range(length))
        assert not self.locked and not self.symbols_locked
        return layout, self.get(METRICS + 0x10, "2Q")

    def measure_final_layout(self):
        self.call(MEASURE, ((UC_X86_REG_RCX, CONTEXT), (UC_X86_REG_RDX, SIZE_RESULT),
                           (UC_X86_REG_R8, self.pointer), (UC_X86_REG_R9, 1)), count=500_000)
        return self.emitted[-1]


def expected_layout_measurement(target, edges, layout, align):
    order = tuple(block for block, _ in layout)
    fragments = tuple(fragment for _, fragment in layout)
    positions = {block: i for i, block in enumerate(order)}
    updated = target._replace(blocks=tuple(target.blocks[block] for block in order))
    updated_edges = tuple(tuple((positions[dest], count) for dest, count in edges[block]) for block in order)
    sizes = tuple((*row, 0) for row in block_sizes(updated, fragments, updated_edges))
    return target.address, expected_measurement(fragments, sizes, align)


def compare(image):
    probe = ProfileInstallationProbe(image)
    totals = Counter(cases=0, admitted=0, measured_trials=0, installed=0, rolled_back=0, moved_blocks=0,
                     preserved_warm_blocks=0, explicitly_measured_final_layouts=0, retested_original_layouts=0)
    digest = hashlib.sha256()
    for shape, layout, weights, align, (granularity, threshold) in product(
        range(6), range(3), (DEFAULTS, (0.15, 0.05, 0.0)), (False, True), ((2, 0), (8, 6), (16, 64)),
    ):
        functions, target, edges = fixture(2 if shape == 5 else shape, layout, False)
        if shape == 5:
            edges = ((), (), (), ((4, 0),), (), ())
        counts = tuple(block.count for block in target.blocks)
        previous = tuple(block.fragment for block in target.blocks)
        admitted = cold_split_profile_eligible(target.samples, target.quality, counts)
        initial_layout = tuple(enumerate(previous))
        initial = expected_layout_measurement(target, edges, initial_layout, align)
        if admitted:
            _, assigned = probe.select(functions, target, edges, weights, align)
            selected_cut, selected_trials, selected_scores = probe.cut, tuple(probe.trials), tuple(probe.scores)
            inner = tuple(probe.emitted)
        else:
            assigned, selected_cut, selected_trials, selected_scores, inner = previous, None, (), (), ()
        proposal = tuple(sorted(enumerate(assigned), key=lambda row: row[1]))
        installed_by_trial = tuple(enumerate(accumulate(inner[-1][1][0], max))) if inner else initial_layout
        changed = proposal != installed_by_trial
        measured = expected_layout_measurement(target, edges, proposal, align)
        kept = changed and cold_split_size_improves(initial[1][1][0], measured[1][1][0], granularity, threshold)
        final = proposal if kept else tuple((i, 0) for i in range(len(previous))) if changed else initial_layout
        installed, metrics = probe.install(functions, target, edges, weights, align, granularity, threshold)
        assert (probe.cut, tuple(probe.trials), tuple(probe.scores)) == (selected_cut, selected_trials, selected_scores)
        expected_emissions = (initial, *inner) if admitted else ()
        if changed:
            expected_emissions += (measured,)
        assert tuple(probe.emitted) == expected_emissions, (shape, layout, weights, align, probe.emitted, expected_emissions)
        assert installed == final and metrics == (measured[1][1] if kept else (0, 0))
        observed_final = probe.measure_final_layout()
        assert observed_final == expected_layout_measurement(target, edges, final, align)
        totals.update(cases=1, admitted=admitted, measured_trials=len(selected_trials), installed=kept, rolled_back=changed and not kept,
                      moved_blocks=sum(index != source for index, (source, _) in enumerate(installed)),
                      preserved_warm_blocks=sum(fragment == 2 for _, fragment in installed), explicitly_measured_final_layouts=1,
                      retested_original_layouts=changed and proposal == initial_layout)
        digest.update(json.dumps((shape, layout, weights, align, granularity, threshold, installed, metrics, observed_final,
                                  selected_cut, selected_scores)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, comparison=compare(image), native_receipts=["split-profile-selection.json",
                  "split-scheduler.json", "split-branch-sizing.json"], synthetic_inputs=["decoded x86 functions and CFG profiles",
                  "address tree and symbol table", "assembler context, ELF section factories and relocation sink",
                  "runtime math, allocation and copying"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
