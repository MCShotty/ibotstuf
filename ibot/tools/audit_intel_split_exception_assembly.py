"""Measure native exception bridges through Intel's x86 split pipeline."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_splitting import (
    cold_split_size_improves, merge_split_exception_bridges, order_cold_split, plan_split_exception_bridges,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_split_exception_rollback import FIXTURES, ExceptionRollbackProbe
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS
from .audit_intel_split_pipeline import CONTEXT, FUNCTION, MEASURE, expected_measurement
from .audit_intel_split_profile_measurement import ProfileTrialProbe, WARM_NAME_DATA
from .audit_intel_x86_shortening import map_ranges


class ExceptionAssemblyProbe(ExceptionRollbackProbe):
    get_cold_section = ProfileTrialProbe.get_cold_section

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_write(MEASURE, read_rva(image, MEASURE, 1))
        map_ranges(self.machine, image, (WARM_NAME_DATA,), UC_PROT_READ, reuse_pages=True)
        self.put(CONTEXT + 0x425, "B", 1)

    def prepare_graph(self, counts, fragments, calls, cfi_states):
        self.machine.mem_write(FUNCTION + 0x130, b".text.cold\0")
        self.put(FUNCTION + 0x140, "2Q", 10, 15)
        blocks, labels = super().prepare_graph(counts, fragments, calls, cfi_states)
        for block, (padding, alignment, limit) in zip(blocks, self.padding, strict=True):
            self.put(block + 0x90, "2I", alignment, limit)
            if padding:
                start, end = self.get(block, "2Q")
                size = end - start
                replacement = self.reserve(size + 32 * padding)
                final_instruction = replacement + size - 32
                self.machine.mem_write(replacement, bytes(self.machine.mem_read(start, size - 32)))
                for i in range(padding):
                    self.put_instruction(final_instruction + i * 32, 0, self.opcodes["NOOP"], 0, 0, ())
                new_end = replacement + size + 32 * padding
                self.machine.mem_write(new_end - 32, bytes(self.machine.mem_read(end - 32, 32)))
                self.put(block, "3Q", replacement, new_end, new_end)
        return blocks, labels

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R8) == FUNCTION
        assert uc.reg_read(UC_X86_REG_R9) & 0xFF == 1 and len(self.measurements) < 2
        self.pending_result = uc.reg_read(UC_X86_REG_RDX)
        self.relocations = []
        self.measurements.append(self.layout())

    def record_measurement(self, uc, address, size, data):
        assert not self.locked and all(kind == 136 for _, kind, _ in self.relocations)
        self.emitted.append((self.read_measurement(FUNCTION), tuple(offset for _, _, offset in self.relocations)))

    def split_and_measure(self, counts, previous, calls, cfi_states, padding, align, finalized, fixed_load):
        self.padding, self.emitted, self.section_names = padding, [], []
        self.put(ALIGN_BLOCKS, "B", align)
        return self.split_with_exceptions(counts, previous, calls, cfi_states, None, True, True, finalized,
                                          (True, True, fixed_load))


def compare(image):
    probe = ExceptionAssemblyProbe(image)
    totals = Counter(cases=0, measurements=0, measured_blocks=0, fixed_load_images=0, accepted=0, rolled_back=0,
                     retained_bridges=0, bridges_after_rollback=0, inter_fragment_relocations=0,
                     relocation_requests_from_calls=0, trap_prefixes=0, increased_hot_size=0, warm_sections=0)
    digest = hashlib.sha256()
    for (number, (samples, previous, calls, cfi_states)), padding_size, align, finalized, fixed_load in product(
        enumerate(FIXTURES), (0, 1, 7, 19), (False, True), (False, True), (False, True),
    ):
        samples, previous, calls = (*samples, 0), (*previous, previous[-1]), (*calls, ())
        length = len(samples)
        padding = tuple((padding_size if not count else 0, (4, 8, 16)[i % 3], 2 if i % 2 else 0)
                        for i, count in enumerate(samples))
        original_rows = tuple((5 * len(calls[i]) + extra + 1, alignment, limit,
                               bool(calls[i] or i in cfi_states)) for i, (extra, alignment, limit) in enumerate(padding))
        order, fragments = order_cold_split(samples, (True,) * length, previous, sort_from=0)
        initial_layout = tuple(enumerate(previous))
        trial = tuple(zip(order, fragments, strict=True))
        layout_changed = trial != initial_layout
        handlers = tuple(tuple(handler for handler, _ in row) for row in calls)
        by_block = dict(trial)
        admitted = not fixed_load and len(set(fragments)) > 1
        bridges, redirects = plan_split_exception_bridges(tuple(by_block[i] for i in range(length)), handlers) if admitted else ((), handlers)
        rows = original_rows + ((5, 1, 0, False),) * len(bridges)
        extended = (*trial, *((length + i, fragment) for i, (fragment, _) in enumerate(bridges)))
        trial_layout = tuple(sorted(extended, key=lambda item: item[1]))
        measurements, relocations, call_relocations = [], [], []
        measured_layouts = (initial_layout, trial_layout) if layout_changed else (initial_layout,)
        for layout in measured_layouts:
            measurements.append(expected_measurement(tuple(fragment for _, fragment in layout),
                                                      tuple(rows[block] for block, _ in layout), align))
            call_relocations.append(sum(len(calls[block]) for block, fragment in layout if block < length and fragment != 0))
            relocations.append(call_relocations[-1] + sum(block >= length for block, _ in layout))
        before, after = measurements[0][1][0], measurements[-1][1][0]
        kept = layout_changed and cold_split_size_improves(before, after, 2, 0)
        rolled_back = layout_changed and not kept
        final_layout, actual_redirects, jumps, metrics = probe.split_and_measure(samples, previous, calls, cfi_states,
                                                                                  padding, align, finalized, fixed_load)
        assert [record for record, _ in probe.emitted] == measurements, (number, padding, probe.emitted, measurements)
        assert [len(offsets) for _, offsets in probe.emitted] == relocations
        section_names = [".text.warm" if fragment == 2 else ".text.cold"
                         for layout in measured_layouts for fragment in dict.fromkeys(label for _, label in layout) if fragment]
        assert probe.section_names == section_names
        assert probe.bridge_requests == int(admitted) and actual_redirects == redirects
        if rolled_back:
            assert set(probe.bridge_targets or ()) == {(length + i, target) for i, (_, target) in enumerate(bridges)}
            expected_order = merge_split_exception_bridges(range(length), probe.bridge_targets or ())
            assert final_layout == tuple((block, 0) for block in expected_order)
            for i, (_, target) in enumerate(bridges):
                follows = expected_order.index(target) == expected_order.index(length + i) + 1
                assert jumps[i] == (not finalized or not follows)
        else:
            assert final_layout == trial_layout and all(jumps)
        assert metrics == (measurements[-1][1] if kept else (0, 0))
        totals.update(cases=1, measurements=len(measurements), measured_blocks=sum(len(ranges) for _, _, ranges in measurements),
                      fixed_load_images=fixed_load, accepted=kept, rolled_back=rolled_back,
                      retained_bridges=len(bridges) if kept else 0, bridges_after_rollback=len(bridges) if rolled_back else 0,
                      inter_fragment_relocations=sum(relocations), relocation_requests_from_calls=sum(call_relocations),
                      trap_prefixes=sum(rows[block][3] and (i == 0 or fragment != layout[i - 1][1])
                                        for layout in measured_layouts for i, (block, fragment) in enumerate(layout)),
                      warm_sections=probe.section_names.count(".text.warm"),
                      increased_hot_size=after > before)
        digest.update(json.dumps((number, padding, align, finalized, fixed_load, probe.emitted, final_layout,
                                  actual_redirects, jumps, metrics, probe.section_names)).encode())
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
    result = dict(sha256=digest, native_receipts=["split-branch-sizing.json", "split-exception-bridges.json",
                                                "split-exception-rollback.json"],
                  comparison=compare(image), synthetic_inputs=["decoded x86 functions and profile fields",
                      "assembler context, ELF section factories and relocation sink", "temporary labels and runtime services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
