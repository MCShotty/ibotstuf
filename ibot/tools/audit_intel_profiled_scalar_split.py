"""Measure Intel's default hot/cold split on the caller after scalar dependency recovery."""

import argparse
from collections import Counter
from collections.abc import Mapping
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.function_splitting import cold_split_fragments, cold_split_profile_eligible, cold_split_size_improves
from . import audit_intel_cold_function_split as cold, audit_intel_inline_late_cfg as repair
from . import audit_intel_ntstore_loop as branch_support, audit_intel_split_branch_sizing as sizing
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_direct_call_profiles import CALLER
from .audit_intel_interprocedural_references import ARENA as REFERENCE_ARENA
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS, ASSEMBLER
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "measure_original_layout": (0x37A316, 0x37A31B),
    "assign_cold_blocks": (0x37BD50, 0x37BD81),
    "measure_proposed_layout": (0x37A7B5, 0x37A7BA),
    "compare_aligned_hot_sizes": (0x37A7EC, 0x37A823),
    "restore_layout_before_updating_sizes": (0x37AA02, 0x37AA18),
}


def instructions(probe, block):
    return tuple(probe.instruction(p) for p in range(*probe.get(block, "2Q"), 32))


def weighted_edges(probe, block):
    targets, count = probe.get(block + 0x28, "QI")
    profile, length = probe.get(block + 0x38, "QI")
    assert count == length
    return sorted((b, *probe.get(profile + 16 * i, "2Q"))
                  for i, b in enumerate(probe.get(targets, f"{count}Q")))


def copy_data(destination, source, start, size):
    # Preserve addresses, including pointers inside expressions and instruction annotations.
    end = start + size
    mapped = tuple(destination.machine.mem_regions())
    page = start & -4096
    while page < end:
        if extent := next((hi + 1 for lo, hi, _ in mapped if lo <= page <= hi), None):
            page = extent
        else:
            following = min((lo for lo, _, _ in mapped if lo > page), default=end)
            extent = min(following, (end + 4095) & -4096)
            destination.machine.mem_map(page, (extent - page + 4095) & -4096, UC_PROT_READ | UC_PROT_WRITE)
            page = extent
    destination.machine.mem_write(start, bytes(source.machine.mem_read(start, size)))


class ProfiledSplitProbe(sizing.BranchSplitProbe):
    def import_functions(self, source, functions=(CALLER,), *, extra_regions=((REFERENCE_ARENA, 0x2000),)):
        self.owners = dict(functions) if isinstance(functions, Mapping) else {fn: source.functions[fn] for fn in functions}
        self.block_ids = {}
        initial = type(source)
        copy_data(self, source, initial.heap_base, initial.heap_size)
        # Secondary block labels and their aliases live outside both allocation heaps.
        for start, size in extra_regions:
            copy_data(self, source, start, size)
        if source.heap_base != initial.heap_base:
            copy_data(self, source, source.heap_base, source.heap_cursor - source.heap_base)
        self.allocations = dict(source.allocations)
        self.heap_cursor = self.heap_base = 0x16000000
        self.heap_size = 0x200000
        self.machine.mem_map(self.heap_base, self.heap_size, UC_PROT_READ | UC_PROT_WRITE)
        for fn, owner in self.owners.items():
            copy_data(self, source, owner, 0x490)
            owned = source.owned if fn == CALLER else source.vector(owner + 0x3E0)
            self.block_ids[fn] = {b: i for i, b in enumerate(owned)}
            self.owner = owner
            assert self.layout() == source.vector(owner + 0x410)
            for b in self.layout():
                assert self.get(b + 0x68, "Q") == (owner,)
                assert instructions(self, b) == instructions(source, b) and weighted_edges(self, b) == weighted_edges(source, b)
                assert self.get(b + 0x98, "Q") == source.get(b + 0x98, "Q")
            # Bind each copied function to the same measurement VM's object-file factory.
            self.put(owner + 0xA0, "Q", cold.CONTEXT)
            self.machine.mem_write(owner + 0x130, b".text.cold\0")
            self.put(owner + 0x140, "2Q", 10, 15)
        self.put(sizing.EMIT_CONTEXT + 0xE8, "2Q", sizing.EXPRESSIONS, sizing.EXPRESSIONS + 0x2000)
        self.put(ALIGN_BLOCKS, "B", 0)
        map_ranges(self.machine, self.image, (*repair.RANGES.values(), *branch_support.RANGES.values()),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, self.image, ((0x1753EF8, 0x1753EFC), (0x39DF10, 0x39DF50)), UC_PROT_READ, reuse_pages=True)
        for slot, target in repair.BUILDER_METHODS.items():
            self.put(slot, "Q", target)
        for key in ("default_strategy", "default_alignment", "default_size_threshold", "default_layout_reorder"):
            start, end = cold.RANGES[key]
            self.machine.emu_start(start, end, count=1)
        assert self.get(cold.ALIGNMENT, "I") == (2,) and self.get(cold.THRESHOLD, "I") == (0,)
        assert self.get(cold.SPLIT_STRATEGY, "B") == self.get(cold.REORDER, "B") == (0,)

    def layout(self):
        start, size = self.get(self.owner + 0x410, "QI")
        return self.get(start, f"{size}Q")

    def measure(self, vm, _site, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == cold.CONTEXT and vm.reg_read(x86.UC_X86_REG_R8) == self.owner
        assert vm.reg_read(x86.UC_X86_REG_R9) & 255 == 1
        self.pending_result = vm.reg_read(x86.UC_X86_REG_RDX)
        self.relocations = []

    def record_measurement(self, vm, _site, _size, _data):
        assert not self.locked
        fragments, (hot, cold_size), spans = self.read_measurement(self.owner)
        order = self.layout()
        table, count = self.get(ASSEMBLER + 0x28, "QI")
        sections = self.get(table, f"{count}Q")
        relocations = []
        for fragment, kind, field in self.relocations:
            section, offset = self.get(fragment + 8, "2Q")
            data, length = self.get(fragment + 0x30, "2Q")
            relocations.append(dict(section=sections.index(section), instruction_offset=offset,
                                    encoding=bytes(vm.mem_read(data, length)).hex(), kind=kind, field=field))
        self.trials.append(dict(hot=hot, cold=cold_size, fragments=fragments, block_order=[self.ids[b] for b in order],
                                block_ranges=spans, branch_relocations=relocations))

    def run(self, fn=CALLER, *, instruction_limit=2_000_000):
        self.owner, self.ids = self.owners[fn], self.block_ids[fn]
        self.trials, self.locked = [], False
        initial_metrics = self.get(cold.METRICS + 0x10, "2Q")
        initial_order = self.layout()
        before = {b: weighted_edges(self, b) for b in initial_order}
        counts = tuple(self.get(b + 0x98, "Q")[0] for b in initial_order)
        initial_tags = tuple(self.get(b + 0xBC, "I")[0] for b in initial_order)
        samples, quality = self.get(self.owner + 0x1A8, "Qf")
        self.call(cold.SPLIT, ((x86.UC_X86_REG_RCX, cold.METRICS), (x86.UC_X86_REG_RDX, self.owner),
                               (x86.UC_X86_REG_R8, cold.STRATEGY)), count=instruction_limit)
        order = self.layout()
        assert bool(self.trials) == cold_split_profile_eligible(samples, quality, counts)
        assert before == {b: weighted_edges(self, b) for b in order}
        final = tuple(self.get(b + 0xBC, "I")[0] for b in order)
        recorded = self.get(cold.METRICS + 0x10, "2Q")
        if len(self.trials) < 2:
            assert order == initial_order and final == initial_tags and recorded == initial_metrics
            if self.trials:
                flags = tuple(bool(self.get(b + 0xC0, "B")[0]) for b in order)
                assert cold_split_fragments(counts, flags, initial_tags) == final == self.trials[0]["fragments"]
            return dict(measured=self.trials, retained=False, final_fragments=final, final_order=[self.ids[b] for b in order])
        initial, trial = self.trials
        keep = cold_split_size_improves(initial["hot"], trial["hot"], 2, 0)
        assert final == (trial["fragments"] if keep else initial["fragments"])
        assert tuple(end - start for end, start in zip(recorded, initial_metrics)) == (
            (trial["hot"], trial["cold"]) if keep else (0, 0))
        return dict(measured=self.trials, retained=keep, final_fragments=final, final_order=[self.ids[b] for b in order])


def compare(image, decoder, regs, cs, condition, padding, control, misses):
    raw, _, _ = PAIRS[0]
    source, info = counted_module(image, decoder, regs, cs, condition, 10_000, bytes.fromhex(raw), control,
                                  sampled_misses=misses, exit_nops=padding)
    dependencies = dependency_pass(source)
    converted = info["conversion_installed"]
    assert dependencies["changed"] == (not converted)
    probe = ProfiledSplitProbe(image)
    probe.import_functions(source)
    result = probe.run()
    initial, trial = result["measured"]
    assert (initial["hot"], initial["cold"]) == ((77 if converted else 41) + padding, 0)
    assert (trial["hot"], trial["cold"]) == ((81, 1 + padding) if converted else (43, 10 + padding))
    assert result["retained"] == (padding >= (6 if converted else 4))
    assert not initial["branch_relocations"]
    jump = bytes.fromhex("e9fcffffff")
    conditional = bytes((0x0F, 0x80 + (condition ^ 1))) + bytes.fromhex("fcffffff")
    expected = [(0, 136, 1, jump)] if converted else [(0, 136, 2, conditional), (0, 136, 1, jump), (1, 136, 1, jump)]
    assert [(r["section"], r["kind"], r["field"], bytes.fromhex(r["encoding"]))
            for r in trial["branch_relocations"]] == expected
    kept_join = instructions(probe, source.owned[4])
    assert kept_join == instructions(source, source.owned[4])
    return dict(condition=condition, exit_nops=padding, control=control, sampled_callee_mispredictions=misses,
                converted=converted, scalar_rewritten=dependencies["changed"], join=[r[0] for r in kept_join], **result)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, target in ((0x37A316, cold.MEASURE), (0x37A7B5, cold.MEASURE), (0x37A81D, 0x37AA09), (0x37AA02, cold.LAYOUT_SET)):
        assert code[site].op_str == hex(target)
    decoder = NativeX86Decoder(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = []
    for cc, padding, misses in product((4, 5), (0, 3, 4, 5, 6, 8), (0, 22_224)):
        cases.append(compare(image, decoder, regs, cs, cc, padding, "default", misses))
        gc.collect()
    for cc, padding in product((4, 5), (0, 8)):
        cases.append(compare(image, decoder, regs, cs, cc, padding, "dry_run", 22_224))
        gc.collect()
    totals = Counter(cases=len(cases), measurements=2 * len(cases))
    for case in cases:
        totals.update(retained=case["retained"], rolled_back=not case["retained"], converted=case["converted"],
                      scalar_rewritten=case["scalar_rewritten"])
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases,
                fixtures=["actual post-dependency instructions, weighted edges and function layout from the decoded counting loop",
                          "address-preserving copy into the split measurement VM with supplied section factory and relocation sink",
                          "original profile2 worker, branch repair, x86 emitter, assembler relaxation and size gate",
                          "block alignment disabled for measurement, source exit padding varied from zero to eight NOPs"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
