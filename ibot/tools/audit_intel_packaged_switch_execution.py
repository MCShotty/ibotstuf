"""Execute the packaged byte-fill and byte-copy routines and observe their actual absolute switch slots."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_packaged_absolute_tables import ROUTINES, SECOND_BASE, source_tables
from .audit_intel_pass_dispatch import REFERENCE_SHA256, rip_target


STACK, SOURCE, DESTINATION, RETURN = 0x5200000, 0x5300000, 0x5400000, 0x5500000
MODE, FILL_LIMIT, COPY_LIMIT = 0x2254FA0, 0x21F1270, 0x21F1278


def cases(routine, threshold):
    small = set()
    for length in range(385):
        for mode in (0, 2):
            small.add((length, 0, 0, mode))
            small.add((length, length % 16, length * 7 % 16 if routine == "copy" else 0, mode))
    for length in (8, 9, 127, 128, 175, 176, 177, 192, 257, 512):
        for dest in range(16):
            for src in (range(16) if routine == "copy" else (0,)):
                small.add((length, dest, src, 2))
    large = {(length, dest, src if routine == "copy" else 0, mode)
             for length in (threshold - 1, threshold, threshold + 1, threshold + 17, threshold + 128)
             for dest, src in ((0, 0), (0, 7), (8, 8), (15, 3)) for mode in (0, 2)}
    return sorted(small), sorted(large)


class MemoryRoutineReplay:
    def __init__(self, image, base, tables, instructions, maximum_length):
        self.base = base
        self.machine = vm = Uc(UC_ARCH_X86, UC_MODE_64)
        low = min(start for start, end in ROUTINES.values())
        high = max(end for start, end in ROUTINES.values())
        table_start, table_end = tables[0].start, tables[-1].start + 8 * len(tables[-1].targets)
        for first, last, permissions in ((low, high, UC_PROT_READ | UC_PROT_EXEC), (table_start, table_end, UC_PROT_READ),
                                         (MODE, MODE + 4, UC_PROT_READ), (FILL_LIMIT, COPY_LIMIT + 8, UC_PROT_READ)):
            page = (base + first) & -4096
            vm.mem_map(page, ((base + last + 4095) & -4096) - page, permissions)
        vm.mem_write(base + low, image.get_data(low, high - low))
        vm.mem_write(base + FILL_LIMIT, image.get_data(FILL_LIMIT, 16))
        self.sites = {}
        for table in tables:
            vm.mem_write(base + table.start, table.words(base))
            for _, pc in table.references:
                ins = instructions[pc]
                memory = ins.operands[0].mem
                registers = [getattr(x86, "UC_X86_REG_" + ins.reg_name(reg).upper()) for reg in (memory.base, memory.index)]
                self.sites[pc] = (table, *registers)
        self.pending = None
        self.reads = defaultdict(Counter)
        self.tests = Counter()
        vm.hook_add(UC_HOOK_MEM_READ, self.read_slot, begin=base + table_start, end=base + table_end - 1)
        vm.hook_add(UC_HOOK_BLOCK, self.enter_block)
        span = maximum_length + 96
        self.source = bytes((i * 113 + i // 7 + 11) & 255 for i in range(span))
        self.initial = b"\xa5" * span
        buffer_pages = (span + 4095) & -4096
        vm.mem_map(SOURCE, buffer_pages, UC_PROT_READ)
        vm.mem_map(DESTINATION, buffer_pages, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(SOURCE, self.source)
        vm.mem_write(STACK + 0x400, struct.pack("<Q", RETURN))

    def read_slot(self, vm, access, address, size, value, data):
        site = vm.reg_read(x86.UC_X86_REG_RIP) - self.base
        table, base_reg, index_reg = self.sites[site]
        index = vm.reg_read(index_reg)
        assert size == 8 and index < len(table.targets) and self.pending is None
        assert vm.reg_read(base_reg) == self.base + table.start and address == self.base + table.start + 8 * index
        self.pending = self.base + table.targets[index]
        assert struct.unpack("<Q", vm.mem_read(address, 8))[0] == self.pending
        self.reads[site][index] += 1

    def enter_block(self, vm, address, size, data):
        if self.pending is not None:
            assert address == self.pending
            self.pending = None

    def run(self, routine, length, dst_alignment, src_alignment, mode):
        vm = self.machine
        vm.mem_write(DESTINATION, self.initial)
        vm.mem_write(self.base + MODE, struct.pack("<I", mode))
        dest, source = 32 + dst_alignment, 32 + src_alignment
        fill = (13 + length + 3 * dst_alignment) & 127
        for reg, val in ((x86.UC_X86_REG_RSP, STACK + 0x400), (x86.UC_X86_REG_RCX, DESTINATION + dest),
                         (x86.UC_X86_REG_RDX, fill if routine == "fill" else SOURCE + source), (x86.UC_X86_REG_R8, length)):
            vm.reg_write(reg, val)
        vm.emu_start(self.base + ROUTINES[routine][0], RETURN, count=250_000)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == RETURN and vm.reg_read(x86.UC_X86_REG_RSP) == STACK + 0x408
        assert vm.reg_read(x86.UC_X86_REG_RAX) == DESTINATION + dest and self.pending is None
        payload = bytes([fill]) * length if routine == "fill" else self.source[source:source + length]
        expected = self.initial[:dest] + payload + self.initial[dest + length:]
        assert bytes(vm.mem_read(DESTINATION, len(expected))) == expected
        self.tests[routine] += 1


def checked_thresholds(image, instructions):
    for pc in (0x172AD87, 0x172BD60):
        assert rip_target(instructions[pc], 0) == MODE and instructions[pc].operands[1].imm == 2
    mode_section = image.get_section_by_rva(MODE)
    assert mode_section.SizeOfRawData <= MODE - mode_section.VirtualAddress < mode_section.Misc_VirtualSize
    for pc, address in ((0x172B323, FILL_LIMIT), (0x172B3E0, FILL_LIMIT), (0x172BD7D, COPY_LIMIT), (0x172C3A0, COPY_LIMIT)):
        assert rip_target(instructions[pc], 1) == address
    fill, copy = struct.unpack("<2Q", image.get_data(FILL_LIMIT, 16))
    assert (fill, copy) == (131072, 65536)
    return dict(fill=fill, copy=copy)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    instructions, ranges, tables, _ = source_tables(dll, image)
    thresholds = checked_thresholds(image, instructions)
    groups = {routine: cases(routine, limit) for routine, limit in thresholds.items()}
    summaries = []
    for base in (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE):
        counts, reads = {}, defaultdict(Counter)
        for i, label in enumerate(("small", "threshold boundary")):
            maximum = max(case[0] for group in groups.values() for case in group[i])
            probe = MemoryRoutineReplay(image, base, tables, instructions, maximum)
            for routine, group in groups.items():
                for case in group[i]:
                    probe.run(routine, *case)
            assert bytes(probe.machine.mem_read(SOURCE, len(probe.source))) == probe.source
            counts[label] = dict(probe.tests)
            for site, indices in probe.reads.items():
                reads[site].update(indices)
        sites = []
        for table in tables:
            for _, pc in table.references:
                indices = reads[pc]
                sites.append(dict(jump_rva=pc, table_rva=table.start, reads=sum(indices.values()), indices=sorted(indices)))
        summaries.append(dict(base=base, executions=counts, sites=sites))
    assert summaries[0]["sites"] == summaries[1]["sites"] and summaries[0]["executions"] == summaries[1]["executions"]
    sites = summaries[0]["sites"]
    coverage = []
    for table in tables:
        observed = {i for site in sites if site["table_rva"] == table.start for i in site["indices"]}
        coverage.append(dict(table_rva=table.start, routine=table.owner, physical_words=len(table.targets),
                             reached_slots=len(observed), unobserved_indices=sorted(set(range(len(table.targets))) - observed)))
    return dict(sha256=digest, ranges=ranges, thresholds=thresholds, cached_modes=[0, 2], image_bases=[r["base"] for r in summaries],
                cases_per_base=summaries[0]["executions"], executions=sum(sum(c.values()) for r in summaries for c in r["executions"].values()),
                sites_per_base=sites, observed_sites=sum(bool(site["reads"]) for site in sites),
                dispatches=sum(site["reads"] for r in summaries for site in r["sites"]),
                tables=coverage, unique_observed_slots=sum(t["reached_slots"] for t in coverage),
                fixtures=["both routine entry points, original size thresholds, private registers and separate source and destination buffers",
                          "two controlled values of the CPU-mode cache, all sixteen alignments and all lengths from zero through 384",
                          "larger lengths around each routine's actual threshold, with every selected pointer followed to its destination",
                          "full destination buffer and return pointer checked for every call, source mapped read-only"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
