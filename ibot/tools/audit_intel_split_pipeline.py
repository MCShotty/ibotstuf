"""Replay the x86 split decision using hot and cold sizes measured by Intel."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import (
    cold_split_fragments, cold_split_profile_eligible, cold_split_size_improves, fragment_emission_offsets,
    measure_function_fragments,
)
from .audit_intel_cold_function_split import CONTEXT, FORMAT, FUNCTION, MEASURE, ColdSplitProbe
from .audit_intel_ext_tsp_layout import SUPPORT as LAYOUT_SUPPORT
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_fragment_emission import (
    ALIGN_BLOCKS, ALIGN_SECONDARY, ASSEMBLER, FRAGMENT_STORAGE, SECTION_VTABLE, STORAGE_END,
    STREAM, STREAM_VTABLE, SYMBOL_TABLE, FragmentEmissionProbe,
)
from .audit_intel_split_size_accounting import MEASURED
from .audit_intel_x86_emission import BACKEND, BACKEND_VTABLE, ENCODER
from .audit_intel_x86_shortening import BUILDER, SUBTARGET, VTABLE, map_ranges


RANGES = {
    "measure_function": (MEASURE, 0x300BC7),
    "find_and_normalize_fallthroughs": (0x2A71B0, 0x2A75AA),
    "analyze_decoded_block_branches": (0x2C55E0, 0x2C56B6),
    "analyze_x86_branches": (0x3A2BA0, 0x3A2DC0),
    "classify_terminator": (0x30E2F0, 0x30E350),
    "find_layout_successor": (0x2C37C0, 0x2C3858),
    "find_layout_block": LAYOUT_SUPPORT["find_pointer"],
    "decrement_instruction_iterator": (0x136C30, 0x136C36),
    "compare_instruction_iterators": (0x136C40, 0x136C4C),
    "read_instruction_iterator": (0x98060, 0x98065),
    "release_instruction_iterator": (0x370E0, 0x3711B),
    "x86_descriptor_terminator": (0x2DB6F0, 0x2DB70B),
    "initialize_assembler_options": (0x2EE720, 0x2EE7D4),
    "clear_optional_rows": (0x79A30, 0x79AAA),
    "reset_assembler_option_string": (0x273C50, 0x273CA8),
    "prepare_string_stream": (0x2C1070, 0x2C10D3),
    "finish_string_stream": (0x2C0040, 0x2C005A),
    "get_hot_fragment": (0x2C2E90, 0x2C2E9B),
    "finalize_assembly_layout": (0x30CB50, 0x30CF10),
    "relax_assembler_fragment": (0x30B1A0, 0x30B578),
    "finish_code_alignment": (0x7702A0, 0x7702DA),
    "finish_code_alignment_return": (0x770872, 0x770887),
}
DATA = ((0x30B578, 0x30B5A0), (0x30CF10, 0x30CF4C), (0x1EC6648, 0x1EC6678))
ITERATOR_VTABLE = 0x1EC6648
ARENA = 0x5790000
TARGET, OBJECT_INFO, OBJECT_VTABLE, WRITER, WRITER_VTABLE, NO_OP, SECTIONS = (
    ARENA + offset for offset in (0, 0x100, 0x300, 0x400, 0x500, 0x600, 0x700)
)
SERVICES = {
    0x285F10: "initialize_mc_context",
    0x291240: "get_object_file",
    0x306E50: "get_object_writer",
    0x2EDB40: "create_streamer",
    0x7CD090: "begin_stream",
    0x77DE20: "select_section",
    0x287720: "allocate_temp_label",
    0x288D70: "get_cold_section",
    0x771550: "release_streamer",
    0x2869D0: "release_mc_context",
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3001A2, "call", "0x2a71b0"), (0x300428, "call", "0x7e20d0"),
        (0x3007FB, "call", "0x7e20d0"), (0x30083A, "call", "0x30cb50"),
        (0x300ACC, "mov", "qword ptr [r14], rax"), (0x300AD4, "mov", "qword ptr [r14 + 8], rax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, native_receipts=["cold-function-split.json", "split-fragment-emission.json",
                "split-size-accounting.json"], synthetic_services={hex(address): name for address, name in SERVICES.items()},
                synthetic_inputs=["decoded x86 functions and profile counts", "assembler context and section factories",
                                  "runtime allocation and byte copy"])


class SplitMeasurementProbe(FragmentEmissionProbe, ColdSplitProbe):
    maximum_measurements = 2

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.machine.mem_write(NO_OP, b"\xc3")
        self.put(OBJECT_INFO, "Q", OBJECT_VTABLE)
        self.put(OBJECT_VTABLE, "Q", NO_OP)
        self.put(WRITER, "Q", WRITER_VTABLE)
        self.put(WRITER_VTABLE + 0x10, "Q", NO_OP)
        self.put(CONTEXT + 0x388, "Q", TARGET)
        self.put(CONTEXT + 0x3D0, "Q", SUBTARGET)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(FORMAT + 0x34, "I", 3)
        self.put(STREAM_VTABLE + 0x30, "Q", 0x771550)
        self.put(STREAM_VTABLE + 0xA0, "Q", 0x77DE20)
        self.put(STREAM_VTABLE + 0xB0, "Q", 0x7CD090)
        self.put(BACKEND_VTABLE + 0x50, "Q", 0x274520)
        self.put(BACKEND_VTABLE + 0xC0, "Q", 0x7702A0)
        self.put(VTABLE + 0xF0, "Q", 0x30E2F0)
        self.put(VTABLE + 0x700, "Q", 0x3A2BA0)
        self.install_branch_iterators(image)
        for address, service in SERVICES.items():
            map_ranges(self.machine, image, ((address, address + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, service), begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.record_measurement, begin=MEASURED, end=MEASURED)

    def install_branch_iterators(self, image):
        slots = tuple(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in
                      struct.unpack("<6Q", read_rva(image, ITERATOR_VTABLE, 48)))
        self.put(ITERATOR_VTABLE, "6Q", *slots)
        analysis, = self.get(BUILDER + 0x50, "Q")
        table, = self.get(analysis, "Q")
        target, = struct.unpack("<Q", read_rva(image, table + 0x48, 8))
        self.put(table + 0x48, "Q", target - image.OPTIONAL_HEADER.ImageBase)
        if not any(start <= 0x2204000 <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(0x2204000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R8) == FUNCTION
        assert uc.reg_read(UC_X86_REG_R9) & 0xFF == 1 and self.measurements < self.maximum_measurements
        if not self.measurements:
            self.emitted = []
            self.prepare_decoded_blocks(FUNCTION, self.rows)
        self.measurements += 1
        self.pending_result = uc.reg_read(UC_X86_REG_RDX)

    def prepare_decoded_blocks(self, function, rows):
        storage, count = self.get(function + 0x3E0, "QI")
        for block, row in zip(self.get(storage, f"{count}Q"), rows, strict=True):
            self.put(block + 0x68, "Q", function)
            self.prepare_block(block, row)
        self.machine.mem_write(function + 0x130, b".text.cold\0")
        self.put(function + 0x140, "2Q", 10, 15)

    def initialize_mc_context(self, uc, address, size, data):
        self.mc_context = uc.reg_read(UC_X86_REG_RCX)
        self.machine.mem_write(FRAGMENT_STORAGE, bytes(STORAGE_END - FRAGMENT_STORAGE))
        self.put(self.mc_context + 0x150, "2Q", FRAGMENT_STORAGE, STORAGE_END)
        uc.reg_write(UC_X86_REG_RAX, self.mc_context)

    def get_object_file(self, uc, address, size, data):
        section = self.new_section()
        self.put(OBJECT_INFO + 0x18, "Q", section)
        uc.reg_write(UC_X86_REG_RAX, OBJECT_INFO)

    def get_object_writer(self, uc, address, size, data):
        self.put(uc.reg_read(UC_X86_REG_RDX), "Q", 0)

    def create_streamer(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == TARGET and uc.reg_read(UC_X86_REG_RDX) == FORMAT
        assert uc.reg_read(UC_X86_REG_R8) == self.mc_context
        self.machine.mem_write(STREAM, bytes(0x1C0))
        self.machine.mem_write(ASSEMBLER, bytes(0x180))
        self.machine.mem_write(BACKEND + 8, bytes(0x70))
        self.put(STREAM, "2Q", STREAM_VTABLE, self.mc_context)
        self.put(STREAM + 0x120, "Q", ASSEMBLER)
        self.put(ASSEMBLER, "4Q", self.mc_context, BACKEND, ENCODER, WRITER)
        self.put(ASSEMBLER + 0x28, "Q2I", SECTIONS, 0, 8)
        self.put(ASSEMBLER + 0x38, "Q2I", SYMBOL_TABLE, 0, 96)
        uc.reg_write(UC_X86_REG_RAX, STREAM)

    def begin_stream(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STREAM

    def new_section(self):
        section, chain, fragment = (self.reserve(n) for n in (0xA0, 0x18, 0xF8))
        self.put(section, "2Q", SECTION_VTABLE, chain)
        self.put(chain, "2Q", fragment, fragment)
        self.put(fragment + 8, "Q", section)
        self.put(fragment + 0x1C, "B", 1)
        self.put(fragment + 0x30, "3Q", fragment + 0x48, 0, 32)
        self.put(fragment + 0x68, "Q2I", fragment + 0x78, 0, 4)
        return section

    def select_section(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STREAM
        section = uc.reg_read(UC_X86_REG_RDX)
        chain, = self.get(section + 8, "Q")
        self.put(STREAM + 0x118, "Q", self.get(chain + 8, "Q")[0])
        count, = self.get(ASSEMBLER + 0x30, "I")
        if section not in self.get(SECTIONS, f"{count}Q"):
            assert count < 8
            self.put(SECTIONS + count * 8, "Q", section)
            self.put(ASSEMBLER + 0x30, "I", count + 1)

    def allocate_temp_label(self, uc, address, size, data):
        label = self.reserve(0x28)
        self.put(label + 8, "I", 2)
        uc.reg_write(UC_X86_REG_RAX, label)

    def get_cold_section(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert bytes(uc.mem_read(name, length)) == b".text.cold"
        uc.reg_write(UC_X86_REG_RAX, self.new_section())

    def release_streamer(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STREAM

    def release_mc_context(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.mc_context

    def record_measurement(self, uc, address, size, data):
        self.emitted.append(self.read_measurement(FUNCTION))

    def read_measurement(self, function):
        blocks, count = self.get(function + 0x410, "QI")
        layout = self.get(blocks, f"{count}Q")
        fragments = tuple(self.get(block + 0xBC, "I")[0] for block in layout)
        ranges = tuple(self.get(block + 0x78, "2I") for block in layout)
        assert all(self.get(self.get(block + 0x70, "Q")[0], "Q")[0] == 0 for block in layout)
        return fragments, self.get(self.pending_result, "2Q"), ranges


def expected_measurement(fragments, blocks, align):
    labels = []
    for _, fragment in groupby(zip(fragments, blocks, strict=True), key=lambda row: row[0]):
        rows = tuple(block for _, block in fragment)
        prefix = int(bool(rows[0][3]))
        end, positions = fragment_emission_offsets(tuple(row[:3] for row in rows), align=align, prefix_size=prefix)
        labels.append((0, end, positions))
    hot, cold, ranges = measure_function_fragments(labels)
    return fragments, (hot, cold), tuple(block for group in ranges for block in group)


def compare(image):
    probe = SplitMeasurementProbe(image)
    rax = REGISTER, probe.registers["RAX"]
    opcodes = {
        "r": ("RET64", (), 1), "n": ("NOOP", (), 1),
        "w": ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)), 10),
        "a": ("ADD64ri8", (rax, rax, (IMMEDIATE, 3)), 4),
        "c": ("CFI_INSTRUCTION", ((IMMEDIATE, 0),), 0),
    }
    fixtures = (
        ((80, 0), (True, True), (0, 0), ((0, 0, 0, "r"), (0, 0, 0, "r"))),
        ((80, 0), (True, True), (0, 0), ((0, 0, 0, "r"), (0, 0, 0, "wr"))),
        ((80, 40, 0), (True, True, True), (0, 0, 0), ((1, 0, 0, "r"), (8, 6, 0, "cr"), (4, 0, 1, "nr"))),
        ((0, 80, 0, 0), (True, True, True, True), (0, 0, 0, 0),
         ((4, 0, 0, "cr"), (8, 7, 0, "ar"), (8, 0, 2, "r"), (4, 0, 0, "awr"))),
        ((80, 0, 0, 0), (True, True, False, True), (0, 0, 0, 0),
         ((1, 0, 0, "r"), (8, 1, 0, "ar"), (16, 8, 0, "r"), (8, 0, 0, "cr"))),
        ((80, 0, 0, 0), (True, True, True, True), (0, 0, 1, 1),
         ((1, 0, 0, "r"), (8, 0, 0, "ar"), (16, 8, 0, "r"), (8, 0, 0, "cr"))),
        ((80, UNKNOWN_COUNT, 0), (True, True, True), (0, 0, 0), ((1, 0, 0, "r"), (32, 0, 0, "r"), (8, 0, 0, "r"))),
    )
    digest = hashlib.sha256()
    totals = Counter(cases=0, completed_measurements=0, measured_block_ranges=0,
                     admissions=0, candidates=0, retained=0, reverted=0, unique_size_pairs=0)
    size_pairs = set()
    for (number, (counts, splittable, initial, blocks)), (samples, quality), align, (granularity, threshold) in product(
        enumerate(fixtures), ((80, 1.0), (80, 0.5), (UNKNOWN_COUNT, 1.0)), (False, True), ((2, 0), (2, 6), (8, 0)),
    ):
        probe.emitted = []
        probe.put(ALIGN_BLOCKS, "B", align)
        probe.put(ALIGN_SECONDARY, "B", 0)
        probe.rows = tuple((alignment, limit, exception, tuple(opcodes[opcode][:2] for opcode in sequence))
                           for alignment, limit, exception, sequence in blocks)
        actual = probe.split(counts, splittable, initial, samples, quality, None, granularity, threshold)
        lengths = tuple((sum(opcodes[opcode][2] for opcode in sequence), alignment, limit, exception)
                        for alignment, limit, exception, sequence in blocks)
        admitted = cold_split_profile_eligible(samples, quality, counts)
        proposed = cold_split_fragments(counts, splittable, initial) if admitted else initial
        expected = [expected_measurement(initial, lengths, align)] if admitted else []
        changed = proposed != initial
        retained = False
        final = initial
        if changed:
            expected.append(expected_measurement(proposed, lengths, align))
            before, after = (measurement[1] for measurement in expected)
            size_pairs.add((before, after))
            retained = cold_split_size_improves(before[0], after[0], granularity, threshold)
            final = proposed if retained else (0,) * len(initial)
        assert probe.emitted == expected, (number, expected, probe.emitted)
        statistics = expected[-1][1] if retained else (0, 0)
        assert actual == (final, len(expected), statistics), (number, granularity, threshold, final, actual)
        totals["cases"] += 1
        totals["admissions"] += admitted
        totals["candidates"] += changed
        totals["retained"] += retained
        totals["reverted"] += changed and not retained
        totals["completed_measurements"] += len(expected)
        totals["measured_block_ranges"] += len(expected) * len(blocks)
        digest.update(json.dumps((number, samples, quality, align, granularity, threshold, actual, probe.emitted)).encode())
    totals["unique_size_pairs"] = len(size_pairs)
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
