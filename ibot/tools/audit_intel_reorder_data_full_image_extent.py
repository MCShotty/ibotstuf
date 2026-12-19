"""Verify the reordered data writer's original-section sizing mode."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_reorder_data_image_writer import (
    AFTER_APPEND, APPEND, ORDER_START, REDUCE_MEMORY, ReorderDataImageWriterProbe,
)
from .audit_intel_x86_shortening import map_ranges


OPEN_IMAGE, FIND_SECTION, CLOSE_IMAGE = 0x100CC0, 0x104D80, 0x102E70
SOURCE_SECTION, EMPTY = 0x1ED6398, 0x1EDA734
COPY_BYTES = 0x203AD0
RANGES = {
    "reserve_original_rdata_extent": (0x14F4F1, 0x14F668),
    "pad_to_original_rdata_extent": (0x156769, AFTER_APPEND),
    "find_section_in_parsed_image": (FIND_SECTION, 0x104E2C),
    "construct_section_name": (0x35FB0, 0x3608B),
    "copy_matching_section_name": (0x88E30, 0x88F80),
    "destroy_image_reader": (CLOSE_IMAGE, 0x102F11),
    "release_reader_auxiliary_rows": (0x103190, 0x103305),
    "release_section_headers": (0x9E5F0, 0x9E6A2),
    "destroy_reader_path": (0x348C0, 0x34946),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x14F518, OPEN_IMAGE), (0x14F56E, FIND_SECTION), (0x14F653, CLOSE_IMAGE),
                         (0x156790, OPEN_IMAGE), (0x1567E6, FIND_SECTION), (0x1569A8, CLOSE_IMAGE)):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == ("call", hex(target)), hex(site)
    for site in (0x14F546, 0x1567BE):
        assert rip_target(instructions[site], 1) == SOURCE_SECTION
    assert image.get_string_at_rva(SOURCE_SECTION) == b".rdata"
    assert instructions[0x14F5CE].op_str == "rdi, qword ptr [rbp + 0x108]"
    assert instructions[0x15684F].op_str == "rsi, qword ptr [rbp + 0x108]"
    return dict(ranges=ranges, fixtures=["original read-only section metadata supplied at the image open boundary",
                                        "native exact-name lookup and writer with both memory-setting values",
                                        "GetSystemInfo and runtime byte movement"])


class ReorderDataFullImageProbe(ReorderDataImageWriterProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (OPEN_IMAGE, OPEN_IMAGE + 1), (COPY_BYTES, COPY_BYTES + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SOURCE_SECTION, SOURCE_SECTION + 7), (EMPTY, EMPTY + 1)),
                   UC_PROT_READ, reuse_pages=True)
        for address, callback in ((OPEN_IMAGE, self.open_parsed_image), (COPY_BYTES, self.copy_bytes)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((FIND_SECTION, self.read_section), (CLOSE_IMAGE, self.close_image)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def open_parsed_image(self, uc, address, size, data):
        reader, path, mode = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert self.section_name(path) == "fixture.exe" and not mode and reader not in self.pending
        header = self.reserve(0x38 * len(self.sections))
        auxiliary = self.reserve(0x28)
        self.put(auxiliary, "2Q", auxiliary, auxiliary)
        for i, (name, length) in enumerate(self.sections):
            entry = header + 0x38 * i
            self.inline_string(entry, name)
            self.put(entry + 0x20, "2QI", 0x1000 * (i + 1), length, 0x40000040)
        uc.mem_write(reader, bytes(0xB0))
        self.inline_string(reader + 8, "fixture.exe")
        self.put(reader + 0x38, "Q", self.source_image)
        end = header + 0x38 * len(self.sections)
        self.put(reader + 0x48, "3Q", header, end, end)
        self.put(reader + 0x68, "Q", auxiliary)
        uc.reg_write(UC_X86_REG_RAX, reader)
        self.events.append("open")
        self.pending.add(reader)
        self.reader_allocations.append((header, auxiliary))

    def read_section(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) in self.pending
        name = self.section_name(uc.reg_read(UC_X86_REG_RDX))
        assert name == ".rdata"
        self.events.append(name)

    def close_image(self, uc, address, size, data):
        self.pending.remove(uc.reg_read(UC_X86_REG_RCX))
        self.events.append("close")

    def replay_extent(self, inplace, page, base, prior, original_size, reduce):
        layout = self.run_pipeline(37, 73, 0, None, 0, inplace, 0)
        destination, _, _ = self.outputs[0]
        raw, byte_count = self.get(destination + 0x38, "2Q")
        hot_data = bytes(self.machine.mem_read(raw, byte_count))
        self.page, self.system_queries = page, 0
        controller, writer, _, _ = self.seed_controller(base, prior, len(prior) + 1, 1)
        self.inline_string(writer, "fixture.exe")
        options, = self.get(OPTIONS_GLOBAL, "Q")
        setting, = self.get(options + REDUCE_MEMORY, "Q")
        self.put(setting + 0x30, "B", reduce)
        self.events, self.pending, self.reader_allocations = [], set(), []
        self.source_image = self.reserve(0x40)
        self.sections = [(".RDATA", page * 3), (".rdata2", page * 3 + 100), (".text", page * 4)]
        if original_size is not None:
            self.sections.insert(1, (".rdata", original_size))
        self.open_image_writer(controller)
        reread = layout["split"] and not reduce
        use_original = reread and original_size is not None
        read_events = ["open", ".rdata", "close"] if reread else []
        assert self.events == read_events and not self.pending
        assert all(pointer not in self.allocations for owned in self.reader_allocations for pointer in owned)
        extent = (original_size if use_original else byte_count) if layout["split"] else 0
        cursor = (base + extent + page - 1) & -page if extent else base
        assert self.get(controller + 0x2B0, "2Q") == (cursor, base)
        assert self.machine.reg_read(UC_X86_REG_RIP) == ORDER_START
        self.machine.emu_start(APPEND, AFTER_APPEND, count=100000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == AFTER_APPEND
        assert self.events == read_events * 2 and not self.pending
        assert all(pointer not in self.allocations for owned in self.reader_allocations for pointer in owned)

        wanted = prior + (hot_data if layout["split"] else b"")
        minimum_length = original_size if use_original else len(wanted)
        if layout["split"]:
            assert len(wanted) <= minimum_length
            padded_length = (minimum_length + page - 1) & -page
            wanted += bytes(padded_length - len(wanted))
        begin, end, limit = self.get(writer + 0x20, "3Q")
        assert begin <= end <= limit and end - begin == len(wanted)
        assert bytes(self.machine.mem_read(begin, len(wanted))) == wanted
        queries = 2 + 2 * bool(use_original) if layout["split"] else 0
        assert self.system_queries == queries
        return dict(extent=extent, output_size=end - begin, code_cursor=cursor, original_section_used=bool(use_original),
                    original_section_reads=len(self.reader_allocations), system_queries=self.system_queries)


def compare(image):
    probe = ReorderDataFullImageProbe(image)
    cases, rereads, output_bytes, witnesses = 0, 0, 0, []
    for inplace, page, base, (original_pages, extra), reduce in product(
        (0, 1), (0x1000, 0x2000), (0x800000, 0x800FF0), ((None, 0), (1, 0), (1, 0x53), (2, 0), (2, 0x179)), (0, 1),
    ):
        original_size = original_pages * page + extra if original_pages is not None else None
        row = probe.replay_extent(inplace, page, base, b"prior" if base & 0xFFF else b"", original_size, reduce)
        cases += 1
        rereads += row["original_section_reads"]
        output_bytes += row["output_size"]
        if not inplace and page == 0x1000:
            witnesses.append(dict(original_section_size=original_size, base=base, reduce_memory=bool(reduce), **row))
    return dict(cases=cases, rereads=rereads, output_bytes=output_bytes, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
