"""Trace reordered data from the native section registry into the image buffer."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_reorder_data_pipeline import ReorderDataPipelineProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


ENTRY, ORDER_START = 0x14F410, 0x14F706
APPEND, AFTER_APPEND, BUFFER_APPEND = 0x1566D8, 0x1569AD, 0xD9C30
SECTION_NAME, SETTINGS_NAME = 0x1ED2703, 0x1ED4F46
REORDER_DATA, REDUCE_MEMORY = 0x260, 0x338
SYSTEM_INFO_IMPORT, SYSTEM_INFO_STUB = 0x1FCA108, 0x5F01000
MEMSET, VERBOSITY = 0x203A30, 0x215BE80
RANGES = {
    "dispatcher_and_writer_with_startup_profile": (0x18ABF3, 0x18AC82),
    "dispatcher_and_writer_after_profile_update": (0x18DAF8, 0x18DB5A),
    "reserve_address_space_for_reordered_section": (ENTRY, ORDER_START),
    "find_section_by_internal_name": (0x143070, 0x1432B0),
    "append_reordered_section_to_image_buffer": (APPEND, AFTER_APPEND),
    "append_and_page_pad_buffer": (BUFFER_APPEND, 0xDA0E0),
    "construct_section_query_string": (0x2C27E0, 0x2C29ED),
    "copy_section_query_string": (0x273CD0, 0x273D82),
    "reduce_memory_default": (0x67193, 0x672A8),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in (
        (0x18ABFC, 0x175EF0), (0x18AC7D, ENTRY), (0x18DB0D, 0x175EF0), (0x18DB55, ENTRY),
        (0x14F4A1, 0x143070), (0x156723, 0x143070), (0x156764, BUFFER_APPEND),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == ("call", hex(target)), hex(site)
    for site in (0x14F47C, 0x1566FE):
        assert rip_target(instructions[site], 1) == SECTION_NAME
    for site in (0x14F4D1, 0x156748):
        assert rip_target(instructions[site], 0) == SYSTEM_INFO_IMPORT
    assert image.get_string_at_rva(SECTION_NAME) == b".rdata.hot"
    assert rip_target(instructions[0x671CC], 1) == SETTINGS_NAME
    assert image.get_string_at_rva(SETTINGS_NAME) == b"Settings::ReduceBTMemorySize"
    assert instructions[0x67228].op_str == "byte ptr [rax + 0x30], 1"
    assert instructions[0x67290].op_str == "rax, [rbp + 0x4a0]"
    assert instructions[0x672A5].op_str == "qword ptr [rax], rcx"
    assert 0x4A0 - 0x168 == REDUCE_MEMORY
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imports = {item.address - image.OPTIONAL_HEADER.ImageBase: (lib.dll, item.name)
               for lib in image.DIRECTORY_ENTRY_IMPORT for item in lib.imports}
    assert imports[SYSTEM_INFO_IMPORT] == (b"KERNEL32.dll", b"GetSystemInfo")
    return dict(ranges=ranges, reduce_memory_default=True,
                fixtures=["context from native MAPAdder and ReorderData",
                          "rewriter address cursor and initially empty or occupied output buffer",
                          "GetSystemInfo and C runtime memory services"])


class ReorderDataImageWriterProbe(ReorderDataPipelineProbe):
    heap_size = 0x40000
    max_allocation_size = 0x8000

    def __init__(self, image):
        super().__init__(image)
        spans = tuple(span for name, span in RANGES.items() if not name.startswith(("reduce_", "dispatcher_")))
        map_ranges(self.machine, image, (*spans, (MEMSET, MEMSET + 1)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image,
                   ((SECTION_NAME, SECTION_NAME + 11), (SYSTEM_INFO_IMPORT, SYSTEM_INFO_IMPORT + 8)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(SYSTEM_INFO_STUB, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.put(SYSTEM_INFO_IMPORT, "Q", SYSTEM_INFO_STUB)
        for site, callback in ((MEMSET, self.fill_bytes), (SYSTEM_INFO_STUB, self.get_system_info)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def fill_bytes(self, uc, address, size, data):
        pointer, byte, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert count < self.max_allocation_size
        uc.mem_write(pointer, bytes((byte & 0xFF,)) * count)
        uc.reg_write(UC_X86_REG_RAX, pointer)

    def get_system_info(self, uc, address, size, data):
        self.system_queries += 1
        pointer = uc.reg_read(UC_X86_REG_RCX)
        self.put(pointer, "II40x", 9, self.page)

    def seed_controller(self, base, prefix, capacity, enabled):
        controller, writer = self.reserve(0x430), self.reserve(0x1A0)
        self.put(controller + 0x20, "Q", writer)
        self.put(controller + 0x220, "Q", self.context)
        self.put(controller + 0x2A8, "Q", base)
        listing = self.reserve(0x20)
        descriptors = [self.reserve(0x40) for _ in range(3)]
        nodes = [listing, *(self.reserve(0x20) for _ in descriptors), listing]
        for i, descriptor in enumerate(descriptors, start=1):
            self.put(descriptor + 0x38, "Q", 0xDEAD)
            self.put(nodes[i], "2Q8xQ", nodes[i + 1], nodes[i - 1], descriptor)
        self.put(listing, "2Q", nodes[1], nodes[-2])
        self.put(controller + 0x398, "Q", listing)
        options, reorder, reduce = self.reserve(0x340), self.reserve(0x38), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + REORDER_DATA, "Q", reorder)
        self.put(options + REDUCE_MEMORY, "Q", reduce)
        self.put(reorder + 0x30, "I", enabled)
        self.put(reduce + 0x30, "B", 1)
        self.put(VERBOSITY, "I", 0)
        storage = self.reserve(capacity)
        self.machine.mem_write(storage, prefix)
        self.put(writer + 0x20, "3Q", storage, storage + len(prefix), storage + capacity)
        return controller, writer, descriptors, storage

    def open_image_writer(self, controller):
        self.put(self.stack_pointer, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        self.machine.reg_write(UC_X86_REG_RCX, controller)
        self.machine.emu_start(ENTRY, ORDER_START, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == ORDER_START
        assert self.get(self.machine.reg_read(UC_X86_REG_RBP) + 0x3E0, "Q") == (controller,)

    def append_image_data(self, mode, cold, fixed, inplace, alignment, base, prefix, spare, page, enabled):
        outcome = self.run_pipeline(37, 73, cold, fixed, mode, inplace, alignment)
        destination, _, _ = self.outputs[0]
        source, size = self.get(destination + 0x38, "2Q")
        relocations = self.read_relocations(destination)
        assert relocations
        self.page, self.system_queries = page, 0
        capacity = len(prefix) + (page * 2 if spare else 1)
        controller, writer, descriptors, storage = self.seed_controller(base, prefix, capacity, enabled)
        self.open_image_writer(controller)
        uses_hot = enabled and outcome["split"]
        cursor = (base + size + page - 1) & -page if uses_hot else base
        assert self.get(controller + 0x2B0, "2Q") == (cursor, base)
        assert all(self.get(descriptor + 0x38, "Q") == (base,) for descriptor in descriptors)
        assert self.get(writer + 0x20, "3Q") == (storage, storage + len(prefix), storage + capacity)
        assert self.system_queries == bool(uses_hot)

        self.machine.emu_start(APPEND, AFTER_APPEND, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == AFTER_APPEND
        begin, end, limit = self.get(writer + 0x20, "3Q")
        wanted = prefix
        if uses_hot:
            wanted += bytes(self.machine.mem_read(source, size))
            wanted += bytes((-len(wanted)) % page)
        assert begin <= end <= limit and end - begin == len(wanted)
        assert bytes(self.machine.mem_read(begin, len(wanted))) == wanted
        assert (begin != storage) == (uses_hot and not spare)
        assert self.system_queries == 2 * bool(uses_hot)
        assert self.read_relocations(destination) == relocations
        return dict(split=outcome["split"], hot_section_used=bool(uses_hot), code_cursor=cursor,
                    output_size=end - begin, output_sha256=hashlib.sha256(wanted).hexdigest(),
                    hot_section_bytes=size if uses_hot else 0, buffer_grew=begin != storage)


def compare(image):
    probe = ReorderDataImageWriterProbe(image)
    layouts = ((0, 0, None, 0, 0), (1, 1, None, 0, 1), (0, 0, None, 1, 1), (1, 1, "first", 1, 0))
    positions = ((0x800000, b""), (0x800FF0, b"prior"), (0x800012, bytes(range(32))))
    cases, emitted, section_bytes, grown, witnesses = 0, 0, 0, 0, []
    for layout, (base, prefix), spare, page, enabled in product(layouts, positions, (False, True), (0x1000, 0x2000), (0, 1)):
        row = probe.append_image_data(*layout, base, prefix, spare, page, enabled)
        cases += 1
        emitted += row["output_size"]
        section_bytes += row["hot_section_bytes"]
        grown += row["buffer_grew"]
        if not spare and page == 0x1000:
            witnesses.append(dict(layout=layout, start=base, existing_prefix_bytes=len(prefix), data_gate=enabled, **row))
    return dict(cases=cases, image_buffer_bytes=emitted, section_bytes=section_bytes, grown_buffers=grown, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    payload = args.dll.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=payload, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
