"""Replay the section-selection phase of Intel's ReorderData driver."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_movement import ReorderDataMovementProbe
from .audit_intel_reorder_data_rank import SECTION_BASE
from .audit_intel_x86_shortening import RETURN, map_ranges


DRIVER, SECTION_QUEUE = 0x38C130, 0x38C7E0
SECTION_OPTIONS, DEFAULT_TABLE, JUMP_TABLE_MODE = 0x220B118, 0x215BAC8, 0x2201D80
STRLEN, ALIGNED_RELEASE = 0x172D390, 0x281290
RANGES = {
    "append_rdata_check_jump_tables_and_select_sections": (DRIVER, SECTION_QUEUE),
    "reject_unsupported_explicit_section": (0x38C864, 0x38C93C),
    "return_driver_result": (0x38D256, 0x38D29D),
    "append_section_option": (0x2F0720, 0x2F095F),
    "find_range_of_section_names": (0x2AED00, 0x2AEF11),
    "is_coff_section": (0x3B3AE0, 0x3B3AF2),
}
SUPPORT = ((0x38A165, 0x38A4B2), (0x2AEF80, 0x2AF140), (0x280930, 0x280A7C), (0x282760, 0x2827B5),
           (0x290860, 0x290920), (0x273F50, 0x273FC0), (0x86D20, 0x86DAC), (0x348C0, 0x34970), (0x360F0, 0x36200),
           (0x2F6F10, 0x2F6F81))
STRINGS = ((0x1EE18F8, 0x1EE18FF), (0x1F66AB0, 0x1F66AB8), (0x1EE1920, 0x1EE1926), (0x1EDF7E4, 0x1EDF7E9),
           (0x1FA59F0, 0x1FA5A23), (0x1FA6358, 0x1FA6386), (0x1FAB2B8, 0x1FAB2D1),
           (0x1FAB3A8, 0x1FAB3BE), (0x1FAB468, 0x1FAB478))
DEFAULT_NAMES = (".rodata", ".data", ".bss")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x38C170], 1)) == b".rdata"
    assert rip_target(instructions[0x38C177], 1) == SECTION_OPTIONS
    assert rip_target(instructions[0x38C183], 0) == JUMP_TABLE_MODE
    base = image.OPTIONAL_HEADER.ImageBase
    defaults = struct.unpack("<4Q", read_rva(image, DEFAULT_TABLE, 32))
    assert defaults[-1] == 0 and tuple(image.get_string_at_rva(pointer - base).decode("ascii")
                                      for pointer in defaults[:-1]) == DEFAULT_NAMES
    for site, mnemonic, operands in (
        (0x38C18A, "jle", "0x38c260"), (0x38C28E, "call", "0x389a90"),
        (0x38C36D, "call", "0x2aed00"), (0x38C5D0, "call", "0x2aed00"),
        (0x38C742, "cmp", "dword ptr [rdi + 0x64], 1"), (0x38C74C, "test", "byte ptr [rdi + 0x68], 3"),
        (0x38C78C, "test", "dword ptr [rdi + 0x68], 0x400"), (0x38C90E, "call", "0x2f6f10"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, implicit_section=".rdata", default_group=DEFAULT_NAMES,
                fixtures=["COFF section descriptors and a native name index",
                          "empty function map and buffered diagnostic streams",
                          "runtime allocation, string length and byte movement"])


@dataclass(frozen=True)
class Section:
    name: str
    kind: int = 1
    flags: int = 1


SECTIONS = (
    Section(".rdata", flags=3), Section(".rodata"), Section(".data", flags=2), Section(".bss", flags=0),
    Section(".other", flags=2), Section(".tls", flags=0x401), Section(".bad", kind=2), Section(".dup"), Section(".dup"),
)
SETTINGS = ((), (".rdata",), ("default",), (".missing",), (".other",), (".rdata", "default"), (".dup",),
            ("default", ".dup", ".data"), (".data", ".bad"), (".tls",), (".bss",), (".rodata", ".rdata", ".rdata"))


class ReorderDataSectionsProbe(ReorderDataMovementProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (STRLEN, STRLEN + 1),
                                        (ALIGNED_RELEASE, ALIGNED_RELEASE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*STRINGS, (DEFAULT_TABLE, DEFAULT_TABLE + 32)), UC_PROT_READ, reuse_pages=True)
        slots = struct.unpack("<4Q", read_rva(image, DEFAULT_TABLE, 32))
        self.put(DEFAULT_TABLE, "4Q", *(slot - image.OPTIONAL_HEADER.ImageBase if slot else 0 for slot in slots))
        self.machine.mem_map(JUMP_TABLE_MODE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((STRLEN, self.strlen), (ALIGNED_RELEASE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.before_transforms, begin=SECTION_QUEUE, end=SECTION_QUEUE)

    def strlen(self, uc, address, size, data):
        string = uc.mem_read(uc.reg_read(UC_X86_REG_RCX), 16)
        uc.reg_write(UC_X86_REG_RAX, string.index(0))

    def before_transforms(self, uc, address, size, data):
        uc.emu_stop()

    def inline_string(self, address, value):
        assert len(value) <= 15
        self.put(address, "16s2Q", value.encode("ascii"), len(value), 15)

    def read_option_names(self, begin, end):
        strings = []
        for address in range(begin, end, 32):
            word, length, capacity = self.get(address, "16s2Q")
            assert length <= capacity == 15
            strings.append(word[:length].decode("ascii"))
        return tuple(strings)

    def prepare_sections(self, selected):
        heap = self.heap_base
        self.heap_cursor, self.allocations = heap, {}
        context, state, result, functions, target = (self.reserve(size) for size in (0x440, 0x60, 8, 0x30, 0x60))
        self.seed_pointer_table(state + 0x10)
        put_address_tree(self, functions, ())
        self.put(context + 0xB0, "2Q", functions, 0)
        self.put(context + 0x380, "Q", target)
        self.put(target + 0x34, "I", 3)
        self.put(result, "Q", 0xC01D)
        stream_buffers = []
        for slot in (0x410, 0x418):
            stream, buffer = self.reserve(0x40), self.reserve(0x400)
            self.put(context + slot, "Q", stream)
            self.put(stream + 0x10, "3Q", buffer, buffer + 0x400, buffer)
            stream_buffers.append((stream, buffer))
        tree = self.reserve((len(selected) + 1) * 0x50)
        pointers = {}
        section_rows = sorted(selected, key=lambda item: item.name)
        nodes = put_address_tree(self, tree, tuple((i, 0) for i in range(len(section_rows))), stride=0x50)
        for i, (row, address) in enumerate(zip(section_rows, nodes.values(), strict=True)):
            section = self.reserve(0x150)
            pointers[section] = row.name
            self.put(section, "Q", context)
            self.inline_string(section + 8, row.name)
            self.put(section + 0x48, "2Q", SECTION_BASE + 0x1000 * i, 0x800)
            self.put(section + 0x64, "2I", row.kind, row.flags)
            self.inline_string(address - 8, row.name)
            self.put(address + 0x18, "Q", section)
        self.put(context + 0x88, "2Q", tree, len(section_rows))
        return context, state, result, pointers, stream_buffers

    def select(self, defined, names, jump_mode, spare_slot):
        context, state, error, pointers, streams = self.prepare_sections(defined)
        capacity = len(names) + spare_slot
        options = self.reserve(32 * capacity) if capacity else 0
        self.put(SECTION_OPTIONS, "3Q", options, options + 32 * len(names), options + 32 * capacity)
        for i, name in enumerate(names):
            self.inline_string(options + 32 * i, name)
        self.put(JUMP_TABLE_MODE, "B", jump_mode)
        self.put(self.stack_pointer, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        for reg, value in ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, error), (UC_X86_REG_R8, context)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(DRIVER, RETURN, count=350_000)
        status = self.machine.reg_read(UC_X86_REG_RIP)
        result, = self.get(error, "Q")
        if status == SECTION_QUEUE:
            start, end = self.get(self.machine.reg_read(UC_X86_REG_RSP) + 0x40, "2Q")
            assert result == 0xC01D and start <= end and (end - start) % 8 == 0
            selection = tuple(pointers[self.get(address, "Q")[0]] for address in range(start, end, 8))
            outcome = "queue"
        else:
            assert status == RETURN
            selection = ()
            outcome = "warning" if result == 0 else "error"
            if result:
                assert self.get(result, "QB") == (0x1753E10, 1)
                assert self.get(result + 0x20, "2Q") == (0, 15)
        logs = tuple(bytes(self.machine.mem_read(buffer, self.get(stream + 0x20, "Q")[0] - buffer)).decode("ascii")
                     for stream, buffer in streams)
        options = self.read_option_names(*self.get(SECTION_OPTIONS, "2Q"))
        return outcome, selection, logs, options


def expected_selection(sections, names, jump_mode):
    requested = names + (".rdata",)
    if jump_mode > 2:
        message = "BOLT-WARNING: jump table support must be basic for data reordering to work.\n"
        return "warning", (), (message, ""), requested
    queue, notices = [], []
    by_name = {row.name: tuple(entry for entry in sections if entry.name == row.name) for row in sections}
    for name in requested:
        if name == "default":
            queue.extend(key for key in DEFAULT_NAMES if len(by_name.get(key, ())) == 1)
            continue
        matches = by_name.get(name, ())
        if len(matches) != 1:
            notices.append(f"BOLT-WARNING: Section {name} not found, skipping.\n")
            continue
        row = matches[0]
        if row.kind != 1 or not (row.flags & 3) or row.flags & 0x400:
            return "error", (), ("".join(notices), f"BOLT-ERROR: Section {name} not supported.\n"), requested
        queue.append(name)
    return "queue", tuple(queue), ("".join(notices), ""), requested


def compare(image):
    probe = ReorderDataSectionsProbe(image)
    definitions = ((), SECTIONS, SECTIONS[1:], SECTIONS + (Section(".rdata"), Section(".rodata")))
    cases, witnesses = 0, []
    for index, options, jump_mode, spare_slot in product(range(len(definitions)), SETTINGS, range(5), (0, 1)):
        sections = definitions[index]
        result = probe.select(sections, options, jump_mode, spare_slot)
        assert result == expected_selection(sections, options, jump_mode), (index, options, jump_mode, result)
        cases += 1
        if spare_slot and index in (1, 3) and jump_mode in (2, 3) and options in SETTINGS[:5] + SETTINGS[8:10]:
            outcome, queue, logs, requested = result
            witnesses.append(dict(layout=index, jump_table_mode=jump_mode, requested=requested, outcome=outcome,
                                  selected=queue, logs=logs))
    return dict(cases=cases, witnesses=witnesses)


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
