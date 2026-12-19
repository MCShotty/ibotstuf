"""Replay original data ranking and split or in-place section handoff."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_map_adder_records import BUILDER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reorder_data_functions import VALID_QUALITY, ReorderDataFunctionProbe
from .audit_intel_reorder_data_placement import INPLACE, PLACE
from .audit_intel_reorder_data_rank import SECTION_BASE, DataItem
from .audit_intel_reorder_data_sections import DRIVER, JUMP_TABLE_MODE, SECTION_OPTIONS, ReorderDataSectionsProbe, Section
from .audit_intel_x86_shortening import RETURN, map_ranges


MODE, PRINT_ORDER, SECTION_COUNTER = 0x220ACE0, 0x220B038, 0x220CA30
RANGES = {
    "visit_selected_section_and_choose_order": (0x38C7E0, 0x38C864),
    "move_rank_result_and_choose_placement": (0x38C93C, 0x38CDDC),
    "clone_and_register_named_section": (0x2FF5A0, 0x2FF5F2),
    "copy_section_fields": (0x2F6600, 0x2F6900),
    "register_section_in_context": (0x2F7100, 0x2F745E),
}
SUPPORT = ((0x2F30A0, 0x2F310C), (0x274030, 0x2740CC), (0x2F6900, 0x2F6B33), (0x2EF940, 0x2EFA20),
           (0x305480, 0x305610), (0x306070, 0x306140))
STRINGS = ((0x1EDF45C, 0x1EDF461), (0x1F3C658, 0x1F3C662), (0x1FAA410, 0x1FAA444), (0x1FAA5D0, 0x1FAA604),
           (0x1FAB070, 0x1FAB0AC), (0x1FA6590, 0x1FA65B7), (0x1FA6DE8, 0x1FA6E03), (0x1FAB380, 0x1FAB3A0))
NAMES, SIZES = ("first", "second", "third"), (12, 15, 16)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x38C833], 0) == MODE and rip_target(instructions[0x38CA9C], 0) == INPLACE
    for site, literal in ((0x38CCA3, b".hot"), (0x38CD47, b".bolt.org")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == literal
    for site, mnemonic, operands in (
        (0x38C80C, "call", "0x38b780"), (0x38C97A, "call", "0x38a4c0"), (0x38CA24, "call", "0x38a640"),
        (0x38CABE, "jne", "0x38cb3e"), (0x38CB34, "call", "0x38b100"), (0x38CCB4, "call", "0x2ff5a0"),
        (0x38CDD7, "call", "0x38b100"), (0x2FF5D3, "call", "0x2f6600"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["COFF .rdata section and source-address object index",
                                         "supplied memory counts and one function's typed profile records",
                                         "stop at placement with the native ranked rows and cloned section"])


class ReorderDataHandoffProbe(ReorderDataSectionsProbe, ReorderDataFunctionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, STRINGS, UC_PROT_READ, reuse_pages=True)

    def before_transforms(self, uc, address, size, data):
        self.queued = True

    def prepare_handoff(self, counts, immovable, valid):
        context, state, error, sections, streams = self.prepare_sections((Section(".rdata", flags=3),))
        section = next(iter(sections))
        self.context = context
        for offset in (0x68, 0x78):
            head = self.reserve(0x30)
            put_address_tree(self, head, ())
            self.put(context + offset, "2Q", head, 0)
        relocations = self.reserve(0x50)
        put_address_tree(self, relocations, ())
        self.put(section + 0x70, "2Q", relocations, 0)
        self.inline_string(section + 0xD0, ".rdata")
        items = tuple(DataItem(name, size, count) for name, size, count in zip(NAMES, SIZES, counts, strict=True))
        objects, entries = self.seed_objects(items, {"selected": section}, SECTION_BASE)
        for i, (name, obj) in enumerate(objects.items()):
            self.set_names(obj, (name,))
            self.put(obj + 0x40, "HB", 1, name != immovable)
            self.put(obj + 0x48, "2Q", section, i * 0x100)
        data_tree = self.reserve(0x30 * (len(entries) + 1))
        put_address_tree(self, data_tree, entries, stride=0x30)
        self.put(context + 0x2D8, "2Q", data_tree, len(entries))
        for count, obj in zip(counts, objects.values(), strict=True):
            if count is not None:
                self.insert_count(state + 0x10, obj, count, self.reserve(8), self.reserve(0x10))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.seed_pointer_table(context + 0x2E8)
        self.seed_profile_name()
        if valid is not None:
            function_tree = self.reserve(0xA00)
            function = put_address_tree(self, function_tree, ((0x500000, 0),), stride=0x500)[0x500000]
            self.put(context + 0xB0, "2Q", function_tree, 1)
            self.put(function + 0x1A8, "QI", 111 if valid else UNKNOWN_COUNT, VALID_QUALITY)
            self.prepare_profile_blocks(function, objects, (("second", "third", "second"), None, ("first",), None), 1)
        self.keys = {pointer: name for name, pointer in objects.items()}
        self.uses, self.scores, self.queued = [], None, False
        return context, state, error, section, streams

    def section_name(self, address):
        text, length, capacity = self.get(address, "16s2Q")
        assert length <= capacity == 15
        return text[:length].decode("ascii")

    def run_driver(self, context, state, error, mode, inplace, stop):
        self.put(SECTION_OPTIONS, "3Q", 0, 0, 0)
        self.put(JUMP_TABLE_MODE, "B", 2)
        self.put(MODE, "B", mode)
        self.put(PRINT_ORDER, "B", 0)
        self.put(INPLACE, "B", inplace)
        self.put(SECTION_COUNTER, "Q", 0)
        self.put(self.stack_pointer, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        for reg, value in ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, error), (UC_X86_REG_R8, context)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(DRIVER, stop, count=1_000_000)

    def approach_placement(self, counts, immovable, valid, mode, inplace):
        context, state, error, source, streams = self.prepare_handoff(counts, immovable, valid)
        self.run_driver(context, state, error, mode, inplace, PLACE)
        assert self.machine.reg_read(UC_X86_REG_RIP) == PLACE and self.queued and not self.locked
        assert self.machine.reg_read(UC_X86_REG_RCX) == state and self.machine.reg_read(UC_X86_REG_RDX) == context
        output, begin = (self.machine.reg_read(reg) for reg in (UC_X86_REG_R8, UC_X86_REG_R9))
        end, = self.get(self.machine.reg_read(UC_X86_REG_RSP) + 0x28, "Q")
        assert begin <= end and (end - begin) % 16 == 0
        rows = [(self.keys[obj], count) for obj, count in (self.get(ptr, "2Q") for ptr in range(begin, end, 16))]
        split = output != source
        assert self.get(context + 0x90, "Q") == (1 + int(split),)
        assert self.get(SECTION_COUNTER, "Q") == (int(split),)
        assert self.get(output + 0x38, "7Q") == self.get(source + 0x38, "7Q")
        names = (self.section_name(output + 8), self.section_name(output + 0xD0), self.section_name(source + 0xD0))
        log = tuple(bytes(self.machine.mem_read(buffer, self.get(stream + 0x20, "Q")[0] - buffer)).decode("ascii")
                    for stream, buffer in streams)
        return split, rows, names, log, self.scores


def expected(counts, immovable, valid, mode, inplace):
    split = not inplace or immovable is not None
    rows = [(name, count or 0, size if count else 8) for name, count, size in zip(NAMES, counts, SIZES, strict=True)]
    scores = dict(second=111, third=111) if mode and valid else {} if mode else None
    if mode:
        rows.sort(key=lambda r: (-scores.get(r[0], 0), -r[1] / r[2], NAMES.index(r[0])))
        chosen = [(name, count) for name, count, _ in rows if not split or scores.get(name, 0)]
    else:
        rows.sort(key=lambda r: (-r[1] / r[2], r[2], NAMES.index(r[0])))
        chosen = [(name, count) for name, count, _ in rows if not split or count]
    names = (".rdata.hot", ".rdata", ".bolt.org.rdata") if split else (".rdata",) * 3
    log = f"BOLT-INFO: reorder-sections: ordering data by {'funcs' if mode else 'count'}\n"
    if inplace and split:
        log += "BOLT-INFO: Found unmoveable symbols in .rdata falling back to splitting instead of in-place reordering.\n"
    elif inplace:
        log += "BOLT-WARNING: Inplace section reordering not supported yet.\n"
    return split, chosen, names, (log, ""), scores


def compare(image):
    probe = ReorderDataHandoffProbe(image)
    profiles = ((13, 70, None), (13, 0, 70), (None, 0, None), (100, 50, 20))
    cases, split_count, witnesses = 0, 0, []
    for counts, immovable, valid, mode, inplace in product(profiles, (None, "first", "third"), (False, True), (0, 1), (0, 1)):
        result = probe.approach_placement(counts, immovable, valid, mode, inplace)
        assert result == expected(counts, immovable, valid, mode, inplace), (counts, immovable, valid, mode, inplace, result)
        split, ranked, names, log, scores = result
        cases += 1
        split_count += split
        if valid and counts == profiles[0]:
            witnesses.append(dict(immovable=immovable, mode=mode, requested_inplace=bool(inplace), split=split,
                                  ranked=ranked, writer_names=names, logs=log, function_scores=scores))
    return dict(cases=cases, split_sections=split_count, witnesses=witnesses)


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
