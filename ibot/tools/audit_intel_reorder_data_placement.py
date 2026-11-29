"""Replay Intel's data-selection limits and output offsets after count ranking."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_R13, UC_X86_REG_R14,
)

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reorder_data_rank import SECTION_BASE, DataItem, ReorderDataRankProbe, expected_rank
from .audit_intel_x86_shortening import map_ranges


PLACE, WRITE_SECTION = 0x38B100, 0x38B4ED
MAX_SYMBOLS, MAX_BYTES, INPLACE = 0x220B310, 0x220AF58, 0x220B230
ALLOW_NAMES, SKIP_NAMES = 0x220B3F0, 0x220B508
UINT32_MAX = 0xFFFFFFFF
RANGES = {
    "select_and_place_ranked_objects": (PLACE, WRITE_SECTION),
    "handoff_to_section_writer": (WRITE_SECTION, 0x38B4F2),
    "find_object_subrange": (0x2FDDD0, 0x2FDF11),
    "match_names_and_check_moveability": (0x7D1850, 0x7D194E),
    "initialize_symbol_limit": (0x214FCB, 0x21500D),
    "initialize_byte_limit": (0x2150CB, 0x21510D),
    "register_allowlist": (0x2151BD, 0x2151C4),
    "register_denylist": (0x2152ED, 0x2152F4),
    "initialize_inplace": (0x2153B8, 0x21542F),
}
ITEMS = (
    DataItem("fixed", 4, 800), DataItem("absolute", 4, 600), DataItem("skip_me", 7, 1000),
    DataItem("large", 13, 1300), DataItem("small", 5, 50), DataItem("tail", 9, 18),
    DataItem("child", 2, 100, parent="large"), DataItem("jump", 4, 600, parent="large", jump_table=True),
    DataItem("cold", 60, None),
)
ALIASES = {"large": "selected_alias", "small": "selected_alias", "skip_me": "exclude_alias"}
ALIGNMENTS = ((0, 1, 1, 1), (1, 16, 32, 64), (1, 3, 8, 16))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, name, destination, value, store in (
        (0x214FCB, "reorder-data-max-symbols", MAX_SYMBOLS, UINT32_MAX, 0x215003),
        (0x2150CB, "reorder-data-max-bytes", MAX_BYTES, UINT32_MAX, 0x215103),
        (0x215428, "reorder-data-inplace", INPLACE, 0, 0x2153B8),
    ):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name.encode("ascii")
        assert rip_target(instructions[store], 0) == destination
        assert instructions[store].operands[1].imm & UINT32_MAX == value
    for site, literal in ((0x2151BD, b"reorder-symbols"), (0x2152ED, b"reorder-skip-symbols")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == literal
    assert instructions[WRITE_SECTION].op_str == "0x3b3b00"
    assert rip_target(instructions[0x38B27D], 1) == MAX_SYMBOLS
    assert rip_target(instructions[0x38B2B8], 1) == MAX_BYTES
    return dict(ranges=ranges, max_symbols=UINT32_MAX, max_bytes=UINT32_MAX, default_inplace=False,
                fixtures=["native count-ranked objects and supplied symbol aliases",
                          "object flags and independent hot section descriptor",
                          "stop before the native section writer"])


class ReorderDataPlacementProbe(ReorderDataRankProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*tuple(RANGES.values())[:4], (0x38B525, 0x38B533), (0x2F24F0, 0x2F2530)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for page in sorted({address & -0x1000 for address in (MAX_SYMBOLS, MAX_BYTES)}):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def set_names(self, obj, names):
        symbols = self.reserve(8 * len(names))
        for i, name in enumerate(names):
            symbol, storage = self.reserve(0x20), self.reserve(0x38)
            self.put(symbol, "Q", storage)
            self.put(symbol + 0x10, "B", 1)
            self.put(storage, "Q", len(name))
            self.machine.mem_write(storage + 0x18, name.encode("ascii") + b"\0")
            self.put(symbols + 8 * i, "Q", symbol + 8)
        self.put(obj + 0x10, "3Q", symbols, symbols + 8 * len(names), symbols + 8 * len(names))

    def set_option_names(self, option, names):
        data = self.reserve(32 * len(names)) if names else 0
        for i, name in enumerate(names):
            address = data + i * 32
            assert len(name) <= 15
            self.machine.mem_write(address, name.encode("ascii") + b"\0")
            self.put(address + 16, "2Q", len(name), 15)
        self.put(option, "2Q", data, data + 32 * len(names))

    def prepare_placement(self, alignments, max_symbols, max_bytes, allow, skip, inplace):
        context, state, result, section, objects = self.prepare_rank(ITEMS, SECTION_BASE)
        for name, offset in (("child", 1), ("jump", 5)):
            root, = self.get(objects["large"] + 0x30, "Q")
            self.put(objects[name] + 0x30, "Q", root + offset)
        tree, = self.get(context + 0x2D8, "Q")
        entries = [(self.get(obj + 0x30, "Q")[0], obj) for obj in objects.values()]
        put_address_tree(self, tree, entries, stride=0x30)
        for name, obj in objects.items():
            self.set_names(obj, (name, ALIASES[name]) if name in ALIASES else (name,))
            address, = self.get(obj + 0x30, "Q")
            self.put(obj + 0x40, "HBxI", alignments.get(name, 1), int(name != "fixed"), 8 if name == "absolute" else 0)
            self.put(obj + 0x48, "2Q", section, address - SECTION_BASE)
        self.rank_by_count(context, state, result, section)
        start, _, _, hot_count = self.get(result, "3QI")
        hot_section = section if inplace else self.reserve(0x150)
        self.set_option_names(ALLOW_NAMES, allow)
        self.set_option_names(SKIP_NAMES, skip)
        self.put(MAX_SYMBOLS, "I", max_symbols)
        self.put(MAX_BYTES, "I", max_bytes)
        self.put(INPLACE, "B", inplace)
        return context, state, section, hot_section, objects, start, start + 16 * hot_count

    def reach_writer(self, context, state, hot_section, start, end, inplace):
        self.put(self.stack_pointer + 0x28, "Q", end)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        for register, value in ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, context),
                                (UC_X86_REG_R8, hot_section), (UC_X86_REG_R9, start)):
            self.machine.reg_write(register, value)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(PLACE, WRITE_SECTION, count=350_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == WRITE_SECTION
        assert self.machine.reg_read(UC_X86_REG_RCX) == hot_section and self.machine.reg_read(UC_X86_REG_R8) == inplace

    def read_placement(self, section, hot_section, objects):
        key_to_name = {pointer: name for name, pointer in objects.items()}
        begin, end, capacity = self.get(self.machine.reg_read(UC_X86_REG_RDX), "3Q")
        assert begin <= end <= capacity and (end - begin) % 8 == 0
        moved = [key_to_name[self.get(p, "Q")[0]] for p in range(begin, end, 8)]
        offsets, unchanged = [], set(objects) - set(moved)
        for name, obj in objects.items():
            native_section, offset = self.get(obj + 0x48, "2Q")
            if name in unchanged:
                assert native_section == section and offset == self.get(obj + 0x30, "Q")[0] - SECTION_BASE
        for name in moved:
            native_section, offset = self.get(objects[name] + 0x48, "2Q")
            assert native_section == hot_section
            offsets.append((name, offset))
        counts = self.machine.reg_read(UC_X86_REG_RBX), self.machine.reg_read(UC_X86_REG_R14)
        return offsets, counts, self.machine.reg_read(UC_X86_REG_R13)

    def place(self, alignments, max_symbols, max_bytes, allow, skip, inplace):
        context, state, section, hot_section, objects, start, end = self.prepare_placement(
            alignments, max_symbols, max_bytes, allow, skip, inplace,
        )
        self.reach_writer(context, state, hot_section, start, end, inplace)
        return self.read_placement(section, hot_section, objects)


def expected_placement(alignments, max_symbols, max_bytes, allow, skip):
    ranked = expected_rank(ITEMS)[1]
    moves, selected, offset = [], 0, 0
    for name, count, size in ranked:
        names = {name, ALIASES.get(name)}
        if count == 0 or name in ("jump", "fixed", "absolute") or (allow and not names.intersection(allow)):
            continue
        if names.intersection(skip):
            continue
        if len(moves) == max_symbols:
            break
        alignment = max(1, alignments.get(name, 1))
        offset = (offset + alignment - 1) // alignment * alignment
        if offset + size > max_bytes:
            break
        moves.append((name, offset))
        offset += size
        selected += count
    return moves, (sum(count for _, count, _ in ranked), selected), offset


def compare(image):
    probe = ReorderDataPlacementProbe(image)
    policies = (((), ()), (("selected_alias",), ()), ((), ("exclude_alias",)),
                (("selected_alias",), ("large",)), (("large", "skip_me"), ("large", "exclude_alias")),
                (("SELECTED_ALIAS",), ()))
    budgets = ((UINT32_MAX, UINT32_MAX), (0, 0), (0, UINT32_MAX), (1, UINT32_MAX), (2, UINT32_MAX),
               (UINT32_MAX, 4), (UINT32_MAX, 7), (UINT32_MAX, 12), (UINT32_MAX, 13), (UINT32_MAX, 34))
    cases, moves, witnesses = 0, 0, []
    for alignment, (max_symbols, max_bytes), (allow, skip), inplace in product(ALIGNMENTS, budgets, policies, (0, 1)):
        alignments = dict(zip(("skip_me", "large", "small", "tail"), alignment, strict=True))
        actual = probe.place(alignments, max_symbols, max_bytes, allow, skip, inplace)
        assert actual == expected_placement(alignments, max_symbols, max_bytes, allow, skip), (
            alignments, max_symbols, max_bytes, allow, skip, inplace, actual,
        )
        offsets, counts, end = actual
        cases += 1
        moves += len(offsets)
        if not inplace and alignment == ALIGNMENTS[1] and (allow, skip) in policies[:3]:
            witnesses.append(dict(max_symbols=max_symbols, max_bytes=max_bytes, allow=allow, skip=skip,
                                  offsets=offsets, counts=counts, final_offset=end))
    return dict(cases=cases, moved_objects=moves, witnesses=witnesses)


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
