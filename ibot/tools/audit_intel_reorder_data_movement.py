"""Replay Intel's per-section immovable-symbol scan."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_placement import ReorderDataPlacementProbe
from .audit_intel_reorder_data_rank import SECTION_BASE, DataItem
from .audit_intel_x86_shortening import map_ranges


SCAN, FILTER, STREAM = 0x38B780, 0x1B6EDC0, 0x1EC5B18
RANGES = {
    "visit_neighbors_and_mark_immovable_objects": (SCAN, 0x38C12F),
    "iterate_mutable_data_for_section": (0x3892A0, 0x3894B4),
    "retreat_filtered_iterator": (0x38DC00, 0x38DCB0),
    "retreat_address_iterator": (0x290DF0, 0x290E74),
    "materialize_private_symbol_comparison": (0x2C27E0, 0x2C2A91),
}
SUPPORT = ((0x2C0000, 0x2C3000), (0x273C50, 0x273D89))
PREFIX_RESULTS = {0x38BD9E: "previous", 0x38BE89: "next", 0x38BF43: "current"}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x389392], 1) == FILTER
    for site, mnemonic, operands in (
        (0x38BBBE, "cmp", "byte ptr [rax + 0x18], 0x50"), (0x38BBC4, "cmp", "byte ptr [rax + 0x19], 0x47"),
        (0x38BBCA, "cmp", "byte ptr [rax + 0x1a], 0x2e"), (0x38BD48, "lea", "rax, [rbp + 0x80]"),
        (0x38BD8D, "lea", "rdx, [rbp + 0x80]"), (0x38BDBC, "call", "0x172c660"),
        (0x38BFCA, "mov", "byte ptr [rcx + 0x42], 0"), (0x38BFEC, "je", "0x38c005"),
        (0x38BFFA, "jae", "0x38c005"), (0x38BFFC, "mov", "byte ptr [r9 + 0x42], 0"),
        (0x38C001, "mov", "byte ptr [rdi + 0x42], 0"), (0x38C010, "call", "0x7d1920"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["ordered source objects with independent section descriptors",
                                         "assembler prefix strings and a zeroed native stack frame",
                                         "runtime allocation and byte movement"])


@dataclass(frozen=True)
class Symbol:
    name: str
    address: int
    size: int
    movable: bool = True
    absolute: bool = False
    section: str = "selected"


LAYOUTS = (
    (), (Symbol("boundary_a", 0, 8), Symbol("boundary_b", 8, 10)),
    (Symbol("overlap_a", 0, 11), Symbol("overlap_b", 8, 10)),
    (Symbol("cover_a", 0, 20), Symbol("cover_b", 8, 10)),
    (Symbol("zero_a", 0, 11), Symbol("zero_b", 8, 0)),
    (Symbol("cascade_a", 0, 11), Symbol("cascade_b", 8, 12), Symbol("cascade_c", 16, 14)),
    (Symbol("fixed", 0, 8, movable=False), Symbol("absolute", 16, 8, absolute=True)),
    (Symbol("cross_a", 0, 15), Symbol("other", 6, 2, section="other"), Symbol("cross_b", 8, 16, section="equal")),
    (Symbol("PG.Lone", 0, 8), Symbol("PG.Ltwo", 8, 8)),
    (Symbol("PG.Lone", 0, 8), Symbol("PG.LPG.LPG.Ltwo", 12, 8)),
    (Symbol("PG.Xone", 0, 10), Symbol("regular", 8, 8)),
    (Symbol("first", 0, 4), Symbol("PG.Lone", 8, 4), Symbol("PG.Ltwo", 12, 8)),
    (Symbol("PG.Lone", 0, 8), Symbol("other", 8, 8, section="flags"), Symbol("PG.Ltwo", 16, 8)),
)


class ReorderDataMovementProbe(ReorderDataPlacementProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((FILTER, FILTER + 40), (STREAM, STREAM + 0x50), (0x1753750, 0x1753760)),
                   UC_PROT_READ, reuse_pages=True)
        base = image.OPTIONAL_HEADER.ImageBase
        for address, count in ((FILTER, 5), (STREAM, 10)):
            slots = struct.unpack(f"<{count}Q", read_rva(image, address, 8 * count))
            self.put(address, f"{count}Q", *(slot - base for slot in slots))
        for address in PREFIX_RESULTS:
            self.machine.hook_add(UC_HOOK_CODE, self.read_prefix, begin=address, end=address)

    def read_prefix(self, uc, address, size, data):
        string = uc.reg_read(UC_X86_REG_RAX)
        inline, length, capacity = self.get(string, "16s2Q")
        assert length <= capacity == 15
        self.prefixes.append((PREFIX_RESULTS[address], inline[:length].decode("ascii")))

    def scan(self, layout, prefix):
        items = tuple(DataItem(row.name, row.size, None, section=row.section) for row in layout)
        context, state, _, section, objects = self.prepare_rank(items, SECTION_BASE)
        tree, = self.get(context + 0x2D8, "Q")
        entries = []
        for row in layout:
            obj = objects[row.name]
            self.set_names(obj, (row.name,))
            address = SECTION_BASE + row.address
            self.put(obj + 0x30, "Q", address)
            self.put(obj + 0x42, "BxI", row.movable, 8 if row.absolute else 0)
            entries.append((address, obj))
        put_address_tree(self, tree, entries, stride=0x30)
        asm, prefix_text = self.reserve(0x80), self.reserve(0x20)
        self.put(context + 0x3C0, "Q", asm)
        self.put(asm + 0x58, "2Q", prefix_text, len(prefix))
        self.machine.mem_write(prefix_text, prefix.encode("ascii") + b"\0")
        self.machine.mem_write(self.stack_pointer - 0x800, bytes(0x800))
        self.prefixes = []
        found = self.call(SCAN, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, context), (UC_X86_REG_R8, section)),
                          count=50000) & 0xFF
        flags = {name: bool(self.get(obj + 0x42, "B")[0]) for name, obj in objects.items()}
        return found, flags, self.prefixes


def expected_scan(layout, assembler_prefix):
    flags = {row.name: row.movable for row in layout}
    selected = sorted((row for row in layout if row.section in ("selected", "equal")), key=lambda row: row.address)
    comparisons, temporary = [], ""
    for i, row in enumerate(selected):
        successor = selected[i + 1] if i + 1 < len(selected) else None
        if row.name.startswith("PG."):
            previous_match, next_match = False, False
            if i:
                temporary += assembler_prefix
                comparisons.append(("previous", temporary))
                previous_match = selected[i - 1].name.startswith(temporary)
            if successor:
                temporary += assembler_prefix
                comparisons.append(("next", temporary))
                next_match = successor.name.startswith(temporary)
                temporary = ""
            temporary += assembler_prefix
            comparisons.append(("current", temporary))
            if (previous_match or next_match) and row.name.startswith(temporary):
                flags[row.name] = False
        elif successor and successor.address < row.address + row.size < successor.address + successor.size:
            flags[row.name] = flags[successor.name] = False
    found = any(not flags[row.name] or row.absolute for row in selected)
    return int(found), flags, comparisons


def compare(image):
    probe = ReorderDataMovementProbe(image)
    cases, changes, witnesses = 0, 0, []
    for index, prefix, reverse in product(range(len(LAYOUTS)), ("", ".L", "L", "PG.L"), (False, True)):
        layout = LAYOUTS[index][::-1] if reverse else LAYOUTS[index]
        found, flags, comparisons = probe.scan(layout, prefix)
        assert (found, flags, comparisons) == expected_scan(layout, prefix), (index, prefix, found, flags, comparisons)
        cases += 1
        changes += sum(row.movable and not flags[row.name] for row in layout)
        if not reverse and prefix in (".L", "PG.L") and index in (2, 3, 7, 8, 9, 10):
            witnesses.append(dict(layout=index, assembler_prefix=prefix, found_immovable=bool(found),
                                  flags=flags, comparisons=comparisons))
    return dict(cases=cases, cleared_moveable_flags=changes, witnesses=witnesses)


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
