"""Run Intel's count-based ranking on the original section and data containers."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_counts import ReorderDataCountProbe
from .audit_intel_x86_shortening import map_ranges


RANK, DATA_RANGE, ADD_COUNT, SECTION_FILTER = 0x38A4C0, 0x389080, 0x38DCB0, 0x1B6ED90
SECTION_BASE, SECTION_SIZE = 0x400000, 0x10000
RANGES = {
    "enumerate_rank_and_split_at_first_zero_count": (RANK, 0x38A63D),
    "enumerate_atomic_data_and_load_counts": (0x389600, 0x389A82),
    "find_section_data_range": (DATA_RANGE, 0x389294),
    "compare_binary_sections": (0x2EF8A0, 0x2EF937),
    "order_access_density_size_and_address": (0x38E3F0, 0x38E78B),
    "initialize_ranking_mode": (0x214C9E, 0x214E28),
    "dispatch_count_and_function_strategies": (0x38C833, 0x38C840),
}
SUPPORT = (
    (0x3894C0, 0x3895FC), (0x290D80, 0x290DE6), (0x38DB20, 0x38DCA9),
    (0x38DF60, 0x38E15D), (0x28D1D0, 0x28D210), (0x38F970, 0x390AAD),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert instructions[0x214C9E].op_str == "ebx, ebx"
    assert instructions[0x214E22].op_str.endswith(", bl")
    assert rip_target(instructions[0x214E22], 0) == rip_target(instructions[0x38C833], 0) == 0x220ACE0
    assert image.get_string_at_rva(rip_target(instructions[0x214DF7], 1)) == b"reorder-data-algo"
    for site, mnemonic, operands in (
        (0x389924, "mov", "qword ptr [rbx + 0x38], 8"),
        (0x38A523, "cmp", "qword ptr [r8 + rax*8 + 8], 0"),
        (0x38E41F, "cmp", "rax, 0x200"), (0x38E628, "comisd", "xmm2, xmm0"),
        (0x38E63A, "cmp", "rdx, r8"), (0x38E649, "cmp", "qword ptr [rbx + 0x30], rax"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, option=dict(name="reorder-data-algo", default="count", value=0),
                fixtures=["binary section descriptors and address-ordered object tree",
                          "BinaryData parent pointers and object and jump table virtual methods",
                          "access count entries inserted through the original pointer map",
                          "runtime allocation and byte movement"])


@dataclass(frozen=True)
class DataItem:
    name: str
    size: int
    count: int | None
    parent: str | None = None
    jump_table: bool = False
    section: str = "selected"


ITEMS = (
    DataItem("large", 96, 192), DataItem("small_a", 2, 6), DataItem("medium", 4, 12),
    DataItem("small_b", 2, 6), DataItem("tiny", 1, 3), DataItem("missing", 60, None),
    DataItem("cold", 0, 0), DataItem("zero_size", 0, 9), DataItem("wide", 0x8000000000000000, 0x8000000000000000),
    DataItem("child", 8, 777, parent="large"), DataItem("jump", 8, 88, parent="large", jump_table=True),
    DataItem("nested_jump", 1, 128, parent="child", jump_table=True),
    DataItem("equivalent_section", 5, 25, section="equal"),
    DataItem("same_name_different_flags", 1, 999, section="flags"),
    DataItem("different_name", 1, 554, section="other"),
)


class ReorderDataRankProbe(ReorderDataCountProbe):
    def __init__(self, image):
        super().__init__(image)
        native = tuple(span for name, span in RANGES.items() if name not in (
            "initialize_ranking_mode", "dispatch_count_and_function_strategies",
        ))
        map_ranges(self.machine, image, (*native, *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SECTION_FILTER, SECTION_FILTER + 40),), UC_PROT_READ, reuse_pages=True)
        image_base = image.OPTIONAL_HEADER.ImageBase
        slots = struct.unpack("<5Q", read_rva(image, SECTION_FILTER, 40))
        self.put(SECTION_FILTER, "5Q", *(slot - image_base for slot in slots))

    def make_sections(self, where):
        sections = {name: self.reserve(0x150) for name in ("selected", "equal", "flags", "other")}
        for label, section in sections.items():
            name = b".rdata" if label != "other" else b".data"
            self.machine.mem_write(section + 8, name + b"\0")
            self.put(section + 0x18, "2Q", len(name), 15)
            self.put(section + 0x48, "2Q", where, SECTION_SIZE)
            self.put(section + 0x68, "I", 1 if label == "flags" else 0)
        return sections

    def seed_objects(self, fixtures, sections, where):
        plain, jump = self.data_vtables()
        objects = {item.name: self.reserve(0x60) for item in fixtures}
        entries = []
        for i, item in enumerate(fixtures):
            obj = objects[item.name]
            address = where + i * 0x100
            self.put(obj, "2Q", jump if item.jump_table else plain, objects.get(item.parent, 0))
            self.put(obj + 0x28, "3Q", sections[item.section], address, item.size)
            entries.append((address, obj))
        return objects, entries

    def insert_count(self, table, key, value, key_storage, insertion):
        self.put(key_storage, "Q", key)
        at = self.call(ADD_COUNT, ((UC_X86_REG_RCX, table), (UC_X86_REG_RDX, insertion),
                                   (UC_X86_REG_R8, key_storage)), count=2000)
        assert at == insertion and self.get(at + 8, "B") == (1,)
        node, = self.get(at, "Q")
        self.put(node + 0x18, "Q", value)

    def prepare_rank(self, fixtures, where):
        self.heap_cursor, self.allocations = self.heap_base, {}
        sections = self.make_sections(where)
        context, state, result, insertion, key = (self.reserve(size) for size in (0x440, 0x60, 0x20, 0x10, 8))
        self.seed_pointer_table(state + 0x10, bucket_count=64)
        objects, entries = self.seed_objects(fixtures, sections, where)
        tree = self.reserve(0x30 * (len(entries) + 1))
        put_address_tree(self, tree, entries, stride=0x30)
        self.put(context + 0x2D8, "2Q", tree, len(entries))
        for item in fixtures:
            if item.count is not None:
                self.insert_count(state + 0x10, objects[item.name], item.count, key, insertion)
        return context, state, result, sections["selected"], objects

    def build_rank(self, fixtures, where):
        context, state, result, section, objects = self.prepare_rank(fixtures, where)
        self.rank_by_count(context, state, result, section)
        return self.read_rank(result, objects)

    def rank_by_count(self, context, state, result, section):
        self.put(self.stack_pointer + 0x10, "Q", 0)
        at = self.call(RANK, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, result),
                              (UC_X86_REG_R8, context), (UC_X86_REG_R9, section)), count=650_000)
        assert at == result

    def read_rank(self, result, objects):
        start, end, capacity, split = self.get(result, "3QI")
        assert start <= end <= capacity and (end - start) % 16 == 0 and start + 16 * split <= end
        indices = {pointer: name for name, pointer in objects.items()}
        rows = []
        for address in range(start, end, 16):
            pointer, count = self.get(address, "2Q")
            size, = self.get(pointer + 0x38, "Q")
            rows.append((indices[pointer], count, size))
        return split, rows, {name: self.get(pointer + 0x38, "Q")[0] for name, pointer in objects.items()}


def expected_rank(fixtures):
    objects = {item.name: item for item in fixtures}
    rows, sizes = [], {item.name: item.size for item in fixtures}
    for i, item in enumerate(fixtures):
        parent = objects.get(item.parent)
        atomic = parent is None or (item.jump_table and parent.parent is None and not parent.jump_table)
        if not atomic or item.section not in ("selected", "equal"):
            continue
        count = item.count or 0
        size = item.size if count else 8
        sizes[item.name] = size
        density = float(count) / float(size) if size else float("inf")
        rows.append(((-density, size, i), (item.name, count, size)))
    rows = [row for _, row in sorted(rows)]
    return sum(count != 0 for _, count, _ in rows), rows, sizes


def compare(image):
    probe = ReorderDataRankProbe(image)
    extended = tuple(DataItem(f"extra_{i}", (i % 7) + 1, (i * 57) % 83) for i in range(49))
    fixtures = ((), ITEMS[:1], ITEMS[:8], ITEMS, *(ITEMS + extended[:i] for i in (19, 20, 21, 22, 49)))
    cases, rows, introsorts, witnesses = 0, 0, 0, []
    for items, variant, where in product(fixtures, range(4), (SECTION_BASE, SECTION_BASE + (1 << 34))):
        if variant == 1:
            items = items[::-1]
        elif variant == 2:
            items = items[1::2] + items[::2]
        elif variant == 3:
            items = items[3:] + items[:3]
        actual = probe.build_rank(items, where)
        assert actual == expected_rank(items), (len(items), variant, where, actual)
        split, order, _ = actual
        cases += 1
        rows += len(order)
        introsorts += len(order) > 32
        if variant == 0 and where == SECTION_BASE and len(items) in (len(ITEMS), len(fixtures[-1])):
            witnesses.append(dict(inputs=len(items), split=split, order=order))
    return dict(cases=cases, rows=rows, orders_over_32_rows=introsorts, witnesses=witnesses)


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
