"""Replay Intel's expansion of attached profile ranges into outgoing edge counts."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ..reference.profile_records import BRANCH, RANGE, U64_MAX, profile_vectors
from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files, read_module
from .audit_package_graph_counts import LOOKUP_GROUP, GraphCountProbe
from .audit_package_profile_records import ACCUMULATE
from .audit_package_translation_handoff import DEFAULT_FREQUENCY, TranslationHandoffProbe


BASE = 0x180000000
EXPAND, EXPANDED = 0x1826E1, 0x18297D
FUNCTION_MAP, FIND_FUNCTION, SORT_ADDRESSES = 0x141110, 0x1EF6D0, 0x1204C0
NEXT_RANGE, WRITE_EDGE = 0x186A98, 0x18741F
TEMPORARY_READY = 0x187362
RANGES = {
    "collect_function_starts_and_load_ranges": (EXPAND, EXPANDED),
    "find_endpoints_walk_successors_and_commit_range": (0x186A77, 0x187476),
    "find_function_containing_address": (FIND_FUNCTION, 0x1EF79B),
    "sort_function_starts": (SORT_ADDRESSES, 0x120AA9),
    "lookup_or_insert_function_by_start": (FUNCTION_MAP, 0x141447),
    "release_pending_successor_table_node": (0xEF5E0, 0xEF696),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x1826E1, "rax, qword ptr [rbp + 0xbf8]"),
        (0x18291F, hex(SORT_ADDRESSES)),
        (0x182924, "rax, qword ptr [rbx + 0x30]"),
        (0x182928, "rcx, qword ptr [rbx + 0x38]"),
        (0x186AC6, hex(FIND_FUNCTION)),
        (0x186BC9, hex(FIND_FUNCTION)),
        (0x186CB2, "rsi, rdi"),
        (0x18717A, hex(LOOKUP_GROUP)),
        (0x18718A, "0x18742d"),
        (0x187288, "0x18742d"),
        (0x187299, "r13, qword ptr [rax + 0x50]"),
        (0x1872A4, "r12, qword ptr [rax + 0x198]"),
        (0x187418, "r9, qword ptr [rbp + 0xbf0]"),
        (WRITE_EDGE, hex(ACCUMULATE)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class RangeExpansionProbe(TranslationHandoffProbe, GraphCountProbe):
    stop_site = EXPANDED

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for address, action in ((NEXT_RANGE, self.record_range), (WRITE_EDGE, self.record_edge),
                                (TEMPORARY_READY, self.record_allocation)):
            self.machine.hook_add(UC_HOOK_CODE, action, begin=address, end=address)

    def record_range(self, vm, address, size, data):
        self.visited.append(self.get(vm.reg_read(UC_X86_REG_RAX), "3Q"))

    def record_allocation(self, vm, address, size, data):
        self.temporary_allocations.append(vm.reg_read(UC_X86_REG_R14))

    def record_edge(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.output + 0x10
        assert self.get(vm.reg_read(UC_X86_REG_RSP) + 0x20, "Q") == (U64_MAX,)
        source, target, count = (vm.reg_read(reg) for reg in (UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        self.committed.append((source - BASE, target - BASE, count))

    def make_block(self, start, end, branch):
        block, head, node, origin = (self.reserve(size) for size in (0x1D8, 0x18, 0x18, 0xE8))
        self.put(block, "2Q", head, 1)
        self.put(head, "2Q", node, node)
        self.put(node, "3Q", head, head, origin)
        self.put(origin + 0x50, "Q", BASE + branch)
        self.put(block + 0x198, "2Q", BASE + start, end - start)
        return block

    def put_pointer_vector(self, field, pointers):
        if pointers:
            first = self.reserve(8 * len(pointers))
            last = first + 8 * len(pointers)
            self.put(first, f"{len(pointers)}Q", *pointers)
            self.put(field, "3Q", first, last, last)

    def seed_successor_table(self, table, groups):
        head, buckets = self.reserve(0x30), self.reserve(0x100)
        key = self.stack_pointer + 0x30
        self.put(head, "2Q", head, head)
        self.put(buckets, "32Q", *(head,) * 32)
        self.put(table, "f4x7Q", 1.0, head, 0, buckets, buckets + 0x100, buckets + 0x100, 15, 16)
        for block, pointers in groups:
            self.put(key, "Q", block)
            group = self.call(LOOKUP_GROUP, table, key)
            assert self.get(group, "3Q") == (0, 0, 0)
            self.put_pointer_vector(group, pointers)

    def make_function(self, start, end, layout, successors):
        function, context = self.reserve(0x198), self.reserve(0x118)
        self.put(function, "2Q", BASE + start, end - start)
        self.put(function + 0x80, "Q", context)
        blocks = [self.make_block(*block) for block in layout]
        self.put_pointer_vector(function + 0x40, blocks)
        self.seed_successor_table(context, ((block, [blocks[target] for target in targets])
                                            for block, targets in zip(blocks, successors, strict=True)))
        return function

    def make_functions(self, functions):
        tree, head, key = (self.reserve(size) for size in (16, 0x30, 8))
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(tree, "2Q", head, 0)
        for spec in reversed(functions):
            function = self.make_function(*spec)
            self.put(key, "Q", BASE + spec[0])
            slot = self.call(FUNCTION_MAP, tree, key)
            self.put(slot, "Q", function)
        assert self.get(tree, "2Q") == (head, len(functions))
        return head

    def connect_module(self, module):
        return self.connect((module,), (DEFAULT_FREQUENCY,), module, DEFAULT_FREQUENCY, DEFAULT_FREQUENCY)

    def check(self, module, branches, records, functions, expected):
        outgoing, incoming, intervals = self.attach(branches, records, (BASE,), 0, BASE, 0x100000000)
        head = self.make_functions(functions)
        self.frame = self.connect_module(module)
        self.put(self.frame + 0xC0, "2Q", head, len(functions))
        self.visited, self.committed, self.temporary_allocations = [], [], []
        self.machine.emu_start(EXPAND, self.stop_site, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == self.stop_site
        assert self.visited == intervals and self.committed == expected
        assert all(pointer not in self.allocations for pointer in self.temporary_allocations)
        for source, target, count in expected:
            edges = outgoing.setdefault(BASE + source, {})
            previous, miss = edges.get(BASE + target, (0, U64_MAX))
            edges[BASE + target] = ((previous + count) & U64_MAX, miss)
        assert self.read_tree(self.output + 0x20) == outgoing
        assert self.read_tree(self.output + 0x30) == incoming
        return [outgoing[BASE + source][BASE + target] for source, target in dict.fromkeys(
            (source, target) for source, target, _ in expected
        )]


def constructed(probe):
    blocks = ((0x40, 0x48, 0x46), (0x4C, 0x58, 0x55), (0x58, 0x60, 0x5E), (0x60, 0x68, 0x65))
    functions = ((0x40, 0x68, blocks, ((1,), (2,), (), ())),
                 (0x68, 0x78, ((0x68, 0x78, 0x74),), ((),)), (0x90, 0xA0, (), ()))
    rows = {
        "spans_two_cfg_edges_across_an_address_gap": (0x40, 0x58, 7),
        "zero_count": (0x41, 0x58, 0),
        "all_ones_count": (0x4C, 0x5F, U64_MAX),
        "same_block": (0x40, 0x47, 10),
        "backward_in_function": (0x57, 0x40, 11),
        "start_in_block_gap": (0x48, 0x58, 12),
        "end_in_block_gap": (0x40, 0x48, 13),
        "start_before_first_function": (0x3F, 0x58, 14),
        "end_at_next_function_start": (0x40, 0x68, 15),
        "end_at_function_exclusive_bound": (0x68, 0x78, 16),
        "no_blocks": (0x90, 0x97, 17),
        "multi_edge_path_with_last_missing": (0x40, 0x63, 18),
        "immediately_missing_edge": (0x5F, 0x60, 19),
    }
    expected = [(source, target, rows[case][2]) for case, links in (
        ("spans_two_cfg_edges_across_an_address_gap", ((0x46, 0x4C), (0x55, 0x58))),
        ("zero_count", ((0x46, 0x4C), (0x55, 0x58))),
        ("all_ones_count", ((0x55, 0x58),)),
    ) for source, target in links]
    branches = BRANCH.pack(0, 0, 0x46, 0x4C, U64_MAX - 3, 23)
    records = b"".join(RANGE.pack(0, 0, *row) for row in rows.values())
    result = probe.check("control.exe", branches, records, functions, expected)
    assert result == [(3, 23), (6, U64_MAX)]
    assert probe.check("control.exe", branches, b"", functions, []) == []
    return dict(ranges=rows, writes=expected, count_miss=result)


def shipped(probe, module, row):
    _, _, start, end, count = row
    blocks = ((start - 2, start + 2, start + 1), (start + 2, end - 1, end - 3), (end - 1, end + 2, end + 1))
    branches = BRANCH.pack(0, 0, start + 1, start + 2, U64_MAX - 4, 7)
    record = RANGE.pack(*row)
    expected = [(start + 1, start + 2, count), (end - 3, end - 1, count)]
    complete = ((start - 2, end + 2, blocks, ((1,), (2,), ())),)
    late_gap = ((start - 2, end + 2, blocks, ((1,), (0,), ())),)
    long_groups = ((start - 2, end + 2, blocks, ((0,) * 8 + (1,), (2,) + (0,) * 8, ())),)
    observation = probe.check(module, branches, record, complete, expected)
    assert observation == [((count + U64_MAX - 4) & U64_MAX, 7), (count, U64_MAX)]
    assert probe.check(module, branches, record, long_groups, expected) == observation
    assert probe.check(module, branches, record, late_gap, []) == []
    return dict(range=row, writes=expected, count_miss=observation)


def profile_rows(tables, members):
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    for name, file in sorted(files.items()):
        data = (members / file["member"]).read_bytes()
        assert data[4:8] == b"BTF0" and len(data) == file["size_bytes"]
        root, = struct.unpack_from("<I", data)
        modules = _target(data, _fields(data, root, (4, 4))[1])
        module, = (read_module(data, _target(data, slot)) for slot in _vector(data, modules))
        _, records = profile_vectors(data, root)
        row = next(row for row in RANGE.iter_unpack(records[:64 * RANGE.size])
                   if row[0] == row[1] == 0 and 0x20 <= row[2] <= row[3] - 6 and row[3] < 0xFFFFF000)
        yield name, hashlib.sha256(data).hexdigest(), module["file_name"], row


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = RangeExpansionProbe(image)
    controls = constructed(probe)
    samples = {name: dict(sha256=sha256, module=module, **shipped(probe, module, row))
               for name, sha256, module, row in profile_rows(tables, members)}
    assert len(samples) == 32
    return dict(dll_sha256=digest, ranges=ranges, controls=controls, profiles=samples,
                comparison=dict(native_runs=3 * len(samples) + 2, range_rows=3 * len(samples) + len(controls["ranges"]),
                                edge_writes=4 * len(samples) + len(controls["writes"])),
                fixtures=["decoded function and block extents, branch origins and successor vectors",
                          "branch records that seed existing Count and Miss", "runtime allocation and memory copying"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("tables", type=Path)
    cli.add_argument("--members", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")


if __name__ == "__main__":
    main()
