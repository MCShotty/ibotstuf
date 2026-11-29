"""Replay Intel's branch and range record readers on shipped and constructed profiles."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_XMM6

from ..reference.profile_records import BRANCH, RANGE, U64_MAX, attach_section, profile_vectors
from .audit_intel_application_presets import ApplicationPresetProbe, HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import PROFILE, installed_files
from .audit_package_trace_response import map_buffer


READ_RECORDS, NEXT_SECTION = 0xA301A, 0xA2FD0
ACCUMULATE, LOOKUP_ROW = 0x17D520, 0x17D7F0
RANGES = {
    "attach_section_branches": (READ_RECORDS, 0xA3320),
    "attach_section_ranges": (0xA3320, 0xA35F1),
    "accumulate_outgoing_edge": (ACCUMULATE, 0x17D724),
    "find_or_insert_edge_row": (LOOKUP_ROW, 0x17DBA7),
    "replace_empty_edge_vectors": (0x17DD60, 0x17DEE9),
    "destroy_temporary_edge_vectors": (0xA0690, 0xA07E9),
    "append_edge_address_or_count": (0xA0CC0, 0xA0E7B),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0xA30BF, "edx, dword ptr [rsi + rdx*8]"),
        (0xA30D2, "r8d, dword ptr [rcx + 4]"),
        (0xA3109, "rbx, qword ptr [rcx + 8]"),
        (0xA3114, "rdi, qword ptr [rcx + 0x10]"),
        (0xA3146, "r14, qword ptr [rcx + 0x18]"),
        (0xA314A, "r13, qword ptr [rcx + 0x20]"),
        (0xA3164, hex(ACCUMULATE)),
        (0xA3385, "r14, 0x20"),
        (0xA339B, "ecx, dword ptr [r14 + 4]"),
        (0xA33AF, "edx, dword ptr [r14]"),
        (0xA3424, "rdx, qword ptr [r14 + 0x18]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def reader_fixture(branches, ranges):
    """Build a profile root containing the native record vectors for one attached section."""
    data = bytearray(48 + len(branches) + 8 + len(ranges))
    root, branch_offset, range_offset = 24, 44, 52 + len(branches)
    struct.pack_into("<I4s4x6H", data, 0, root, b"BTF0", 12, 20, 4, 0, 12, 16)
    struct.pack_into("<5I", data, root, 12, 1, 0, branch_offset - root - 12, range_offset - root - 16)
    for offset, rows, size in ((branch_offset, branches, BRANCH.size), (range_offset, ranges, RANGE.size)):
        assert len(rows) % size == 0
        struct.pack_into("<I", data, offset, len(rows) // size)
        data[offset + 4:offset + 4 + len(rows)] = rows
    return data, root


class RecordAttachmentProbe(ApplicationPresetProbe):
    def __init__(self, image):
        super().__init__(image, ())
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def read_tree(self, obj):
        head, count = self.get(obj, "2Q")
        root, = self.get(head + 8, "Q")
        nodes = [root]
        records = {}
        while nodes:
            node = nodes.pop()
            if node == head:
                continue
            left, _, right = self.get(node, "3Q")
            address, = self.get(node + 0x20, "Q")
            n, = self.get(node + 0x78, "Q")
            assert address not in records and n > 0 and len(records) < count
            vectors = []
            for displacement in (0x30, 0x48, 0x60):
                begin, end, limit = self.get(node + displacement, "3Q")
                assert end == begin + 8 * n and end <= limit
                vectors.append(self.get(begin, f"{n}Q"))
            records[address] = {dest: (cnt, miss) for dest, cnt, miss in zip(*vectors, strict=True)}
            nodes.extend((right, left))
        assert len(records) == count
        return records

    def attach(self, branches, ranges, module_bases, selected, start, length):
        self.heap, self.allocations = HEAP, {}
        profile, root = reader_fixture(branches, ranges)
        page_size = map_buffer(self.machine, bytes(profile))
        for offset, expected in zip(profile_vectors(profile, root), (branches, ranges), strict=True):
            assert offset == expected
        bases, loader, section, output = (self.reserve(size) for size in (len(module_bases) * 8, 0x40, 0x38, 0x58))
        self.output = output
        self.put(bases, f"{len(module_bases)}Q", *module_bases)
        self.put(loader + 8, "4Q", bases, bases + len(module_bases) * 8, bases + len(module_bases) * 8, 0)
        self.put(loader + 0x28, "Q", PROFILE + root)
        self.put(section + 0x20, "2Q", start, length)
        for offset in (0x20, 0x30):
            head = self.reserve(0x80)
            self.put(head, "3QH", head, head, head, 0x101)
            self.put(output + offset, "2Q", head, 0)
        vm = self.machine
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        for displacement, value in (
            (0x880, loader), (0x878, loader + 8), (0x888, section), (0x898, len(module_bases)),
            (0x788, output + 0x10), (0x7C0, output + 0x30), (0x8A0, output),
        ):
            self.put(frame + displacement, "Q", value)
        self.put(frame + 0x85C, "I", selected)
        vm.reg_write(UC_X86_REG_RSP, stack)
        vm.reg_write(UC_X86_REG_RBP, frame)
        vm.reg_write(UC_X86_REG_XMM6, 0)
        try:
            vm.emu_start(READ_RECORDS, NEXT_SECTION, count=200_000)
            assert vm.reg_read(UC_X86_REG_RIP) == NEXT_SECTION
            outgoing, incoming = (self.read_tree(output + offset) for offset in (0x20, 0x30))
            first, last, limit = self.get(output + 0x40, "3Q")
            assert first <= last <= limit and (last - first) % 24 == 0
            intervals = list(struct.iter_unpack("<3Q", vm.mem_read(first, last - first))) if first != last else []
            return outgoing, incoming, intervals
        finally:
            vm.mem_unmap(PROFILE, page_size)


def compare(probe, branches, ranges, bases, selected, start, length):
    modeled = attach_section(BRANCH.iter_unpack(branches), RANGE.iter_unpack(ranges), bases, selected, start, length)
    actual = probe.attach(branches, ranges, bases, selected, start, length)
    assert actual == modeled
    assert all(tuple(actual_map[key]) == tuple(model_map[key])
               for actual_map, model_map in zip(actual[:2], modeled[:2], strict=True) for key in actual_map)
    return dict(branch_rows=len(branches) // BRANCH.size, range_rows=len(ranges) // RANGE.size,
                outgoing_edges=sum(map(len, actual[0].values())), incoming_edges=sum(map(len, actual[1].values())),
                attached_ranges=len(actual[2]))


def synthetic(probe):
    bases = (0x140000000, 0x280000000, 0)
    branch_rows = [
        (0, 1, 0x20, 0x30, 3, U64_MAX), (0, 1, 0x20, 0x30, 11, 2), (0, 1, 0x20, 0x30, 19, U64_MAX),
        (1, 0, 0x37, 0x51, U64_MAX, 8), (1, 0, 0x37, 0x51, 3, 9),
        (1, 1, 0x3F, 0x40, 0x100000008, 7), (1, 1, 0x40, 0x42, 48, 5),
        (1, 2, 0x20, 0x60, 302, 1), (0, 2, 0x20, 0x60, 28, 1), (1, 3, 0x10, 0x40, 500, 1),
        (3, 1, 0x10, 0x3F, 100, 1), (0, 1, 0x20, 0x32, 9, 7), (2, 1, 0x10, 0x23, 23, 4),
        (2, 1, 0x17, 0x23, 13, 2), (1, 0, 0x38, 0x68, 37, 1), (1, 0, 0x38, 0x69, 41, 1),
    ]
    branches = b"".join(BRANCH.pack(*row) for row in branch_rows)
    ranges = b"".join(RANGE.pack(*row[:5]) for row in branch_rows)
    cases = []
    for selected, lane, size in ((1, 0x20, 0x20), (1, 0x40, 2), (0, 0x20, 0x10), (2, 0x10, 0x30), (1, 0x80, 1)):
        start = bases[selected] + lane
        cases.append(dict(module=selected, start=start, size=size,
                          **compare(probe, branches, ranges, bases, selected, start, size)))
    result = probe.attach(branches, ranges, bases, 1, bases[1] + 0x20, 0x20)
    source, target = bases[0] + 0x20, bases[1] + 0x30
    assert result[0][source][target] == (33, 2) and result[1][target][source] == (33, 0)
    return cases, {"outgoing": result[0][source][target], "incoming": result[1][target][source]}


def audit(dll, tables, members):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = RecordAttachmentProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    synthetic_cases, unknown_miss = synthetic(probe)
    samples, bases = {}, (0x180000000,)
    for name, file in sorted(files.items()):
        profile = (members / file["member"]).read_bytes()
        assert profile[4:8] == b"BTF0" and len(profile) == file["size_bytes"]
        root, = struct.unpack_from("<I", profile)
        branch, interval = profile_vectors(profile, root)
        branch = branch[:BRANCH.size * 64]
        interval = interval[:RANGE.size * 64]
        cases = [compare(probe, branch, interval, bases, 0, bases[0] + offset, size)
                 for offset, size in ((0, 0x100000000), (0x100000, 0x400000))]
        samples[name] = dict(sha256=hashlib.sha256(profile).hexdigest(), cases=cases)
    assert len(samples) == 32
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, synthetic_cases=synthetic_cases, unknown_miss=unknown_miss,
                profiles=samples,
                comparison=dict(profiles=len(samples), native_cases=2 * len(samples) + len(synthetic_cases),
                                sampled_rows=128 * len(samples)),
                fixtures=["resolved module bases and selected image section extent", "32- and 40-byte record prefixes",
                          "empty outgoing and incoming tree sentinels", "runtime byte copying and allocation"])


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
