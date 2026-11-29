"""Verify native function discovery and edge-count queries on attached profiles."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RBP,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files
from .audit_package_profile_records import RecordAttachmentProbe


QUERY = 0x17E010
DISCOVER, DECODE, SKIP = 0x181BB0, 0x181C3A, 0x181A05
COLLECT, INSERT = 0x181DB0, 0x16D7B0
RANGES = {
    "query_outgoing_edge_count": (QUERY, 0x17E2B5),
    "require_incoming_address_in_candidate": (DISCOVER, DECODE),
    "collect_incoming_addresses": (COLLECT, 0x181EC4),
    "insert_incoming_address": (INSERT, 0x16D8D8),
    "rebalance_incoming_address_tree": (0x16F160, 0x16F372),
    "look_up_count_for_successor": (0x182A4D, 0x182A78),
    "store_successor_count": (0x182A40, 0x182A44),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert code[0x182A73].op_str == hex(QUERY)
    assert code[0x182A40].op_str == "qword ptr [rdx + 0x18], r14"
    assert code[0x181DEB].op_str == hex(INSERT)
    assert code[0x181DB0].op_str == "rax, qword ptr [rdi + 0x20]"
    assert code[0x17E2A8].op_str == "rax, qword ptr [rsi + 0x48]"
    assert code[0x17E2AC].op_str == "rax, qword ptr [rax + rcx*8]"
    return ranges


class ProfileQueryProbe(RecordAttachmentProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (SKIP, SKIP + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        for site, callback in ((SKIP, self.skip), (INSERT, self.insert)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.stack = self.stack_pointer & -16
        self.frame = self.stack + 0x80

    def skip(self, vm, address, size, data):
        vm.emu_stop()

    def insert(self, vm, address, size, data):
        self.insertions += 1

    def reset_discovery(self):
        head = self.reserve(0x28)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(self.frame + 0x1B0, "2Q", head, 0)
        self.result = self.reserve(16)
        self.insertions = 0

    def discovered_addresses(self, field=0x1B0):
        head, count = self.get(self.frame + field, "2Q")
        root, = self.get(head + 8, "Q")
        frontier, seen = [root], set()
        while frontier:
            node = frontier.pop()
            if node != head:
                left, _, right = self.get(node, "3Q")
                address, = self.get(node + 0x20, "Q")
                assert address not in seen and len(seen) < count
                seen.add(address)
                frontier.extend((left, right))
        assert len(seen) == count
        return seen

    def discover(self, start, end, use_profile=True):
        self.put(self.frame + 0x2A8, "Q", self.output + 0x10 if use_profile else 0)
        self.put(self.frame + 0xB50, "Q", start)
        vm = self.machine
        for register, value in ((UC_X86_REG_RSP, self.stack), (UC_X86_REG_RBP, self.frame),
                                (UC_X86_REG_R15, start), (UC_X86_REG_R12, end), (UC_X86_REG_R13, self.result)):
            vm.reg_write(register, value)
        vm.emu_start(DISCOVER, DECODE, count=50000)
        edge = vm.reg_read(UC_X86_REG_RIP)
        assert edge in (DECODE, SKIP)
        return edge == DECODE

    def edge_count(self, source, destination):
        head, = self.get(self.output + 0x20, "Q")
        self.machine.reg_write(UC_X86_REG_R8, destination)
        return self.call(QUERY, head, source)


def compare(probe, outgoing, incoming, candidate_ranges):
    probe.reset_discovery()
    assert probe.discover(0, 0, use_profile=False)
    assert probe.insertions == 0 and not probe.discovered_addresses()
    for start, end in candidate_ranges:
        expected = any(start <= target <= end for target in incoming)
        assert probe.discover(start, end) == expected
        assert probe.discovered_addresses() == set(incoming)
    assert probe.insertions == len(incoming)
    queries = {(source, destination) for source in outgoing for destination in outgoing[source]}
    for source, destination in tuple(queries):
        queries.update(((source + 1, destination), (source, destination + 1), (source, 0)))
    queries.add((0, 0))
    for source, destination in sorted(queries):
        expected = outgoing.get(source, {}).get(destination, (0, 0))[0]
        assert probe.edge_count(source, destination) == expected
    return dict(candidate_checks=len(candidate_ranges) + 1, edge_queries=len(queries),
                indexed_destinations=len(incoming))


def constructed(probe):
    base = 0x180000000
    data = b"".join(BRANCH.pack(0, 0, source, target, count, miss) for source, target, count, miss in (
        (0x10, 0x40, 0, 0), (0x20, 0x50, U64_MAX, 3), (0x20, 0x51, 12, 2),
        (0x20, 0x52, 19, 2), (0x20, 0x52, 2, 1),
    ))
    checks = ((base + 0x40, base + 0x40), (base + 0x41, base + 0x4F), (base + 0x10, base + 0x20))
    outgoing, incoming, _ = probe.attach(data, b"", (base,), 0, base + 0x81, 8)
    no_profile_rows = compare(probe, outgoing, incoming, checks)
    outgoing, incoming, _ = probe.attach(data, b"", (base,), 0, base, 0x80)
    assert probe.edge_count(base + 0x10, base + 0x40) == 0
    assert probe.edge_count(base + 0x20, base + 0x50) == U64_MAX
    return {"empty": no_profile_rows, "zero_and_unknown": compare(probe, outgoing, incoming, checks)}


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = ProfileQueryProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    synthetic, witnesses = constructed(probe), {}
    base = 0x180000000
    for name, file in sorted(files.items()):
        raw = (members / file["member"]).read_bytes()
        assert raw[4:8] == b"BTF0" and len(raw) == file["size_bytes"]
        root, = struct.unpack_from("<I", raw)
        branches, _ = profile_vectors(raw, root)
        outgoing, incoming, _ = probe.attach(branches[:32 * BRANCH.size], b"", (base,), 0, base, 0x100000000)
        ordered = sorted(incoming)
        low, middle, high = ordered[0], ordered[len(ordered) // 2], ordered[-1]
        cases = ((low, low), (high, high), (low - 1, low - 1), (low - 1, low),
                 (high + 1, high + 1), (middle + 1, middle + 2), (low, high), (0, U64_MAX))
        witnesses[name] = {"sha256": hashlib.sha256(raw).hexdigest(), **compare(probe, outgoing, incoming, cases)}
    assert len(witnesses) == 32
    results = [*synthetic.values(), *witnesses.values()]
    totals = {key: sum(row[key] for row in results) for key in ("candidate_checks", "edge_queries", "indexed_destinations")}
    return dict(dll_sha256=digest, ranges=ranges, constructed=synthetic, profiles=witnesses, comparison=totals,
                fixtures=["candidate address bounds", "attached native branch profile trees",
                          "runtime allocation and byte movement"])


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
