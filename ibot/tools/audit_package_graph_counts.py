"""Replay branch counts written by the translator's decoded graph building paths."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files
from .audit_package_profile_queries import QUERY, ProfileQueryProbe


INSTRUCTION, NEXT_INSTRUCTION, NO_PROFILE = 0x1AB69B, 0x1AB4A9, 0x1AB4A0
SUCCESSOR, NEXT_GROUP, INCONSISTENT_GROUP = 0x182A4D, 0x182A00, 0x187863
LOOKUP_GROUP = 0x1AF9F0
RANGES = {
    "zero_count_without_profile": (NO_PROFILE, NEXT_INSTRUCTION),
    "attach_instruction_count_and_maximum": (INSTRUCTION, 0x1AB6FB),
    "locate_successor_count_field": (0x182A40, 0x182AC7),
    "lookup_successor_group": (LOOKUP_GROUP, 0x1AFED1),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x1AB6AF, "byte ptr [rdi + 0x88], 2"),
        (0x1AB6C9, hex(QUERY)),
        (0x1AB6CF, "qword ptr [rdi + 0x58], rax"),
        (0x1AB6EF, "qword ptr [rcx + 0x1c0], rax"),
        (0x1AB4A1, "qword ptr [rdi + 0x58], 0"),
        (0x182A73, hex(QUERY)),
        (0x182A8C, hex(LOOKUP_GROUP)),
        (0x182AB3, "qword ptr [rdx + 8], rsi"),
        (0x182A40, "qword ptr [rdx + 0x18], r14"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class GraphCountProbe(ProfileQueryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (INCONSISTENT_GROUP, INCONSISTENT_GROUP + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.skip, begin=INCONSISTENT_GROUP, end=INCONSISTENT_GROUP)

    def frame_registers(self, *values):
        for reg, value in ((UC_X86_REG_RBP, self.frame), (UC_X86_REG_RSP, self.stack), *values):
            self.machine.reg_write(reg, value)

    def instruction_count(self, source, target, initial_max, flags, use_profile):
        instruction, function, block = (self.reserve(size) for size in (0xC0, 0x198, 0x1C8))
        self.put(instruction + 0x48, "3Q", target, source, 53)
        self.put(instruction + 0x88, "B", flags)
        self.put(function + 0x70, "Q", self.output + 0x10 if use_profile else 0)
        self.put(block + 0x1C0, "Q", initial_max)
        self.put(self.frame + 0x1C0, "Q", function)
        self.put(self.frame + 0x1B8, "Q", block)
        self.frame_registers((UC_X86_REG_RDI, instruction))
        self.machine.emu_start(INSTRUCTION, NEXT_INSTRUCTION, count=2000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == NEXT_INSTRUCTION
        assert self.get(instruction + 0x48, "2Q") == (target, source)
        return self.get(instruction + 0x58, "Q")[0], self.get(block + 0x1C0, "Q")[0]

    def successor_group(self, symbol, records):
        table, head, node, buckets = (self.reserve(size) for size in (0x40, 0x30, 0x30, 8 * 16))
        begin = self.reserve(8 * len(records)) if records else 0
        end = begin + 8 * len(records)
        if records:
            self.put(begin, f"{len(records)}Q", *records)
        self.put(node, "6Q", head, head, symbol, begin, end, end)
        self.put(head, "2Q", node, node)
        self.put(table, "f4x7Q", 1.0, head, 1, buckets, buckets + 128, buckets + 128, 7, 8)
        key = 0xCBF29CE484222325
        for byte in symbol.to_bytes(8, "little"):
            key = ((key ^ byte) * 0x100000001B3) & U64_MAX
        for bucket in range(8):
            pointer = node if key & 7 == bucket else head
            self.put(buckets + 16 * bucket, "2Q", pointer, pointer)
        return table

    def successor_count(self, source, target, order):
        symbol, names, identity, origin = (self.reserve(size) for size in (8, 0x10, 0x18, 0x58))
        self.put(symbol, "Q", names)
        self.put(names + 8, "Q", identity)
        self.put(identity + 0x10, "Q", origin)
        self.put(origin + 0x50, "Q", source)
        block, alias, vector = (self.reserve(size) for size in (0x1A0, 0x1A0, 8))
        self.put(block + 0x198, "Q", target)
        self.put(alias + 0x198, "Q", target)
        self.put(vector, "Q", block)
        records = []
        for matches in order:
            slot = self.reserve(0x20)
            self.put(slot + 8, "3Q", block if matches else alias, 67, 53)
            records.append(slot)
        table = self.successor_group(symbol, records)
        self.put(self.frame + 0x2A8, "Q", self.output + 0x10)
        self.frame_registers((UC_X86_REG_RBX, table), (UC_X86_REG_R12, vector), (UC_X86_REG_R13, symbol),
                             (UC_X86_REG_RDI, vector + 8))
        self.machine.emu_start(SUCCESSOR, NEXT_GROUP, count=3000)
        stop = NEXT_GROUP if any(order) else INCONSISTENT_GROUP
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop
        assert all(self.get(slot + 0x10, "Q") == (67,) for slot in records)
        return tuple(self.get(slot + 0x18, "Q")[0] for slot in records)


def compare(probe, source, target, expected):
    controls = ((0, True), (0, False), (2, False), (2, True), (6, True))
    for flags, attached in controls:
        for initial in (0, 0x100000000):
            result = probe.instruction_count(source, target, initial, flags, attached)
            want = (expected, max(initial, expected)) if flags & 2 else (53, initial)
            if not attached:
                want = (0, initial)
            assert result == want
    for order in ((True,), (False, True, True), (False,), ()):
        values = [53] * len(order)
        if any(order):
            values[order.index(True)] = expected
        assert probe.successor_count(source, target, order) == tuple(values)
    return 2 * len(controls), 4


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = GraphCountProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    base = 0x180000000
    rows = b"".join(BRANCH.pack(0, 0, 0x20, target, count, 0)
                    for target, count in ((0x30, 0), (0x40, U64_MAX), (0x50, 0x100000003)))
    probe.attach(rows, b"", (base,), 0, base, 0x80)
    instruction_checks, successor_checks = 0, 0
    for target, count in ((0x30, 0), (0x40, U64_MAX), (0x50, 0x100000003), (0x60, 0)):
        i, s = compare(probe, base + 0x20, base + target, count)
        instruction_checks += i
        successor_checks += s
    witnesses = {}
    for name, file in sorted(files.items()):
        raw = (members / file["member"]).read_bytes()
        assert raw[4:8] == b"BTF0" and len(raw) == file["size_bytes"]
        root, = struct.unpack_from("<I", raw)
        branch, _ = profile_vectors(raw, root)
        outgoing, _, _ = probe.attach(branch[:8 * BRANCH.size], b"", (base,), 0, base, 0x100000000)
        source = next(iter(outgoing))
        target = next(iter(outgoing[source]))
        count, _ = outgoing[source][target]
        i, s = compare(probe, source, target, count)
        instruction_checks += i
        successor_checks += s
        witnesses[name] = dict(sha256=hashlib.sha256(raw).hexdigest(), source=source, target=target, count=count)
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, profiles=witnesses,
                comparison=dict(instruction_checks=instruction_checks, successor_checks=successor_checks),
                fixtures=["decoded instruction and block objects", "prepared successor groups",
                          "outgoing branch profile built by the native record reader"])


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
