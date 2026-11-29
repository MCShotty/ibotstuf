"""Replay native incoming Count sums and their contribution to block maxima."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RIP, UC_X86_REG_RSI

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files
from .audit_package_graph_counts import GraphCountProbe


INCOMING_COUNT, DECODE = 0x1AB4B5, 0x1AB503
SUM_TABLE = 0x1ECE998
FIXTURE_OBJECTS = 0x5500000
RANGES = {
    "find_exact_incoming_address": (INCOMING_COUNT, DECODE),
    "sum_incoming_counts_and_raise_maximum": (0x1AB700, 0x1AB81D),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0x1AB78F], 1) == SUM_TABLE
    assert code[0x1AB4C5].op_str == "rax, qword ptr [rax + 0x20]"
    assert code[0x1AB713].op_str == "rax, qword ptr [rcx + 0x48]"
    assert code[0x1AB75F].mnemonic == "paddq"
    assert code[0x1AB811].op_str == "qword ptr [rax + 0x1c0], rcx"
    return ranges


class BlockCountProbe(GraphCountProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SUM_TABLE, SUM_TABLE + 7 * 4),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(FIXTURE_OBJECTS, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def incoming_count(self, address, initial, use_profile):
        function, block = FIXTURE_OBJECTS, FIXTURE_OBJECTS + 0x200
        self.put(function + 0x70, "Q", self.output + 0x10 if use_profile else 0)
        self.put(block + 0x1C0, "Q", initial)
        self.put(self.frame + 0x1C0, "Q", function)
        self.put(self.frame + 0x1B8, "Q", block)
        self.frame_registers((UC_X86_REG_RSI, address))
        self.machine.emu_start(INCOMING_COUNT, DECODE, count=20000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == DECODE
        return self.get(block + 0x1C0, "Q")[0]


def compare(probe, incoming, addresses):
    cases = 0
    for address in addresses:
        total = sum(weights[0] for weights in incoming.get(address, {}).values()) & U64_MAX
        for initial in (0, 0x100000000, U64_MAX):
            assert probe.incoming_count(address, initial, True) == max(initial, total)
            assert probe.incoming_count(address, initial, False) == initial
            cases += 2
    return cases


def constructed(probe, base):
    cases = []
    for sources in range(19):
        rows = [(0, 0, 0x10 + index, 0x90, 0x100000001 + index, index) for index in range(sources)]
        if rows:
            rows += [(0, 0, 0x10, 0x90, 1, 0)]
        count, miss = (0x100000007, 0) if sources != 13 else (U64_MAX, 0)
        rows.extend(((0, 0, 0x90, 0xA0, count, miss), (0, 0, 0x8F, 0x9F, 3, 1)))
        branches = b"".join(BRANCH.pack(*row) for row in rows)
        _, incoming, _ = probe.attach(branches, b"", (base,), 0, base, 0x1000)
        n = compare(probe, incoming, (base + 0x8F, base + 0x90, base + 0x91, base + 0xA0))
        maximum = probe.incoming_count(base + 0x90, 0, True)
        next_count, combined = probe.instruction_count(base + 0x90, base + 0xA0, maximum, 2, True)
        assert next_count == count and combined == max(count, maximum)
        cases.append(dict(sources=sources, incoming_maximum=maximum, outgoing=count, combined=combined, cases=n + 2))
    rows = b"".join(BRANCH.pack(0, 0, source, 0x90, count, 0) for source, count in ((0x20, U64_MAX), (0x30, 8)))
    _, incoming, _ = probe.attach(rows, b"", (base,), 0, base, 0x1000)
    assert probe.incoming_count(base + 0x90, 0, True) == 7
    cases.append(dict(sources=2, incoming_maximum=7, cases=1))
    return cases


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = BlockCountProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    base = 0x180000000
    synthetic, witnesses = constructed(probe, base), {}
    cases = sum(row["cases"] for row in synthetic)
    for name, file in sorted(files.items()):
        raw = (members / file["member"]).read_bytes()
        assert raw[4:8] == b"BTF0" and len(raw) == file["size_bytes"]
        root, = struct.unpack_from("<I", raw)
        branch, _ = profile_vectors(raw, root)
        _, incoming, _ = probe.attach(branch[:32 * BRANCH.size], b"", (base,), 0, base, 0x100000000)
        addresses = set(incoming) | {min(incoming) - 1, max(incoming) + 1}
        n = compare(probe, incoming, sorted(addresses))
        witnesses[name] = dict(sha256=hashlib.sha256(raw).hexdigest(), addresses=len(addresses), cases=n)
        cases += n
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, profiles=witnesses, constructed=synthetic,
                comparison=dict(cases=cases, profiles=len(witnesses)),
                fixtures=["native input profiles and decoded-block fields", "native branch tree and Count vectors"])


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
