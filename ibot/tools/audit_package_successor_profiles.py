"""Verify Count and Miss transferred from native profiles to BOLT successors."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from .audit_intel_dispatch_profile_marks import DispatchMarkProbe, LAST_INSTRUCTION, OFFSET, PSEUDO_METHOD
from .audit_intel_icp_jump_cfg import LOOKUP_EDGE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files
from .audit_package_profile_queries import QUERY, RANGES as QUERY_RANGES


ATTACH, NEXT_BLOCK, MISS = 0x173C90, 0x173B00, 0x17E590
RANGES = {
    "raw_profile_setting_default": (0x6624D, 0x66282),
    "select_raw_profile_edge_builder": (0x173A74, 0x173A91),
    "attach_raw_profile_successors": (ATTACH, 0x173D5A),
    "lookup_successor_storage": LOOKUP_EDGE,
    "query_outgoing_edge_count": QUERY_RANGES["query_outgoing_edge_count"],
    "query_outgoing_edge_miss": (MISS, 0x17E835),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x66265], 1)) == b"Settings::UseRawProfilingDataForLLVM"
    assert code[0x6624D].operands[1].imm == 1
    for site, operands in (
        (0x173A7B, "rax, qword ptr [rax + 0x288]"),
        (0x173A8B, hex(0x173E7C)),
        (0x173C9F, hex(LAST_INSTRUCTION)),
        (0x173CC6, hex(OFFSET)),
        (0x173D06, hex(LOOKUP_EDGE[0])),
        (0x173D1F, hex(QUERY)),
        (0x173D24, "qword ptr [r15], rax"),
        (0x173D38, hex(MISS)),
        (0x173D3D, "qword ptr [r15 + 8], rax"),
        (0x17E828, "rax, qword ptr [rsi + 0x60]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class SuccessorProfileProbe(DispatchMarkProbe):
    builder_table_size = 0x70

    def __init__(self, image):
        super().__init__(image)
        dynamic = tuple(span for role, span in RANGES.items() if role not in (
            "raw_profile_setting_default", "select_raw_profile_edge_builder",
        ))
        map_ranges(self.machine, image, dynamic, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def prepare_graph(self, base, offset, trailing, destinations, initial):
        node, engine, context = (self.reserve(size) for size in (0x500, 0x228, 0x3F0))
        self.put(node + 0x88, "Q", base)
        self.put(node + 0x28 + 0xA0, "Q", context)
        self.put(engine + 0x98, "Q", self.output + 0x10)
        self.put(engine + 0x220, "Q", context)
        table, builder = self.reserve(self.builder_table_size), self.reserve(8)
        self.put(table + 0x68, "Q", PSEUDO_METHOD)
        self.put(builder, "Q", table)
        self.put(context + 0x3E8, "Q", builder)
        block = self.seed_block(node + 0x28, offset, trailing)
        profiles, targets = 0, {}
        if destinations:
            for relative in dict.fromkeys(destinations):
                target = self.reserve(0x90)
                self.put(target + 0x80, "I", relative)
                targets[relative] = target
            pointers = self.reserve(8 * len(destinations))
            profiles = self.reserve(16 * len(destinations))
            self.put(pointers, f"{len(destinations)}Q", *(targets[d] for d in destinations))
            for index, (count, miss) in enumerate(initial):
                self.put(profiles + 16 * index, "2Q", count, miss)
            self.put(block + 0x28, "QI4xQI", pointers, len(destinations), profiles, len(destinations))
        return node, engine, context, table, block, profiles, targets

    def edges(self, base, offset, trailing, destinations, initial):
        node, engine, _, _, block, profiles, _ = self.prepare_graph(base, offset, trailing, destinations, initial)
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        self.put(frame + 0x70, "Q", engine)
        vm = self.machine
        for reg, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_R12, node),
                           (UC_X86_REG_R13, engine + 0x220), (UC_X86_REG_RDI, block)):
            vm.reg_write(reg, value)
        vm.emu_start(ATTACH, NEXT_BLOCK, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == NEXT_BLOCK
        return [self.get(profiles + 16 * index, "2Q") for index in range(len(destinations))]


def compare(probe, outgoing, base, offset, trailing, destinations, initial):
    source = base + (offset or 0)
    expected = list(initial)
    for target in destinations:
        count, miss = outgoing.get(source, {}).get(base + target, (0, 0))
        first = destinations.index(target)
        expected[first] = ((expected[first][0] + count) & U64_MAX, miss)
    actual = probe.edges(base, offset, trailing, destinations, initial)
    assert actual == expected
    return actual


def constructed(probe, base):
    rows = (
        (0x20, 0x40, 7, 2), (0x20, 0x40, 11, U64_MAX), (0x20, 0x50, U64_MAX, U64_MAX),
        (0x21, 0x40, 17, 3), (0, 0x60, 31, 5), (0x20, 0x60, 0, 0),
    )
    data = b"".join(BRANCH.pack(0, 0, *row) for row in rows)
    outgoing, _, _ = probe.attach(data, b"", (base,), 0, base, 0x1000)
    witnesses = []
    for offset, trailing, targets in (
        (0x20, 0x21, (0x40, 0x50, 0x60, 0x80)), (0x20, None, (0x40, 0x40, 0x50)),
        (0x21, None, (0x40, 0x50, 0x60)), (None, 0x20, (0x60, 0x40)),
        (0x22, None, (0x40, 0x50)), (0x20, None, ()),
    ):
        initial = [(11 + index, 53 + index) for index in range(len(targets))]
        actual = compare(probe, outgoing, base, offset, trailing, targets, initial)
        witnesses.append(dict(offset=offset, trailing_pseudo=trailing, destinations=targets, initial=initial, final=actual))
    return witnesses


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = SuccessorProfileProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    base = 0x180000000
    synthetic, witnesses = constructed(probe, base), {}
    cases, updated = len(synthetic), sum(len(row["final"]) for row in synthetic)
    for name, file in sorted(files.items()):
        data = (members / file["member"]).read_bytes()
        assert data[4:8] == b"BTF0" and len(data) == file["size_bytes"]
        root, = struct.unpack_from("<I", data)
        branch, _ = profile_vectors(data, root)
        outgoing, _, _ = probe.attach(branch[:16 * BRANCH.size], b"", (base,), 0, base, 0x100000000)
        entries = []
        for source in list(outgoing)[:4]:
            offset = source - base
            destinations = (*(target - base for target in outgoing[source]), 0xF0000000)
            initial = [(19, 71)] * len(destinations)
            values = compare(probe, outgoing, base, offset, offset + 1, destinations, initial)
            entries.append(dict(source=offset, destinations=destinations, final=values))
            cases += 1
            updated += len(values)
        witnesses[name] = dict(sha256=hashlib.sha256(data).hexdigest(), examples=entries)
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, profiles=witnesses, constructed=synthetic,
                comparison=dict(cases=cases, successor_slots=updated),
                fixtures=["decoded BOLT blocks and existing successor counters", "runtime pseudo classification",
                          "raw Count and Miss trees from the original profile attachment"])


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
