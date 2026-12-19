"""Attach native raw branch profiles to the CFGs produced by the original builder."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.profile_records import BRANCH, U64_MAX, attach_section
from .audit_intel_application_presets import HEAP as PROFILE_HEAP
from .audit_intel_dispatch_profile_marks import RANGES as MARK_RANGES
from .audit_intel_icp_jump_validation import BC, ENTRY_SP
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_raw_branch_pairs import ATTACH_FUNCTIONS, NON_RAW
from .audit_intel_secondary_entry_cfg import CASES, EntryCFGProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges
from .audit_package_entry_profile_counts import ENTRY, NEXT_FUNCTION, REMAINDER_TABLE, RANGES as ENTRY_RANGES
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_successor_profiles import RANGES as PROFILE_RANGES


MODULE_BASES = (0x140000000, 0x180000000)
POST_RAW = 0x1751E1
RANGES = {
    "raw_profile_function_and_block_traversal": (ATTACH_FUNCTIONS, NON_RAW),
    "call_count_worker_after_raw_edges": (POST_RAW, 0x1751EE),
    "read_original_instruction_offset": MARK_RANGES["read_original_instruction_offset"],
    **{name: PROFILE_RANGES[name] for name in (
        "lookup_successor_storage", "query_outgoing_edge_count", "query_outgoing_edge_miss",
    )},
    **ENTRY_RANGES,
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x173A8B, hex(NON_RAW)), (0x173ADE, hex(POST_RAW)), (0x173B60, "qword ptr [rax + 0x20]"),
        (0x173D06, "0x2c4300"), (0x173D1F, "0x17e010"), (0x173D24, "qword ptr [r15], rax"),
        (0x173D38, "0x17e590"), (0x173D3D, "qword ptr [r15 + 8], rax"), (0x1751E9, "0x1705e0"),
        (0x171CFF, "qword ptr [rax + 0x98], r9"), (0x171D0D, "qword ptr [rax + 0x1d0], r10"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def profile_records(disassembly, body, start, interior, variant, *, primary_count=23):
    rva = start - MODULE_BASES[0]
    rows = []
    if variant in ("entries_and_edges", "unknown_misses"):
        rows.append((1, 0, 0x1000, rva, primary_count, 0))
    if variant in ("secondary_only", "entries_and_edges", "unknown_misses"):
        rows.append((1, 0, 0x2000, rva + interior, 41, 1))
    if variant in ("edges_only", "entries_and_edges", "unknown_misses"):
        for inst in disassembly.disasm(body, start):
            if inst.group(capstone.CS_GRP_JUMP):
                source, target = inst.address - MODULE_BASES[0], inst.operands[0].imm - MODULE_BASES[0]
                for count, miss in ((5, 1), (12, 2)):
                    rows.append((0, 0, source, target, count, U64_MAX if variant == "unknown_misses" else miss))
    return rows


class CFGProfileProbe(EntryCFGProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (REMAINDER_TABLE,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(PROFILE_HEAP, 0x20000, UC_PROT_READ)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.reader = RecordAttachmentProbe(image)

    def prepare_attachment(self, start, size, records):
        branches = b"".join(BRANCH.pack(*row) for row in records)
        bounds = (MODULE_BASES, 0, start, size)
        outgoing, incoming, intervals = self.reader.attach(branches, b"", *bounds)
        assert (outgoing, incoming, intervals) == attach_section(records, (), *bounds)
        # Preserve the native trees, their vectors and every internal pointer at the reader's original addresses.
        length = self.reader.heap - PROFILE_HEAP
        self.machine.mem_write(PROFILE_HEAP, bytes(self.reader.machine.mem_read(PROFILE_HEAP, length)))
        engine, options, raw_setting = (self.reserve(size) for size in (0x298, 0x360, 0x38))
        self.put(engine + 0x98, "Q", self.reader.output + 0x10)
        self.put(engine + 0x220, "Q", BC)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x288, "Q", raw_setting)
        self.put(raw_setting + 0x30, "I", 1)
        return engine, outgoing, incoming

    def check_raw_edges(self, owner, start, partition, graph, outgoing):
        blocks = self.vector(owner + 0x3E0)
        actual = []
        for block, source, record in zip(blocks, partition, graph, strict=True):
            tails = outgoing.get(start + source["offsets"][-1], {})
            destinations = record["successors"]
            pair, n = self.get(block + 0x38, "QI")
            assert n == len(destinations)
            expected = [(0, 0)] * n
            for target in destinations:
                count, miss = tails.get(start + target, (0, 0))
                first = destinations.index(target)
                expected[first] = ((expected[first][0] + count) & U64_MAX, miss)
            observed = [self.get(pair + i * 16, "2Q") for i in range(n)]
            assert observed == expected, (start, destinations, tails, observed, expected)
            actual.append(observed)
        return actual

    def attach(self, owner, start, body, partition, graph, records):
        engine, outgoing, incoming = self.prepare_attachment(start, len(body), records)
        self.machine.reg_write(x86.UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(x86.UC_X86_REG_RCX, engine)
        self.machine.emu_start(ATTACH_FUNCTIONS, POST_RAW, count=80_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == POST_RAW
        actual = self.check_raw_edges(owner, start, partition, graph, outgoing)
        blocks = self.vector(owner + 0x3E0)
        # The native raw-edge traversal hands control to the count worker. Enter its per-function loop here.
        stack = ENTRY_SP - 0x408
        frame = stack + 0x80
        self.put(frame + 0xB8, "Q", engine)
        self.put(owner + 0x1A8, "Q", U64_MAX)
        assert self.get(blocks[0] + 0x98, "Q") == (U64_MAX,)
        for reg, value in ((x86.UC_X86_REG_RSP, stack), (x86.UC_X86_REG_RBP, frame), (x86.UC_X86_REG_RCX, owner - 0x28)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(ENTRY, NEXT_FUNCTION, count=20_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT_FUNCTION
        hits = incoming.get(start, {})
        total = sum(count for count, _ in hits.values()) & U64_MAX if hits else U64_MAX
        external = sum(count for src, (count, _) in hits.items() if not start <= src < start + len(body)) & U64_MAX
        counts = (self.get(owner + 0x1A8, "Q")[0], self.get(blocks[0] + 0x98, "Q")[0])
        assert counts == (external, total)
        assert all(self.get(block + 0x98, "Q") == (U64_MAX,) for block in blocks[1:])
        return actual, counts


def compare(image):
    probe, decoder = CFGProfileProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    variants = ("empty", "secondary_only", "edges_only", "entries_and_edges", "unknown_misses")
    for case in CASES:
        name, body, offsets, _ = case
        for start, requested, variant in product((NORMAL, FRAGMENT), ((), (offsets[0], offsets[-1])), variants):
            owner, partition, graph, ordinals = probe.build_graph(decoder, registers, disassembly, case, start, requested)
            records = profile_records(disassembly, body, start, offsets[0], variant)
            edges, counts = probe.attach(owner, start, body, partition, graph, records)
            totals.update(graphs=1, blocks=len(graph), secondary_entries=len(ordinals), raw_records=len(records),
                          successor_slots=sum(map(len, edges)), primary_count_checks=1,
                          duplicate_pairs=sum(len(row["successors"]) - len(set(row["successors"])) for row in graph))
            record = dict(case=name, registered=requested, profile=variant, placements=[row["start"] for row in graph],
                          destinations=[row["successors"] for row in graph], count_miss_slots=edges,
                          function_count=counts[0], first_block_count=counts[1])
            digest.update(repr((start, record)).encode("ascii"))
            if start == NORMAL and requested and (variant == "entries_and_edges" or
                    (name == "jump_over_entry" and variant == "secondary_only") or
                    (name == "taken_equals_fall_through" and variant == "unknown_misses")):
                witnesses.append(record)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["secondary-entry-cfg.json", "package-profile-records.json", "package-successor-profiles.json",
                              "package-entry-profile-counts.json"],
                  fixtures=["original CFG builder output, same graph objects consumed by raw-edge and primary-entry writers",
                            "constructed BTF0 branch records at decoded transfers and external entries",
                            "native reader heap transferred at identical addresses, unknown initial function and block counts"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
