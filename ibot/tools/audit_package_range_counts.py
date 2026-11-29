"""Connect native range expansion to decoded successor counts and block maxima."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_R14

from ..reference.profile_records import BRANCH, RANGE, U64_MAX
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_queries import QUERY
from .audit_package_ranges_to_edges import BASE, EXPANDED, RangeExpansionProbe, constructed, profile_rows, shipped


COUNTS_READY = 0x182CD2
SUM = 0x182F59
COUNT_MARKER = 0x1234FEDC
OTHER_WORD = 0xA1134280
INITIAL = (9, 0, 2, 31)
RANGES = {
    "query_profile_and_write_each_decoded_successor_count": (EXPANDED, COUNTS_READY),
    "raise_block_counts_from_successor_sums_and_each_edge": (0x182E67, 0x18312C),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x182A73, hex(QUERY)),
        (0x182A40, "qword ptr [rdx + 0x18], r14"),
        (0x182E8B, "qword ptr [r12 + 0x70], 0"),
        (0x182F3E, "r14, qword ptr [rcx + 0x18]"),
        (SUM, "r14, qword ptr [r13 + 0x1c0]"),
        (0x182F67, "qword ptr [r13 + 0x1c0], r14"),
        (0x18307B, "qword ptr [r15 + 0x1c0], rcx"),
        (0x183092, "qword ptr [rdx + 0x1c0], rcx"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class RangeCountProbe(RangeExpansionProbe):
    stop_site = COUNTS_READY

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.capture_sum, begin=SUM, end=SUM)
        self.observations = []

    def capture_sum(self, vm, address, size, data):
        block = vm.reg_read(UC_X86_REG_R13)
        assert block not in self.sums
        self.sums[block] = vm.reg_read(UC_X86_REG_R14)

    def make_function(self, start, end, layout, successors):
        function = super().make_function(start, end, layout, successors)
        context, = self.get(function + 0x80, "Q")
        self.put(function + 0x70, "Q", self.output + 0x10)
        first, = self.get(function + 0x40, "Q")
        blocks = self.get(first, f"{len(layout)}Q") if layout else ()
        self.put_pointer_vector(context + 0x100, blocks)
        groups, records = [], {}
        for index, targets in enumerate(successors):
            block = blocks[index]
            self.put(block + 0x1C0, "Q", INITIAL[index % len(INITIAL)])
            group = []
            for target in dict.fromkeys(targets):
                record = self.reserve(0x20)
                self.put(record + 8, "3Q", blocks[target], OTHER_WORD, COUNT_MARKER)
                records[index, target] = record
                group.append(record)
            groups.append((block, group))
        self.seed_successor_table(context + 0xC0, groups)
        self.graphs.append((layout, blocks, successors, records))
        return function

    def check(self, module, branches, range_records, functions, expected):
        self.graphs, self.sums = [], {}
        weights = super().check(module, branches, range_records, functions, expected)
        outgoing = self.read_tree(self.output + 0x20)
        observations = []
        for layout, blocks, successors, records in reversed(self.graphs):
            block_counts = [INITIAL[index % len(INITIAL)] for index in range(len(blocks))]
            edge_counts = {}
            for (source, target), record in records.items():
                address, destination = layout[source][2], layout[target][0]
                count = outgoing.get(BASE + address, {}).get(BASE + destination, (0, 0))[0]
                assert self.get(record + 8, "3Q") == (blocks[target], OTHER_WORD, count)
                edge_counts[source, target] = count
            sums = []
            for source, targets in enumerate(successors):
                total = sum(edge_counts[source, target] for target in targets) & U64_MAX
                assert self.sums.get(blocks[source]) == (total if targets else None)
                block_counts[source] = max(block_counts[source], total)
                sums.append(total)
            for (source, target), count in edge_counts.items():
                block_counts[source] = max(block_counts[source], count)
                block_counts[target] = max(block_counts[target], count)
            assert [self.get(block + 0x1C0, "Q")[0] for block in blocks] == block_counts
            observations.append(dict(edge_counts=[(*pair, value) for pair, value in edge_counts.items()],
                                     outgoing_sums=sums, block_counts=block_counts))
        self.observations.append(observations)
        return weights


def branching(probe):
    blocks = ((0x20, 0x28, 0x25), (0x30, 0x38, 0x35), (0x40, 0x48, 0x45), (0x50, 0x58, 0x55))
    functions = ((0x20, 0x58, blocks, ((1, 2), (2,), (3, 0), ())),)
    branches = b"".join(BRANCH.pack(0, 0, source, target, count, 7) for source, target, count in (
        (0x25, 0x30, 3), (0x25, 0x40, 40), (0x35, 0x40, 7), (0x45, 0x50, U64_MAX), (0x45, 0x20, 1),
    ))
    probe.check("fork.exe", branches, RANGE.pack(0, 0, 0x20, 0x41, 5), functions, [(0x25, 0x30, 5), (0x35, 0x40, 5)])
    assert probe.observations[-1][0]["outgoing_sums"] == [48, 12, 0, 0]
    assert probe.observations[-1][0]["block_counts"] == [48, 12, U64_MAX, U64_MAX]


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = RangeCountProbe(image)
    constructed(probe)
    branching(probe)
    controls, probe.observations = probe.observations, []
    profiles = {}
    for name, sha256, module, row in profile_rows(tables, members):
        shipped(probe, module, row)
        complete, vector, rejected = probe.observations
        probe.observations = []
        profiles[name] = dict(sha256=sha256, range=row, scalar=complete[0], vector=vector[0], incomplete_path=rejected[0])
    assert len(profiles) == 32
    cases = [case for row in profiles.values() for case in (row["scalar"], row["vector"], row["incomplete_path"])]
    cases.extend(case for run in controls for case in run)
    return dict(dll_sha256=digest, ranges=ranges, constructed=controls, profiles=profiles,
                comparison=dict(runs=3 * len(profiles) + len(controls), decoded_functions=len(cases),
                                edge_slots=sum(len(case["edge_counts"]) for case in cases),
                                block_counts=sum(len(case["block_counts"]) for case in cases)),
                fixtures=["decoded CFG and branch origins", "preexisting decoded-block counts", "native successor maps"])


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
