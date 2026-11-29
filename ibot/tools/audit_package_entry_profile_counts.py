"""Trace native incoming records to the function and entry-block counts."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files
from .audit_package_profile_records import RecordAttachmentProbe


ENTRY, NEXT_FUNCTION = 0x171931, 0x171D20
REMAINDER_TABLE = (0x1ECE850, 0x1ECE870)
RANGES = {
    "select_first_cfg_block": (ENTRY, 0x17195F),
    "initialize_function_profile_and_lookup_entry": (0x1719DB, 0x171ABF),
    "accumulate_external_and_total_entry_counts": (0x171ABF, NEXT_FUNCTION),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x17194C, "rax, qword ptr [rax]"), (0x171956, "dword ptr [rax + 0x80], 0"),
        (0x1719F0, "qword ptr [rdx + 0x1d0], -1"), (0x171A28, "rdx, qword ptr [rdx + 0x20]"),
        (0x171A44, "qword ptr [r9 + 0x20], rax"), (0x171A8D, "rcx, rax"),
        (0x171AED, "r13, rsi"), (0x171AF4, "r13, r14"),
        (0x171CFF, "qword ptr [rax + 0x98], r9"), (0x171D0D, "qword ptr [rax + 0x1d0], r10"),
    ):
        assert code[site].op_str == operands, hex(site)
    assert rip_target(code[0x171BF4], 1) == REMAINDER_TABLE[0]
    first, last = REMAINDER_TABLE
    ranges["entry_count_remainder_table"] = dict(
        start_rva=first, end_rva=last, sha256=hashlib.sha256(read_rva(image, first, last - first)).hexdigest(),
    )
    return ranges


class NativeEntryCounts:
    def install_entry_counts(self, image):
        native = ((ENTRY, NEXT_FUNCTION),)
        map_ranges(self.machine, image, native, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (REMAINDER_TABLE,), UC_PROT_READ, reuse_pages=True)

    def entry_counts(self, start, size, prior_count, prior_entry):
        function, block, vector, engine = (self.reserve(length) for length in (0x418, 0xA0, 8, 0xA0))
        self.put(function + 0x88, "2Q", start, size)
        self.put(function + 0x1D0, "QI", prior_count, 0x3F000000)
        self.put(function + 0x1E8, "H", 0xABCD)
        self.put(function + 0x408, "QI", vector, 1)
        self.put(block + 0x98, "Q", prior_entry)
        self.put(vector, "Q", block)
        self.put(engine + 0x98, "Q", self.output + 0x10)
        vm = self.machine
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        self.put(frame + 0xB8, "Q", engine)
        for reg, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_RCX, function)):
            vm.reg_write(reg, value)
        vm.emu_start(ENTRY, NEXT_FUNCTION, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == NEXT_FUNCTION
        assert self.get(function + 0x1D8, "I") == (0x3F800000,)
        assert self.get(function + 0x1E8, "H") == (1,)
        count, = self.get(function + 0x1D0, "Q")
        entry, = self.get(block + 0x98, "Q")
        return count, entry


class EntryCountProbe(NativeEntryCounts, RecordAttachmentProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_entry_counts(image)


def compare(probe, incoming, address, size):
    values = []
    for prior in (U64_MAX, 919):
        entry_prior = 313
        if address in incoming:
            edges = incoming[address]
            function = sum(count for source, (count, _) in edges.items() if not address <= source < address + size)
            entry = sum(count for count, _ in edges.values())
            expected = (function & U64_MAX, entry & U64_MAX)
        else:
            expected = (0 if prior == U64_MAX else prior, entry_prior)
        actual = probe.entry_counts(address, size, prior, entry_prior)
        assert actual == expected, (address, size, incoming.get(address), expected, actual)
        values.append(actual)
    return values


def constructed(probe, base):
    cases = []
    for sources in range(19):
        rows = [(0, 0, 0x70 + offset, 0x78, 0x100000000 + offset, offset) for offset in range(sources)]
        if sources >= 10:
            rows.extend(((0, 0, 0x70, 0x78, 13, 6), (0, 0, 0x60, 0x78, U64_MAX, 0)))
        rows.extend(((0, 0, 0x7A, 0x90, 13, 1), (0, 0, 0x77, 0x91, 0, 2)))
        branches = b"".join(BRANCH.pack(*row) for row in rows)
        _, incoming, _ = probe.attach(branches, b"", (base,), 0, base, 0x1000)
        for address, sizes in ((0x78, (1, 8, 16, 0)), (0x77, (16,)), (0x90, (8,)), (0x91, (8,))):
            for size in sizes:
                values = compare(probe, incoming, base + address, size)
                cases.append(dict(sources=sources, entry=address, size=size, counts=values))
    return cases


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = EntryCountProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    base = 0x180000000
    synthetic, witnesses = constructed(probe, base), {}
    cases = 2 * len(synthetic)
    for name, file in sorted(files.items()):
        data = (members / file["member"]).read_bytes()
        assert data[4:8] == b"BTF0" and len(data) == file["size_bytes"]
        root, = struct.unpack_from("<I", data)
        branch, _ = profile_vectors(data, root)
        _, incoming, _ = probe.attach(branch[:64 * BRANCH.size], b"", (base,), 0, base, 0x100000000)
        entries = []
        for address in tuple(incoming)[:8]:
            for size in (1, 0x100):
                values = compare(probe, incoming, address, size)
                entries.append(dict(entry=address - base, size=size, counts=values[0]))
                cases += len(values)
        witnesses[name] = dict(sha256=hashlib.sha256(data).hexdigest(), examples=entries)
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, profiles=witnesses, constructed=synthetic,
                comparison=dict(cases=cases, profiles=len(witnesses)),
                fixtures=["decoded function bounds and first CFG block", "native incoming records from the profile reader"])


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
