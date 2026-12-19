"""Replay Intel's native thunk registry construction from recovered function records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RSP, UC_X86_REG_R13

from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_emission import IMAGE_BYTES, ORIGIN, ThunkEmissionProbe
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures


CREATE, CREATED = 0xDB02E, 0xDB0D7
REGISTER, REGISTERED = 0xDB7C3, 0xDBD59
WRITER = FRAME + 0xF0
RANGES = {
    "create_named_module_and_empty_function_registry": (CREATE, CREATED),
    "register_original_addresses": (REGISTER, REGISTERED),
    "destroy_temporary_registry_node_owner": (0xD8A30, 0xD8AA5),
    "destroy_unused_function_entry": (0xB79B0, 0xB7A35),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0xDB8B5], 1)) == b"!func_table_.contains(func_addr)"
    for site, operands in (
        (0xDB071, "rcx, 0x20"), (0xDB7F0, "r8d, dword ptr [r14 + 8]"),
        (0xDB7F4, "r8, qword ptr [rbp + 0x350]"), (0xDB910, "ecx, 0x38"),
        (0xDBA4F, "qword ptr [rcx + 0x20], rax"), (0xDBA53, "qword ptr [rcx + 0x28], rdx"),
        (0xDBA98, "qword ptr [rax + 0x28]"), (0xDBB31, "0xb79b0"), (0xDBB53, "r14, 0x68"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ThunkRegistryProbe(ThunkEmissionProbe):
    code_ranges = {**ThunkEmissionProbe.code_ranges, **RANGES}

    def begin_diagnostic(self, uc, address, size, data):
        site, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        if site == 0xDB85C:
            assert uc.reg_read(UC_X86_REG_RCX) == FRAME + 0x1F0
            self.duplicates += 1
            self.put(FRAME + 0x219, "B", 0)
        else:
            super().begin_diagnostic(uc, address, size, data)

    def end_diagnostic(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) != FRAME + 0x1F0:
            super().end_diagnostic(uc, address, size, data)

    def create_registry(self):
        name = b"Synthetic.exe"
        self.put(WRITER, "16s2Q", name, len(name), 15)
        self.run_span(CREATE, CREATED, ((UC_X86_REG_R13, WRITER),))
        registry, = self.get(FRAME + 0x360, "Q")
        head, count = self.get(registry + 0x20, "2Q")
        assert count == 0 and self.get(head, "3QH") == (head, head, head, 0x101)
        assert self.get_string(registry) == name
        self.put(registry + 0x60, "Q", self.reserve(0xC8))
        return registry

    def registry_entries(self, registry):
        head, count = self.get(registry + 0x20, "2Q")
        first, root, last = self.get(head, "3Q")
        visited, entries = set(), {}

        def walk(node, parent):
            if node == head:
                return 1
            assert node not in visited and self.allocations[node] == 0x30
            visited.add(node)
            left, actual_parent, right, color, key, value = self.get(node, "3QB7x2Q")
            assert actual_parent == parent and color in (0, 1)
            if color == 0:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = walk(left, node)
            assert key not in entries and self.allocations[value] == 0x38
            entries[key] = (node, value)
            assert walk(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        walk(root, head)
        assert len(entries) == count and list(entries) == sorted(entries)
        bounds = (next(iter(entries.values()))[0], next(reversed(entries.values()))[0]) if entries else (head, head)
        assert (first, last) == bounds
        return entries

    def register(self, registry, rvas):
        previous = self.registry_entries(registry)
        before = set(self.allocations)
        self.duplicates = 0
        self.put(FRAME + 0x340, "Q", WRITER)
        self.put(FRAME + 0x350, "2Q", ORIGIN, registry)
        self.run_span(REGISTER, REGISTERED, ((UC_X86_REG_R13, WRITER),))
        entries = self.registry_entries(registry)
        assert entries.keys() == previous.keys() | {ORIGIN + rva for rva in rvas}
        assert all(entries[key] == previous[key] for key in previous)
        added = {key: pair for key, pair in entries.items() if key not in previous}
        assert self.duplicates == len(rvas) - len(added)
        assert set(self.allocations) - before == {ptr for pair in added.values() for ptr in pair}
        for _, value in added.values():
            assert self.get(value, "7Q") == (0,) * 7
        return {key - ORIGIN: row for key, (_, row) in entries.items()}


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), ThunkRegistryProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    source = writer.machine.mem_read(begin, len(emitted) * RECORD_SIZE)
    for index in range(len(emitted)):
        struct.pack_into("<I", source, index * RECORD_SIZE + 0x38, 0x2100 + index * 0x100)
    n = len(emitted)
    unsorted = tuple(range(n))
    scenarios = {"empty": (), "single": (0,), "writer_order": unsorted, "reversed": unsorted[::-1],
                 "ascending": tuple(sorted(unsorted, key=lambda index: emitted[index][0])),
                 "duplicate_offsets": (0, 1, 0, 6, 7, 1, 3, 5, 0)}
    cases = []
    for kind, (scenario, order) in product((1, 2), scenarios.items()):
        records = b"".join(source[index * RECORD_SIZE:(index + 1) * RECORD_SIZE] for index in order)
        expected = [emitted[index] for index in order]
        rvas = [rva for rva, _ in expected]
        container = loader.frame_metadata(records, expected, 16, kind, 48)
        loader.load_function_vector(expected, 4, native_records=records)
        assert loader.check_rewrite(expected, IMAGE_BYTES)["handed_off"]
        registry = loader.create_registry()
        entries = loader.register(registry, rvas)
        duplicates = loader.duplicates
        assert loader.register(registry, rvas) == entries and loader.duplicates == len(rvas)
        jumps = []
        if len(set(rvas)) == len(rvas):
            rows = [(*entry, 0x2100 + index * 0x100) for index, entry in zip(order, expected, strict=True)]
            results = loader.replay_thunks(rows, ORIGIN + 0x40000, registry, entries, {}, write_ok=True)
            jumps = [row["rva"] for row in results if row["decision"] == "written"]
            assert jumps == [rva for rva, thunk in expected if thunk]
        cases.append(dict(identity_kind=kind, scenario=scenario, metadata_sha256=container["metadata_sha256"],
                          records=expected, registered_rvas=list(entries), duplicate_records=duplicates,
                          duplicates_on_rebuild=loader.duplicates, emitted_thunks=jumps))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(files=len(cases), registered=sum(len(row["registered_rvas"]) for row in cases),
                                duplicate_records=sum(row["duplicate_records"] for row in cases),
                                rebuild_matches=sum(row["duplicates_on_rebuild"] for row in cases),
                                emitted_thunks=sum(len(row["emitted_thunks"]) for row in cases)),
                fixtures=["native function metadata and supplied translated offsets", "synthetic stream and bases",
                          "emulated image and existing memory services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
