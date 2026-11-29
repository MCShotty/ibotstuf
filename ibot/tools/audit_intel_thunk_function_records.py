"""Replay Intel's native function record writer with decoder-derived thunk eligibility."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_thunk_overlap import DECIDED
from .audit_intel_thunk_target_discovery import TEXT_START, TargetDiscoveryProbe, transfer
from .audit_intel_x86_shortening import map_ranges
from .audit_package_ranges_to_edges import BASE


RECORDED = 0x15045A
VTABLE, DESTRUCTOR, RECORD_SIZE = 0x1EC4568, 0xD20F0, 0x68
RANGES = {
    "pass_original_offset_and_eligibility_to_record_writer": (DECIDED, RECORDED),
    "compute_rebased_function_offset": (0x11F020, 0x11F0D6),
    "find_or_create_function_metadata_record": (0xDA3A0, 0xDA756),
    "insert_function_offset_to_index": (0xDA8E0, 0xDAC07),
    "move_function_metadata_records": (0xD43E0, 0xD44BE),
    "destroy_moved_function_metadata_record": (DESTRUCTOR, 0xD2147),
    "release_short_string_storage": (0x348C0, 0x34946),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    locator, destructor = struct.unpack("<2Q", read_rva(image, VTABLE - 8, 16))
    type_name, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
    assert image.get_string_at_rva(type_name + 16) == b".?AVTranslationFunctionInformation@@"
    assert destructor - base == DESTRUCTOR
    assert rip_target(code[0xDA44F], 1) == rip_target(code[0xDA5E4], 1) == VTABLE
    for site, operands in (
        (0x150448, "0x11f020"), (0x150452, "r8d, edi"), (0x150455, "0xda3a0"),
        (0xDA442, "qword ptr [rax], rdi"), (0xDA459, "dword ptr [rdi + 8], r14d"),
        (0xDA480, "byte ptr [rdi + 0x30], al"), (0xDA49B, "rax, 0x68"),
        (0xDA5A8, "rcx, rcx, 0x68"), (0xDA61D, "byte ptr [r12 + 0x30], al"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FunctionRecordProbe(TargetDiscoveryProbe):
    emission_stop = RECORDED

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((VTABLE, VTABLE + 8),), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE, "Q", DESTRUCTOR)

    def prepare_output(self, initial_capacity):
        self.prepare_emission()
        engine, = self.get(self.frame + 0x3E0, "Q")
        self.writer, head = self.reserve(0x78), self.reserve(0x30)
        self.put(engine + 0x20, "Q", self.writer)
        self.put(engine + 0x90, "Q", BASE + TEXT_START)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(self.writer + 0x50, "2Q", head, 0)
        if initial_capacity:
            begin = self.reserve(RECORD_SIZE * initial_capacity)
            self.put(self.writer + 0x60, "3Q", begin, begin, begin + RECORD_SIZE * initial_capacity)

    def read_record_index(self):
        head, count = self.get(self.writer + 0x50, "2Q")
        root, = self.get(head + 8, "Q")
        found, pending = {}, [root]
        while pending:
            node = pending.pop()
            if node == head:
                continue
            left, _, right = self.get(node, "3Q")
            rva, index = self.get(node + 0x20, "I4xQ")
            assert rva not in found and len(found) < count
            found[rva] = index
            pending.extend((right, left))
        assert len(found) == count
        return found

    def replay(self, initial_capacity, candidates, instructions):
        self.instructions = instructions
        addresses = tuple(target for _, _, _, target in instructions if target is not None)
        flags, _ = self.mark(candidates, addresses)
        self.prepare_output(initial_capacity)
        plan = (
            (0x1580, 10, 1), (0x1600, 10, 1), (0x1400, 10, 1), (0x1480, 4, 1),
            (0x1500, 5, 0), (0x1580, 10, 0), (0x1480, 10, 1), (0x1500, 10, 1),
            (0x1700, 5, 1), (0x1000, 5, 1), (0x1800, 10, 0), (0x1600, 10, 0),
        )
        expected, outputs, growths = {}, [], 0
        for start, size, always in plan:
            previous, = self.get(self.writer + 0x60, "Q")
            bit = size >= 5 and bool(always) and flags.get(start, 0) == 0
            assert self.eligible(start, size, 0, 0, always, 1) == bit
            rva = start - TEXT_START
            expected.setdefault(rva, bit)
            begin, end, limit = self.get(self.writer + 0x60, "3Q")
            assert end == begin + len(expected) * RECORD_SIZE and end <= limit
            assert self.read_record_index() == {key: index for index, key in enumerate(expected)}
            rows = []
            for index, (key, thunk) in enumerate(expected.items()):
                record = begin + index * RECORD_SIZE
                assert self.get(record, "QI") == (VTABLE, key)
                assert self.get(record + 0x10, "16s2QB") == (bytes(16), 0, 15, thunk)
                rows.append((key, thunk))
            assert self.machine.reg_read(UC_X86_REG_RAX) == begin + list(expected).index(rva) * RECORD_SIZE
            if begin != previous:
                assert previous not in self.allocations
                growths += 1
            outputs.append(dict(rva=rva, current_eligibility=bit, stored=expected[rva]))
        assert any(row["current_eligibility"] != row["stored"] for row in outputs)
        return dict(initial_capacity=initial_capacity, inputs=outputs, records=rows, growths=growths)


def fixtures():
    candidates = tuple((start, 0) for start in (0x1400, 0x1480, 0x1500, 0x1580, 0x1600))
    instructions = (transfer(b"\xe9", "<i", 0x1100, 0x1404, 2), transfer(b"\xe8", "<i", 0x1800, 0x1602, 6))
    return candidates, instructions


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = FunctionRecordProbe(image)
    candidates, instructions = fixtures()
    cases = [probe.replay(capacity, candidates, instructions) for capacity in (0, 1, 4, 12)]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, type="TranslationFunctionInformation", cases=cases,
                comparison=dict(writer_calls=sum(len(case["inputs"]) for case in cases),
                                records=sum(len(case["records"]) for case in cases),
                                reallocations=sum(case["growths"] for case in cases)),
                fixtures=["decoded input bounds and writer descriptors", "emulated record storage and allocator"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
