"""Feed Intel's decoded direct targets into its native thunk-overlap set."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_thunk_overlap import ThunkOverlapProbe
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_queries import INSERT
from .audit_package_ranges_to_edges import BASE


CALL_SCAN, SCAN, CONFIGURE = 0x181658, 0x19F180, 0x19F212
BEGIN_DECODE, DECODE = 0x19FED2, 0x12D630
STOP_JUMP, STOP_CALL, STOP_RETURN = 0x1A0034, 0x1A0884, 0x1A090C
TABLE, SHORT_TABLE = 0x1ECE96C, 0x1ECE5CC
DECODED, INSTRUCTION_STARTS = 0x2253408, 0x22542B8
TEXT_START, TEXT_END = 0x1000, 0x3000
RANGES = {
    "call_scan_with_original_translator_context": (CALL_SCAN, 0x18167A),
    "save_scan_arguments_and_text_start": (SCAN, CONFIGURE),
    "decode_instruction_and_dispatch_by_control_transfer_kind": (BEGIN_DECODE, STOP_JUMP),
    "record_direct_call_target_in_thunk_overlap_set": (0x1A0863, STOP_CALL),
    "original_x86_fast_decoder": (DECODE, 0x12D8B2),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0x1A0003], 1) == TABLE
    assert rip_target(code[0x12D6B9], 1) == SHORT_TABLE
    table = tuple(TABLE + delta for delta, in struct.iter_unpack("<i", read_rva(image, TABLE, 44)))
    assert [table[index - 2] for index in (2, 3, 6, 8)] == [0x1A0013, 0x1A0013, 0x1A0863, STOP_RETURN]
    for site, operands in (
        (0x181664, "rcx, [rbp + 0x40]"), (0x181675, hex(SCAN)),
        (0x19F1BB, "qword ptr [rbp + 0x370], rcx"), (0x19F20B, "qword ptr [rax + 0x1f8], rcx"),
        (0x19FEFE, "r15, [rax + 0x1e8]"), (0x19FF77, hex(DECODE)),
        (0x1A0013, "rax, qword ptr [rdi + 0x48]"), (0x1A001E, "rcx, r15"), (0x1A002F, hex(INSERT)),
        (0x1A0863, "rax, qword ptr [rdi + 0x48]"), (0x1A086E, "rcx, r15"), (0x1A087F, hex(INSERT)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, table


class TargetDiscoveryProbe(ThunkOverlapProbe):
    def __init__(self, image):
        super().__init__(image)
        vm = self.machine
        stops = (STOP_JUMP, STOP_CALL, STOP_RETURN)
        map_ranges(vm, image, (*RANGES.values(), *((site, site + 7) for site in stops)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(vm, image, ((TABLE, TABLE + 44), (SHORT_TABLE, SHORT_TABLE + 41 * 4)), UC_PROT_READ, reuse_pages=True)
        vm.mem_map(BASE, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(DECODED & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site in stops:
            vm.hook_add(UC_HOOK_CODE, self.skip, begin=site, end=site)

    def make_address_set(self, addresses):
        super().make_address_set(())
        vm = self.machine
        self.put(INSTRUCTION_STARTS, "3Q", 0, 0, 0)
        self.put(self.frame + 0xBD0, "Q", BASE + TEXT_END)
        self.frame_registers((UC_X86_REG_R14, self.frame + 0xBD0), (UC_X86_REG_R15, BASE + TEXT_START))
        vm.emu_start(CALL_SCAN, CONFIGURE, count=3000)
        assert vm.reg_read(UC_X86_REG_RIP) == CONFIGURE
        scan_frame, scan_stack = (vm.reg_read(reg) for reg in (UC_X86_REG_RBP, UC_X86_REG_RSP))
        assert self.get(scan_frame + 0x370, "Q") == (self.frame + 0x40,)
        assert self.get(self.frame + 0x238, "Q") == (BASE + TEXT_START,)
        self.decoded = []
        for pc, payload, kind, expected_target in self.instructions:
            vm.mem_write(BASE + pc, payload)
            self.put(scan_frame + 0x368, "Q", BASE + pc)
            vm.reg_write(UC_X86_REG_RBP, scan_frame)
            vm.reg_write(UC_X86_REG_RSP, scan_stack)
            vm.emu_start(BEGIN_DECODE, 0, count=12_000)
            expected_stop = STOP_CALL if kind == 6 else STOP_RETURN if kind == 8 else STOP_JUMP
            assert vm.reg_read(UC_X86_REG_RIP) == expected_stop
            assert self.get(scan_frame + 0x330, "Q") == (DECODED,)
            assert self.get(DECODED + 0x88, "I") == (kind,)
            assert self.get(DECODED + 0x60, "I") == (len(payload),)
            assert self.get(scan_frame + 0x2C8, "Q") == (self.frame + 0x228,)
            if expected_target is not None:
                assert self.get(DECODED + 0x48, "Q") == (BASE + expected_target,)
            self.decoded.append((pc, len(payload), kind, expected_target))
        first, last, limit = self.get(INSTRUCTION_STARTS, "3Q")
        count = len(self.instructions)
        assert first <= last <= limit and last == first + 8 * count
        assert self.get(first, f"{count}Q") == tuple(BASE + pc for pc, _, _, _ in self.instructions)
        assert self.discovered_addresses(0x228) == {BASE + address for address in addresses}


def transfer(prefix, field, pc, target, kind):
    length = len(prefix) + struct.calcsize(field)
    return pc, prefix + struct.pack(field, target - pc - length), kind, target


def compare(probe):
    candidates = ((0x1400, 0), (0x1480, 0), (0x1500, 0), (0x1580, 0), (0x1600, 0), (0x1680, 0))
    controls = (
        transfer(b"\xe9", "<i", 0x1100, 0x1404, 2),
        transfer(b"\xeb", "<b", 0x1460, 0x1484, 2),
        transfer(b"\x75", "<b", 0x14C0, 0x1505, 3),
        transfer(b"\x0f\x84", "<i", 0x15B0, 0x1581, 3),
        transfer(b"\xe8", "<i", 0x1800, 0x1602, 6),
        transfer(b"\xe3", "<b", 0x16C0, 0x1680, 3),
        transfer(b"\xe8", "<i", 0x1600, 0x1404, 6),
        transfer(b"\xe9", "<i", 0x1640, TEXT_END + 8, 2),
        (0x1700, b"\xc3", 8, None),
    )
    short = tuple(transfer(bytes((condition,)), "<b", 0x1390 + 2 * index, 0x1400 + index % 7, 3)
                  for index, condition in enumerate(range(0x70, 0x80)))
    near = tuple(transfer(bytes((0x0F, condition)), "<i", 0x17C0 + 8 * index, 0x1580 + index % 7, 3)
                 for index, condition in enumerate((0x82, 0x83, 0x84, 0x86, 0x87, 0x8C, 0x8D, 0x8E, 0x8F)))
    cases = []
    for instructions in (controls, tuple(reversed(controls)), controls[-1:], controls[:3], controls[3:7], short, near):
        probe.instructions = instructions
        addresses = tuple(target for _, _, _, target in instructions if target is not None)
        flags, _ = probe.mark(candidates, addresses)
        probe.prepare_emission()
        decisions = {start: probe.eligible(start, 8, 0, 2, 1, 0) for start, _ in candidates}
        assert decisions == {start: flag == 0 for start, flag in flags.items()}
        cases.append(dict(instructions=probe.decoded, addresses=sorted(set(addresses)), flags=flags, eligible=decisions))
    assert [cases[0]["flags"][start] for start, _ in candidates] == [1, 1, 0, 1, 1, 0]
    return cases


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges, table = observe(dll, image)
    cases = compare(TargetDiscoveryProbe(image))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, dispatch_targets=table, cases=cases,
                comparison=dict(runs=len(cases), instructions=sum(len(case["instructions"]) for case in cases),
                                indexed_targets=sum(len(case["addresses"]) for case in cases),
                                eligibility_decisions=sum(len(case["eligible"]) for case in cases)),
                fixtures=["synthetic instruction bytes and decoded function descriptors",
                          "runtime allocation services and one-instruction scan continuation"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
