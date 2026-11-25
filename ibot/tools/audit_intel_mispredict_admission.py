"""Replay original iBOT misprediction pass admission and execution gates."""

import argparse
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_XMM6,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.mispredict import (
    DEFAULT_OPTIONS, MASK32, RegionDecision, branch_is_eligible, function_is_eligible, region_decision,
    region_fits, stack_fits,
)
from .audit_intel_icp_builders import RSP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, ShorteningProbe, VTABLE, map_ranges


FUNCTION_FILTER, FUNCTION_LIMIT = 0x32FE40, 0x369E46
CONDITIONAL_CHECK, BRANCH_GATE = 0x1161DF0, 0x85C620
SIZE_GATE, STACK_GATE, EXECUTION_GATE = 0x85C734, 0x859B60, 0x36A04F
REWRITE, PASS_VTABLE, RATE_SCALE = 0x36A410, 0x1EC7DE8, 0x1753F88
FINISH_BRANCH, DISCARD_BRANCH = 0x85C6BF, 0x85C935
METRICS, MANAGER, FUNCTION, CONTEXT, BLOCK, BRANCH_INFO, INSTRUCTIONS, REGION, STACK_BLOCKS, STACK_NODES, REMAP = (
    0x4F00000 + offset for offset in (0, 0x80, 0x100, 0x600, 0xA00, 0xB00, 0xC00, 0x1000, 0x1100, 0x1300, 0x1700)
)
BLOCK_PTR = BRANCH_INFO + 0x40


class Option(NamedTuple):
    name: str
    storage: int
    name_site: int
    store: int
    read: int
    width: int = 4


OPTIONS = {
    "min_execution_count": Option("ibt-mispredict-opt-min-exec-count", 0x222A208, 0x23312B, 0x23316B, 0x85C633),
    "min_known_rate_percent": Option("ibt-mispredict-opt-min-known-rate", 0x2229F68, 0x23324B, 0x23328B, 0x85C68D),
    "min_mispredict_count": Option("ibt-mispredict-opt-min-known-misp-count", 0x222A128, 0x23348B, 0x2334CB, 0x85C6B0),
    "max_region_instructions": Option("ibt-mispredict-opt-max-instr-count", 0x2229E88, 0x23336B, 0x2333AB, 0x85C734),
    "max_region_blocks": Option("ibt-mispredict-opt-max-region-block-count", 0x222A048, 0x2335AB, 0x2335EB, 0x85C747),
    "max_stack_instructions": Option("ibt-mispredict-stack-inst-count-threshold", 0x2229DA8, 0x232EFB, 0x232F3B, 0x859BE6),
    "function_limit": Option("ibt-mispredict-func-threshold", 0x2209310, 0x21239B, 0x2123DB, FUNCTION_LIMIT),
    "region_start": Option("ibt-mispredict-opt-exec-regions-range-start", 0x2209070, 0x2126DB, 0x21271B, 0x36A05B),
    "dry_run": Option("ibt-mispredict-opt-dry-run", 0x2209150, 0x2125C8, 0x212608, 0x36A0AC, 1),
}
RANGES = {
    "mispredict_function_filter": (FUNCTION_FILTER, 0x32FE5E),
    "function_cap": (FUNCTION_LIMIT, 0x369E7E),
    "function_cap_return": (0x36A372, 0x36A379),
    "conditional_block_test": (CONDITIONAL_CHECK, 0x1161E43),
    "last_non_pseudo_instruction": (0x2C4550, 0x2C45D7),
    "x86_is_pseudo": (0x39A110, 0x39A12B),
    "x86_is_conditional_branch": (0x39A080, 0x39A08B),
    "descriptor_is_conditional_branch": (0x2DB630, 0x2DB653),
    "branch_profile_gate": (BRANCH_GATE, 0x85C6C4),
    "branch_reject": (DISCARD_BRANCH, 0x85C939),
    "region_size_gate": (SIZE_GATE, 0x85C75E),
    "oversize_region_reject": (0x85C990, 0x85C994),
    "count_intermediate_blocks_and_instructions": (0x85D3F6, 0x85D436),
    "count_stack_instructions": (STACK_GATE, 0x859C12),
    "number_region_temporaries": (0x85DB60, 0x85DBD2),
    "select_region_for_execution": (EXECUTION_GATE, 0x36A0D4),
    "rewrite_boundary": (REWRITE, 0x36A415),
}
INIT_RANGES = {"pass_cli_initializers": (0x212310, 0x212759), "region_cli_initializers": (0x232E70, 0x233640)}
STOPS = (0x369E7A, 0x36A372, FINISH_BRANCH, DISCARD_BRANCH, 0x85C75A, 0x85C990, 0x85D433, 0x36A067, 0x36A0CD)
OPCODES = {"cfi": 0x3, "label": 0x4, "jcc": 0x797, "jmp": 0x7AB, "nop": 0xB04}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {**RANGES, **INIT_RANGES})
    assert vtable_class(image, PASS_VTABLE) == ".?AVIBTMispredictOpt@mispopt@bolt@llvm@@"
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, entry in ((PASS_VTABLE, 0, FUNCTION_FILTER), (VTABLE, 0x20, 0x39A080),
                               (VTABLE, 0x68, 0x39A110), (ANALYSIS_VTABLE, 0x20, 0x2DB630)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + entry,)
    assert struct.unpack("<d", read_rva(image, RATE_SCALE, 8)) == (100.0,)
    for field, option in OPTIONS.items():
        assert image.get_string_at_rva(rip_target(instructions[option.name_site], 1)).decode() == option.name
        assert rip_target(instructions[option.store], 0) == option.storage
        assert instructions[option.store].operands[1].imm == getattr(DEFAULT_OPTIONS, field)
        read = instructions[option.read]
        mem_index = 0 if field == "dry_run" else 1
        assert rip_target(read, mem_index) == option.storage
    for site, mnemonic, operands in (
        (0x1161DF6, "cmp", "dword ptr [rcx + 0x30], 2"), (0x1161E04, "call", "0x2c4550"),
        (0x85C626, "call", "0x1161df0"), (0x85C652, "cmp", "rdx, -1"),
        (0x85C68A, "add", "eax, dword ptr [r8]"), (0x85C6A6, "comisd", "xmm1, xmm2"),
        (0x85D3FA, "cmp", "rbx, rsi"), (0x85D3FF, "cmp", "rbx, r8"),
        (0x85D421, "sar", "rcx, 5"), (0x859BBF, "cmp", "dword ptr [rdx + 0x20], 5"),
        (0x36A0BF, "call", "0x36a410"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, options={option.name: getattr(DEFAULT_OPTIONS, field) for field, option in OPTIONS.items()},
                synthetic_inputs=["function state and profile counts", "decoded instructions and successor counts",
                                  "visited region nodes, region sizes and stack records", "rewrite invocation boundary"])


class MispredictAdmissionProbe(ShorteningProbe):
    def __init__(self, image):
        super().__init__(image)
        stores = [(item.store, item.store + (7 if item.width == 1 else 10)) for item in OPTIONS.values()]
        descriptor = RANGES["descriptor_is_conditional_branch"]
        slices = [bounds for bounds in RANGES.values() if bounds != descriptor]
        map_ranges(self.machine, image, (*slices, *stores), UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(descriptor[0], read_rva(image, descriptor[0], descriptor[1] - descriptor[0]))
        map_ranges(self.machine, image, ((RATE_SCALE, RATE_SCALE + 8),), UC_PROT_READ)
        for page in {option.storage & -0x1000 for option in OPTIONS.values()}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(METRICS, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for table, offset, method in ((VTABLE, 0x20, 0x39A080), (VTABLE, 0x68, 0x39A110),
                                      (ANALYSIS_VTABLE, 0x20, 0x2DB630)):
            self.put(table + offset, "Q", method)
        self.put(MANAGER + 0x20, "Q", METRICS)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(BLOCK + 0x38, "Q", BRANCH_INFO)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        for stop in STOPS:
            self.machine.hook_add(UC_HOOK_CODE, self.stop_gate, begin=stop, end=stop)
        self.machine.mem_write(REWRITE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.rewrite, begin=REWRITE, end=REWRITE)
        for field, option in OPTIONS.items():
            self.put(option.storage, "B" if option.width == 1 else "I", 0xA5)
            self.machine.emu_start(option.store, option.store + (7 if option.width == 1 else 10), count=1)
            assert self.get(option.storage, "B" if option.width == 1 else "I") == (getattr(DEFAULT_OPTIONS, field),)
        for name, opcode in OPCODES.items():
            assert self.opcode_name(opcode) == {"cfi": "CFI_INSTRUCTION", "label": "EH_LABEL",
                                                "jcc": "JCC_1", "jmp": "JMP_1", "nop": "NOOP"}[name]

    def stop_gate(self, uc, address, size, data):
        self.stop = address
        uc.emu_stop()

    def run_gate(self, start, registers):
        self.stop = None
        self.machine.reg_write(UC_X86_REG_RSP, RSP)
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(start, 0, count=512)
        assert self.stop is not None and self.machine.reg_read(UC_X86_REG_RIP) == self.stop
        return self.stop

    def options(self, values):
        for field, option in OPTIONS.items():
            value = getattr(values, field)
            self.put(option.storage, "B" if option.width == 1 else "I", value & MASK32)

    def function(self, translatable, state, excluded, converted):
        self.put(FUNCTION + 0xF8, "2B", translatable, excluded)
        self.put(FUNCTION + 0x2B, "B", state)
        if not self.call(FUNCTION_FILTER, ((UC_X86_REG_RDX, FUNCTION),)) & 0xFF:
            return False
        self.put(METRICS, "2I", 0, converted)
        self.put(METRICS + 0x10, "Q", UNKNOWN_COUNT)
        stop = self.run_gate(FUNCTION_LIMIT, ((UC_X86_REG_RCX, MANAGER), (UC_X86_REG_RDX, METRICS + 0x10)))
        assert self.get(METRICS + 0x10, "Q") == ((0,) if stop == 0x36A372 else (UNKNOWN_COUNT,))
        return stop == 0x369E7A

    def branch(self, successors, opcodes, execution_count, edge1, edge2, mispredicts):
        self.put(BLOCK, "2Q", INSTRUCTIONS, INSTRUCTIONS + 32 * len(opcodes))
        self.put(BLOCK + 0x30, "I", successors)
        self.put(BLOCK + 0x98, "Q", execution_count)
        self.put(BRANCH_INFO, "I4xQI", edge1, mispredicts, edge2)
        for index, opcode in enumerate(opcodes):
            self.put(INSTRUCTIONS + 32 * index, "I", OPCODES[opcode])
        scale, = struct.unpack("<Q", struct.pack("<d", 100.0))
        end = self.run_gate(BRANCH_GATE, ((UC_X86_REG_RBX, BLOCK_PTR), (UC_X86_REG_XMM6, scale)))
        return end == FINISH_BRANCH

    def sizes(self, instructions, blocks):
        self.put(RSP + 0xE0, "I", instructions)
        self.put(RSP + 0xE8, "I", blocks)
        return self.run_gate(SIZE_GATE, ()) == 0x85C75A

    def count_region(self, instruction_counts, include_endpoints):
        frame = RSP - 0x200
        nodes = tuple(REGION + 0x200 + 8 * i for i in range(len(instruction_counts)))
        self.put(METRICS, "2Q", METRICS + 0x20, METRICS + 0x24)
        self.put(METRICS + 0x20, "2I", 0, 0)
        self.put(frame + 0x48, "2QB", nodes[-1], METRICS, include_endpoints)
        for node, count in zip(nodes, instruction_counts, strict=True):
            self.put(node, "Q", BLOCK)
            self.put(BLOCK, "2Q", INSTRUCTIONS, INSTRUCTIONS + count * 32)
            assert self.run_gate(0x85D3F6, ((UC_X86_REG_RBX, node), (UC_X86_REG_RSI, nodes[0]),
                                            (UC_X86_REG_RBP, frame))) == 0x85D433
        return self.get(METRICS + 0x20, "2I")

    def stack(self, counts):
        self.put(REGION + 0x50, "QI", REMAP + 0x80, len(counts))
        self.put(REGION + 0x70, "Q", REMAP)
        self.put(REMAP, "Q", REMAP + 0x100)
        self.put(REMAP + 8, "QI", REMAP + 0x90, 1)
        self.put(REMAP + 0x28, "QI", REMAP + 0x98, 1)
        self.put(REMAP + 0x90, "2Q", REMAP + 0x140, REMAP + 0x180)
        for offset in (0x120, 0x160, 0x1A4):
            self.put(REMAP + offset, "I", MASK32)
        cursor = STACK_NODES
        for i, count in enumerate(counts):
            block = STACK_BLOCKS + i * 0x80
            sentinel = block + 0x50
            self.put(REMAP + 0x80 + 8 * i, "Q", block)
            self.put(sentinel + 8, "Q", cursor + 8)
            for j in range(count + 1):
                self.put(cursor + 0x10, "Q", cursor + 0x30 + 8 if j < count else sentinel)
                self.put(cursor + 0x20, "I", 5 if j < count else 6)
                cursor += 0x30
        accepted = bool(self.call(STACK_GATE, ((UC_X86_REG_RCX, REGION),)) & 0xFF)
        numbering = tuple(self.get(REMAP + offset, "I")[0] for offset in (0x120, 0x160, 0x1A4))
        assert numbering == ((0, 1, 16) if accepted else (MASK32,) * 3)
        return accepted

    def rewrite(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == REGION
        self.rewrites += 1

    def execute(self, ready, regions_seen):
        self.rewrites = 0
        self.put(METRICS, "I", regions_seen)
        self.put(REGION + 0x78, "B", ready)
        self.run_gate(EXECUTION_GATE, ((UC_X86_REG_RSI, REGION), (UC_X86_REG_R12, 0), (UC_X86_REG_R13, 0),
                                      (UC_X86_REG_R14, MANAGER), (UC_X86_REG_RBP, RSP - 0x200)))
        assert self.rewrites <= 1
        return RegionDecision(self.get(METRICS, "I")[0], bool(self.machine.reg_read(UC_X86_REG_R13) & 0xFF),
                              bool(self.rewrites))


def compare(image):
    probe = MispredictAdmissionProbe(image)
    probe.put(BLOCK_PTR, "Q", BLOCK)
    digest = hashlib.sha256()
    totals = dict(functions=0, branches=0, region_sizes=0, measured_regions=0, stack_regions=0, execution_decisions=0,
                  eligible_branches=0, selected_regions=0, rewrite_calls=0)
    for limit in (0, 1, 5, MASK32):
        options = replace(DEFAULT_OPTIONS, function_limit=limit)
        probe.options(options)
        for fixture in product((0, 1, 3), range(5), (0, 1), (0, 1, 4, 5, 6, MASK32)):
            actual = probe.function(*fixture)
            assert actual == function_is_eligible(*fixture, options), fixture
            digest.update(bytes((actual,)))
            totals["functions"] += 1

    profiles = ((0, 0, 0), (0, 0, 10_000), (0, 0, UNKNOWN_COUNT), (100_000, 100_000, 9_999),
                (100_000, 100_000, 10_000), (100_000, 100_000, 10_001), (100_000, 100_001, 10_000),
                (0xFFFFFFFF, 2, 10_000), (0xFFFFFFFF, 1, 10_000), (100_000, 100_000, 1 << 63))
    shapes = (((), False), (("jcc",), True), (("jcc", "cfi"), True), (("jcc", "label", "cfi"), True),
              (("jcc", "nop"), False), (("jmp", "cfi"), False), (("nop",), False), (("cfi", "label"), False))
    settings = (DEFAULT_OPTIONS,
                replace(DEFAULT_OPTIONS, min_execution_count=0, min_mispredict_count=0, min_known_rate_percent=0),
                replace(DEFAULT_OPTIONS, min_execution_count=0, min_mispredict_count=0, min_known_rate_percent=75))
    for options in settings:
        probe.options(options)
        for successors, (opcodes, conditional), count, (edge1, edge2, miss) in product(
            (0, 1, 2, 3), shapes, (0, 999, 1_000, 1_001, UNKNOWN_COUNT), profiles,
        ):
            actual = probe.branch(successors, opcodes, count, edge1, edge2, miss)
            expected = branch_is_eligible(successors, conditional, count, edge1, edge2, miss, options)
            assert actual == expected, (options, successors, opcodes, count, edge1, edge2, miss)
            digest.update(bytes((actual,)))
            totals["branches"] += 1
            totals["eligible_branches"] += actual

    for maximum, blocks, stack in product((0, 10, 14), (0, 2), (0, 5, 9)):
        options = replace(DEFAULT_OPTIONS, max_region_instructions=maximum, max_region_blocks=blocks,
                          max_stack_instructions=stack)
        probe.options(options)
        for fixture in product((0, 1, 9, 10, 11, 14, 15, MASK32), (0, 1, 2, 3, MASK32)):
            actual = probe.sizes(*fixture)
            assert actual == region_fits(*fixture, options)
            digest.update(bytes((actual,)))
            totals["region_sizes"] += 1
        for counts in ((), (0,), (1,), (4,), (5,), (6,), (9,), (10,), (2, 3), (2, 4)):
            actual = probe.stack(counts)
            assert actual == stack_fits(sum(counts), options)
            digest.update(bytes((actual,)))
            totals["stack_regions"] += 1

    for entry, middle, exit_count, endpoints in product((0, 5, 22), ((), (0,), (9, 1), (8, 2, 5)),
                                                        (0, 3, 11), (False, True)):
        counts = (entry, *middle, exit_count)
        actual = probe.count_region(counts, endpoints)
        expected = counts if endpoints else middle
        assert actual == (sum(expected), len(expected))
        digest.update(struct.pack("<2I", *actual))
        totals["measured_regions"] += 1

    for start, dry_run in product((0, 1, 3, MASK32), (False, True)):
        options = replace(DEFAULT_OPTIONS, region_start=start, dry_run=dry_run)
        probe.options(options)
        for fixture in product((False, True), (0, 1, 2, 3, 4, MASK32)):
            actual = probe.execute(*fixture)
            assert actual == region_decision(*fixture, options)
            digest.update(struct.pack("<I2B", *actual))
            totals["execution_decisions"] += 1
            totals["selected_regions"] += actual.mark_function
            totals["rewrite_calls"] += actual.rewrite
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
