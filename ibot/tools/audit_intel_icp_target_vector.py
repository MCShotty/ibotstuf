"""Replay Intel's legacy target-address guard builder for calls and tail calls."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_builders import RELATIVIZER, VTABLE
from .audit_intel_icp_index_vector import (
    CONTEXT, DESTINATIONS, FETCH, FETCH_LOAD, IMMEDIATE, INPUT, LOCATION, MARKER,
    OPERANDS, REGISTER, RESULT, RSP, SOURCE, SOURCE_COPY, SYMBOL, TARGETS, IndexVectorProbe,
)
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, map_ranges


TARGET_BUILDER = 0x3B03E0
TARGET_SLOT = 0x9A8
ANNOTATE = 0x2AA530
ANNOTATION_VALUES = INPUT + 0x1950
METHOD_TARGETS = INPUT + 0xC00
METHOD_ENTRIES = INPUT + 0xC20
MEMORY_TARGETS = INPUT + 0xE00
MEMORY_ENTRIES = INPUT + 0xE20
TAIL_CALL = 4 << 56
R10, R11 = 0x79, 0x7A
METHODS = {
    "promote_by_target": (VTABLE, TARGET_SLOT, TARGET_BUILDER),
    "transfer_uses_register": (VTABLE, 0x50, 0x3AE760),
    "is_call": (VTABLE, 0xE0, 0x39A130),
    "is_call_with_exception_handler": (VTABLE, 0x5C0, 0x39A1E0),
    "create_unconditional_branch": (VTABLE, 0x800, 0x3ADE10),
    "descriptor_is_call": (ANALYSIS_VTABLE, 0x38, 0x2DB6B0),
}
EXISTING_PAGES = {
    "target_builder": (TARGET_BUILDER, 0x3B18A0),
    "call_annotations": (0x30E2D0, 0x30ED00),
    "transfer_uses_register": (0x3AE760, 0x3AE796),
    "is_call_and_exception_handler": (0x39A130, 0x39A22D),
    "destroy_blocks": (0x39A3C0, 0x39A45C),
    "descriptor_is_call": (0x2DB6B0, 0x2DB6D0),
}
HELPERS = {
    "destroy_register_tree": (0x17A110, 0x17A13A),
    "destroy_register_nodes": (0x59C00, 0x59D20),
    "insert_register_node": (0x283AD0, 0x283D2B),
    "copy_instruction": (0x399270, 0x3992CE),
    "append_operand": (0x321780, 0x3217D0),
    "copy_instruction_into_vector": (0x351EE0, 0x351F32),
    "create_unconditional_branch": (0x3ADE10, 0x3ADE81),
    "append_annotation": (0x172C00, 0x172F30),
}


def observe(path, image):
    ranges = {
        "target_builder": EXISTING_PAGES["target_builder"],
        "is_register_transfer": EXISTING_PAGES["transfer_uses_register"],
        "unconditional_branch": HELPERS["create_unconditional_branch"],
    }
    instructions, decoded = observe_instruction_ranges(path, image, ranges)
    assert image.get_string_at_rva(rip_target(instructions[0x3B0A21], 1)) == b"NeedOriginalAddress"
    for site, mnemonic, operands in (
        (0x3B07D5, "mov", "dword ptr [r13 - 0x20], 0x82f"),
        (0x3B08FA, "mov", "dword ptr [r13 - 0x20], 0x9ee"),
        (0x3B0A4B, "call", "0x2aa530"),
        (0x3B0ACA, "call", "qword ptr [rax + 0x50]"),
        (0x3B0AD1, "mov", "dword ptr [r13 - 0x20], 0x4ff"),
        (0x3B0AE2, "mov", "eax, 0x4fe"),
        (0x3B1520, "call", "0x30e2d0"),
        (0x3B180D, "call", "qword ptr [rax + 0x800]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)

    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocated = {e.rva for group in image.DIRECTORY_ENTRY_BASERELOC for e in group.entries if e.type == 10}
    methods = {}
    base = image.OPTIONAL_HEADER.ImageBase
    for name, (table, slot, rva) in METHODS.items():
        assert table + slot in relocated
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + rva
        methods[name] = dict(vtable=table, slot=slot, rva=rva)
    mapped = {
        name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest())
        for name, (start, end) in {**EXISTING_PAGES, **HELPERS}.items()
    }
    return dict(ranges=decoded, methods=methods, mapped=mapped, original_address_annotation_rva=ANNOTATE)


class TargetVectorProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        for start, end in EXISTING_PAGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, HELPERS.values(), UC_PROT_READ | UC_PROT_EXEC)
        for table, slot, rva in METHODS.values():
            self.put(table + slot, "Q", rva)
        self.machine.mem_map(ANNOTATE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(ANNOTATE, b"\xc3")
        self.annotation_hook = self.machine.hook_add(UC_HOOK_CODE, self.request_original_address, begin=ANNOTATE, end=ANNOTATE)

    def request_original_address(self, uc, address, size, data):
        inst = uc.reg_read(UC_X86_REG_RDX)
        name, length = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        assert length == 19 and self.image.get_string_at_rva(name) == b"NeedOriginalAddress"
        assert self.instruction(inst)[0] == "MOV64ri"
        value = ANNOTATION_VALUES + len(self.annotation_values)
        self.put(value, "B", 0)
        self.annotation_values.append(value)
        uc.reg_write(UC_X86_REG_RAX, value)

    def run_targets(
        self, targets, fetch, relative, *, old_sequence=True, method_targets=(),
        index_register=0, memory_targets=(),
    ):
        self.prepare_inputs(index_register, targets, fetch)
        self.annotation_values = []
        end = METHOD_ENTRIES + 16 * len(method_targets)
        self.put(METHOD_TARGETS, "QQQ", METHOD_ENTRIES, end, end)
        for index, (symbol, addend) in enumerate(method_targets):
            self.put(METHOD_ENTRIES + 16 * index, "Qq", symbol, addend)
        end = MEMORY_ENTRIES + 8 * len(memory_targets)
        self.put(MEMORY_TARGETS, "QQQ", MEMORY_ENTRIES, end, end)
        for index, symbol in enumerate(memory_targets):
            self.put(MEMORY_ENTRIES + 8 * index, "Q", symbol)
        self.put(RSP + 0x28, "QQQQQ", METHOD_TARGETS, MEMORY_TARGETS, FETCH, int(old_sequence), CONTEXT)
        self.put(RELATIVIZER, "B", int(relative))
        original = {address: self.instruction(address) for address in (SOURCE, *fetch)}
        start, = self.get(VTABLE + TARGET_SLOT, "Q")
        assert self.call(start, (
            (UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, RESULT), (UC_X86_REG_R8, SOURCE), (UC_X86_REG_R9, TARGETS),
        ), count=30000) == RESULT
        assert {address: self.instruction(address) for address in original} == original
        assert not self.shortening_inputs
        assert all(self.get(address, "B") == (1,) for address in self.annotation_values)
        return self.result_blocks()

    def symbol_value(self, operand):
        kind, pointer = operand
        assert kind == SYMBOL
        kind, location, symbol = self.get(pointer, "B7xQQ")
        assert (kind, location) == (2, 0)
        return symbol


def check_transfers(probe, blocks, targets, fetch, *, tail, scratch=None, location=LOCATION):
    assert len(blocks) == 2 * len(targets) + (1 if tail else 2)
    assert blocks[0][0] == 0 and set(label for label, _ in blocks[1:]) == set(probe.labels)
    assert len(probe.labels) == len(blocks) - 1
    merge_label = blocks[-1][0] if not tail else None

    for index, (symbol, address) in enumerate(targets):
        branch = blocks[index * 2][1][-1]
        _, hot = blocks[index * 2 + 1]
        assert branch[:3] == ("JCC_1", 0, location) and branch[3][1:] == ((IMMEDIATE, 5),)
        assert probe.symbol_value(branch[3][0]) == blocks[index * 2 + 2][0]

        if scratch is None or symbol:
            transfer = "JMP_4" if tail else "CALL64pcrel32"
        else:
            transfer = "JMP64r" if tail else "CALL64r"
        assert hot[0][:3] == (transfer, 0, location)
        if symbol:
            assert probe.symbol_value(hot[0][3][0]) == symbol
        elif scratch is None:
            assert hot[0][3][0] == (IMMEDIATE, address)
        else:
            assert hot[0][3][0] == scratch
        if tail:
            assert hot[0][3][1:] == ((MARKER, 0), (IMMEDIATE, TAIL_CALL | 1))
        else:
            assert len(hot[0][3]) == 1
        if tail or index == 0:
            assert len(hot) == 1
        else:
            assert len(hot) == 2 and hot[1][:3] == ("JMP_1", 0, location)
            assert probe.symbol_value(hot[1][3][0]) == merge_label

    fallback_addresses = tuple(address for address in fetch if address != SOURCE) + (SOURCE,)
    fallback = tuple(probe.instruction(address) for address in fallback_addresses)
    observed_fallback = blocks[2 * len(targets)][1]
    if tail:
        assert observed_fallback == fallback
    else:
        assert blocks[-1][1] == ()
        assert observed_fallback[:-1] == fallback
        assert observed_fallback[-1][:3] == ("JMP_1", 0, location)
        assert probe.symbol_value(observed_fallback[-1][3][0]) == merge_label
    return [[inst[0] for inst in code] for _, code in blocks]


def check_address_load(probe, instruction, target, scratch, relative, *, location=LOCATION):
    symbol, address = target
    assert instruction[:3] == ("LEA64r" if relative else "MOV64ri", 0, location)
    operands = instruction[3]
    if relative:
        if (MARKER, 0) in operands:
            operands = operands[:operands.index((MARKER, 0))]
        assert operands[:4] == (scratch, (REGISTER, 0x3A), (IMMEDIATE, 1), (REGISTER, 0))
        assert operands[5:] == ((REGISTER, 0),)
        value = operands[4]
    else:
        assert len(operands) >= 2 and operands[0] == scratch
        assert len(operands) == 2 or operands[2] == (MARKER, 0)
        value = operands[1]
    if symbol:
        assert probe.symbol_value(value) == symbol
    else:
        assert value == (IMMEDIATE, address)


def compare_blocks(probe, blocks, targets, operands, fetch, *, tail, relative, location=LOCATION):
    registers = {value for kind, value in operands if kind == REGISTER}
    scratch = (REGISTER, R11 if R10 in registers else R10)
    opcodes = check_transfers(probe, blocks, targets, fetch, tail=tail, scratch=scratch, location=location)
    assert len(probe.annotation_values) == sum(bool(symbol) and not relative for symbol, _ in targets)
    compare_opcode = "CMP64rr" if len(operands) == 1 else "CMP64rm"

    for index, target in enumerate(targets):
        _, (load, comparison, _) = blocks[index * 2]
        check_address_load(probe, load, target, scratch, relative, location=location)
        assert comparison == (compare_opcode, 0, location, (scratch, *operands))
    return dict(scratch=scratch[1], blocks=opcodes)


def compare(probe):
    sources = (
        (0x455, 0x7A7, ((REGISTER, 0x33),)),
        (0x455, 0x7A7, ((REGISTER, R10),)),
        (0x452, 0x7A4, ((REGISTER, R10), (IMMEDIATE, 4), (REGISTER, 0x35), (IMMEDIATE, -96), (REGISTER, 0))),
        (0x452, 0x7A4, ((REGISTER, R11), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 112), (REGISTER, 0))),
    )
    symbol = DESTINATIONS
    target_lists = (
        ((0, 0x123456789ABC),),
        ((symbol, 0x1234),),
        ((symbol, 0x1234), (0, 0x6543210ABC), (symbol, 0x1234)),
    )
    fetch_patterns = ((), (SOURCE, FETCH_LOAD, SOURCE_COPY, SOURCE, FETCH_LOAD))
    probe.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x9EE, 1, LOCATION + 1,
                          ((REGISTER, R11), (IMMEDIATE, 0x12340000)))
    samples = {}
    counts = dict(calls=0, tail_calls=0, scratch_exhausted=0)
    cases = product(sources, target_lists, fetch_patterns, (False, True), (False, True))
    for (call, jump, operands), targets, fetch, tail, relative in cases:
        source_operands = operands + (((MARKER, 0), (IMMEDIATE, TAIL_CALL)) if tail else ())
        source = jump if tail else call
        for inst, data in ((SOURCE, OPERANDS), (SOURCE_COPY, OPERANDS + 0x200)):
            probe.put_instruction(inst, data, source, 0, LOCATION, source_operands)
        blocks = probe.run_targets(targets, fetch, relative)
        observed = compare_blocks(probe, blocks, targets, operands, fetch, tail=tail, relative=relative)
        counts["tail_calls" if tail else "calls"] += 1
        if targets == target_lists[-1] and fetch == fetch_patterns[-1] and operands == sources[2][2]:
            samples[f"{'tail' if tail else 'call'}_{'relative' if relative else 'absolute'}"] = observed

    for tail, relative in product((False, True), repeat=2):
        operands = ((REGISTER, R10), (IMMEDIATE, 4), (REGISTER, R11), (IMMEDIATE, 8), (REGISTER, 0))
        if tail:
            operands += ((MARKER, 0), (IMMEDIATE, TAIL_CALL))
        probe.put_instruction(SOURCE, OPERANDS, 0x7A4 if tail else 0x452, 0, LOCATION, operands)
        assert probe.run_targets(target_lists[-1], (), relative) == ()
        assert not probe.labels and not probe.annotation_values
        counts["scratch_exhausted"] += 1
    return dict(cases=counts, memory_transfer_examples=samples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(TargetVectorProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
