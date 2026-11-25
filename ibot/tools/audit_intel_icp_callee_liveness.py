"""Replay the original lookup and application of known callee register summaries."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RCX

from .audit_intel_icp_aggressive_index import EAX, RAX, RCX, RDX
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, LOCATION, MARKER, OPERANDS, SOURCE, SYMBOL
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_live_calls import ARGUMENT_ROOTS, CALL_ANALYSIS, RSP, SSP, TAIL_CALL, LiveCallProbe
from .audit_intel_icp_live_transfer import (
    ANALYSIS, ENTRY, EXIT, EXIT_WORDS, FIXTURES, PRESERVED_ROOTS, REGISTER_COUNT, RETURN_ROOTS, TRANSFER,
)
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


FIND_SYMBOL, FIND_FUNCTION, SUMMARY = 0x3A2B20, 0x2FFC00, 0x8223C0
TARGET_SLOT = 0x5D8
RANGES = {
    "read_plain_symbol_reference": (FIND_SYMBOL, 0x3A2B94),
    "find_function_for_symbol": (FIND_FUNCTION, 0x2FFD28),
    "select_summary_map": (SUMMARY, 0x822527),
    "select_map_for_clobbers": (0x822530, 0x822538),
    "select_map_for_uses": (0x35ECAA, 0x35ECB5),
}
SYMBOL_EXPR, TARGET, CALLEE, SYMBOL_MAP, PRIMARY, ALTERNATE, MASKS, QUERY, QUERY_WORDS = (
    FIXTURES + offset for offset in (0x700, 0x740, 0x780, 0x800, 0x900, 0xB00, 0xD00, 0xE00, 0xE60)
)
ALL_REGISTERS = frozenset(range(REGISTER_COUNT))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, VTABLE + TARGET_SLOT, 8))[0] == base + FIND_SYMBOL
    for site, mnemonic, operands in (
        (0x3A2B85, "cmp", "word ptr [rax + 4], 0"),
        (0x2FFCF1, "mov", "rbx, qword ptr [rax + 0x18]"),
        (0x82245C, "call", "0x2ffc00"), (0x822467, "je", "0x822507"),
        (0x822472, "mov", "r8, qword ptr [rbx + 8]"),
        (0x8224AC, "lea", "rdx, [rax + 0x28]"),
        (0x8224BA, "mov", "r8, qword ptr [rbx + 0x18]"),
        (0x8224F9, "lea", "rdx, [rcx + 0x28]"),
        (0x82250D, "call", "0x8227c0"),
        (0x822530, "mov", "r9b, 1"), (0x35ECAA, "mov", "r9b, 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, target_reference_method=(VTABLE, TARGET_SLOT, FIND_SYMBOL),
                synthetic_inputs=["symbol-to-function associations", "two callee summary maps",
                                  "register alias caches", "shared locks and CRT services"])


class CalleeLivenessProbe(LiveCallProbe):
    def __init__(self, image):
        super().__init__(image)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.put(VTABLE + TARGET_SLOT, "Q", FIND_SYMBOL)
        for address in (0x8224AC, 0x8224F9, 0x82250D):
            self.machine.hook_add(UC_HOOK_CODE, self.note_summary_path, begin=address, end=address)

    def lock(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) == BC + 0x328:
            assert not self.locked
            self.locked = True
            self.symbol_lookups += 1
        else:
            super().lock(uc, address, size, data)

    def unlock(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) == BC + 0x328:
            assert self.locked
            self.locked = False
        else:
            super().unlock(uc, address, size, data)

    def note_summary_path(self, uc, address, size, data):
        self.summary_paths.append(address)

    def seed_function_map(self, connected):
        sentinel, bucket, first, last = (SYMBOL_MAP + step * 0x20 for step in range(4))
        self.put(BC + 0x2F0, "Q", sentinel)
        self.put(BC + 0x300, "Q", bucket)
        self.put(BC + 0x318, "Q", 0)
        self.put(bucket, "QQ", last if connected else first, first)
        self.put(first + 8, "QQQ", last if connected else sentinel, TARGET + 8, CALLEE + 8)
        self.put(last + 8, "QQQ", sentinel, TARGET, CALLEE)

    def seed_summary(self, header, buffer, mask):
        keys = [(CALLEE + 8, 0)]
        if mask is not None:
            keys.insert(0, (CALLEE, 0))
        nodes = put_address_tree(self, header, keys, stride=0x90)
        self.put_mask(nodes[CALLEE + 8], buffer + 0x40, ALL_REGISTERS)
        if mask is not None:
            self.put_mask(nodes[CALLEE], buffer, mask)

    def check_summary(self, opcode, abi, resolution, primary, alternate, live):
        self.setup_call_analysis(abi)
        self.put(CALL_ANALYSIS + 0x10, "Q", CALL_ANALYSIS)
        self.put(CALL_ANALYSIS + 8, "Q", PRIMARY)
        self.put(CALL_ANALYSIS + 0x18, "Q", ALTERNATE)
        self.seed_function_map(resolution != "no_function")
        self.seed_summary(PRIMARY, MASKS, primary)
        self.seed_summary(ALTERNATE, MASKS + 0x80, alternate)
        self.put(SYMBOL_EXPR, "B3xIQQ", 2, int(resolution == "variant"), 0, TARGET)
        operands = ((SYMBOL, SYMBOL_EXPR),)
        if opcode == 0x797:
            operands += ((IMMEDIATE, 4), (MARKER, 0), (IMMEDIATE, TAIL_CALL))
        self.prepare_instruction(SOURCE, OPERANDS, opcode, operands)
        self.put_mask(EXIT, EXIT_WORDS, live)
        self.paths, self.summary_paths, self.symbol_lookups = [], [], 0
        assert self.invoke(TRANSFER, ANALYSIS, ENTRY, SOURCE, EXIT) == ENTRY
        assert not self.locked and self.symbol_lookups == (0 if resolution == "variant" else 2)
        resolved = resolution == "known"
        if resolved:
            expected_paths = [0x8224AC, 0x8224AC] if primary is not None else []
        else:
            expected_paths = [0x82250D, 0x82250D]
        assert self.summary_paths == expected_paths, (opcode, abi, resolution, self.summary_paths, expected_paths)

        preserved = set().union(*(self.use_aliases[reg] for reg in PRESERVED_ROOTS))
        returns = set().union(*(self.use_aliases[reg] for reg in RETURN_ROOTS))
        abi_preserved = preserved if abi else set()
        fallback = ALL_REGISTERS - abi_preserved
        mask = (primary or set()) if resolved else fallback
        modified = used = mask
        if mask | abi_preserved == ALL_REGISTERS:
            modified = returns | (fallback if abi else set())
            used = returns | set().union(*(self.use_aliases[reg] for reg in ARGUMENT_ROOTS))
        generated = set(used)
        if opcode == 0x797:
            generated.add(EFLAGS)
        else:
            generated |= self.use_aliases[RSP] | self.use_aliases[SSP]
            generated.discard(EFLAGS)
        expected = (set(live) - modified) | generated
        self.check_mask(ENTRY, expected)
        self.check_mask(EXIT, live)
        self.summary_paths = []
        self.put_mask(QUERY, QUERY_WORDS, ())
        self.invoke(SUMMARY, CALL_ANALYSIS, SOURCE, QUERY, 0)
        self.check_mask(QUERY, (alternate or set()) if resolved else fallback)
        if resolved:
            expected_query_paths = [0x8224F9] if alternate is not None else []
        else:
            expected_query_paths = [0x82250D]
        assert self.summary_paths == expected_query_paths
        return expected


def compare(probe):
    counts = dict(known=0, no_function=0, variant=0)
    cases = (
        ({RAX, EFLAGS, REGISTER_COUNT - 1}, {RCX, EFLAGS, 130}),
        ({RAX}, None), (None, {RDX}), (None, None), (ALL_REGISTERS, ALL_REGISTERS),
        (ALL_REGISTERS.difference(PRESERVED_ROOTS), set()),
        (ALL_REGISTERS.difference((*PRESERVED_ROOTS, EFLAGS)), set()),
    )
    examples = {}
    for aliases in (False, True):
        probe.seed_aliases(aliases, (*ARGUMENT_ROOTS, RSP, SSP))
        for abi, opcode, resolution, (primary, alternate), live in product(
            (False, True), (0x454, 0x797), counts, cases, ((), (RAX, EAX, REGISTER_COUNT - 1), (RDX, EFLAGS)),
        ):
            observed = probe.check_summary(opcode, abi, resolution, primary, alternate, live)
            counts[resolution] += 1
            if abi and opcode == 0x454 and not aliases and not live and primary is None and alternate is None:
                examples[resolution] = sorted(observed)
    return dict(cases=counts, no_summary_entry_example=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(CalleeLivenessProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
