"""Replay Intel's direct-callee lookup and exit collection for dependency analysis."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.false_dependencies import CalleeExit, false_dependency_callee_entry, false_dependency_callee_exit
from .audit_intel_false_dep_admission import CALL_FORM, EMPTY_KEY, FREE, METHODS as ADMISSION_METHODS
from .audit_intel_icp_call_candidates import RANGES as TABLE_RANGES
from .audit_intel_icp_callee_liveness import FIND_SYMBOL, RANGES as SYMBOL_RANGES, TARGET_SLOT
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, MARKER, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_matching import RANGES as BRANCH_RANGES
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_mispredict_admission import RANGES as LAST_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, OPCODE_COUNT, VTABLE, map_ranges


ARENA = 0x5560000
STATE, CONTEXT, CALLEE, EXTRA, BLOCKS, ALIASES, SYMBOL_MAP, ENTRY_MAP, ENTRY_TREE, EXPRESSION, TARGET, PRIMARY = (
    ARENA + offset for offset in (0, 0x100, 0x800, 0xD00, 0xE00, 0xE80, 0xF00, 0x1000, 0x1100, 0x1200, 0x1230, 0x1250)
)
CALLER_BLOCK, CALL, CALL_OPERANDS, CALL_MAP, CALLEE_BLOCKS, CODE, OPERANDS, RECORDS = (
    ARENA + offset for offset in (0x1300, 0x1450, 0x1480, 0x1500, 0x2000, 0x3000, 0x4000, 0x6000)
)
ENTRY_LABEL = ARENA + 0x1280
EMPTY_KEYS = (EMPTY_KEY, EMPTY_KEY - 0x1000)
LOCK, UNLOCK = 0x3B5EB8, 0x3B5EC8
EMPTY_PAIR = (0x1B6E8F0, 0x1B6E900)
RANGES = {
    "resolve_callee_and_record_exits": (CALL_FORM, 0x376EDC),
    **{name: SYMBOL_RANGES[name] for name in ("read_plain_symbol_reference", "find_function_for_symbol")},
    **{name: LAST_RANGES[name] for name in ("last_non_pseudo_instruction", "x86_is_pseudo")},
    **{name: BRANCH_RANGES[name] for name in ("is_indirect_jump", "descriptor_is_indirect_jump")},
    "callee_entry_ordinal": (0x296BC0, 0x296D6D),
    "entry_symbol_for_label": (0x29C6B0, 0x29C71D),
    "find_callee_record": (0x36B650, 0x36B6E7),
    "x86_return_classifier": (0x39A180, 0x39A18B),
    "descriptor_return_test": (0x2DB6D0, 0x2DB6EB),
    "tail_call_annotation": (0x30E470, 0x30E537),
    "jump_table_annotation": TABLE_RANGES["jump_table_address_annotation"],
    "find_return_instruction": (0x379A30, 0x379AE0),
    "insert_return_instruction": (0x379BA0, 0x379C51),
    "grow_return_map": (0x36B140, 0x36B292),
    "find_non_returning_block": (0x280AB0, 0x280B5E),
    "insert_non_returning_block": (0x352190, 0x35223B),
    "grow_non_returning_set": (0x27EB50, 0x27ED0D),
    "copy_return_map": (0x36AFF0, 0x36B070),
    "copy_non_returning_set": (0x36B550, 0x36B5EA),
    "find_callee_insertion_slot": (0x379440, 0x3794F7),
    "insert_callee_record": (0x379500, 0x379650),
    "grow_callee_map": (0x36B950, 0x36BA3C),
    "move_callee_records": (0x36B770, 0x36B950),
}
METHODS = (
    ADMISSION_METHODS[1], ADMISSION_METHODS[3], (VTABLE, TARGET_SLOT, FIND_SYMBOL),
    (VTABLE, 0x68, 0x39A110), (VTABLE, 0x40, 0x39A0E0), (ANALYSIS_VTABLE, 0x30, 0x2DB690),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + target
    for site, mnemonic, operands in (
        (0x376B61, "call", "0x2ffc00"), (0x376B77, "jne", "0x376ebe"), (0x376B88, "call", "0x36b650"),
        (0x376BAF, "cmp", "qword ptr [rcx + 0x18], rax"), (0x376C2B, "call", "0x2c4550"),
        (0x376C5A, "call", "qword ptr [rax + 0xe8]"), (0x376CBA, "call", "0x30e470"),
        (0x376CEB, "call", "0x30e7d0"), (0x376CF9, "cmp", "dword ptr [rsi + 0x30], r12d"),
        (0x376E02, "call", "0x379500"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, methods=METHODS, synthetic_inputs=["decoded caller and callee blocks", "symbol and entry maps",
                                                                 "callee auxiliary range and runtime services"])


class CalleeAdmissionProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (EMPTY_PAIR,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        for address, callback in ((LOCK, self.lock), (UNLOCK, self.unlock), (0x281280, self.allocate), (FREE, self.release)):
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.put(STATE, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(CALLEE + 0xA0, "2Q", CONTEXT, EXTRA)
        self.opcodes = {self.opcode_name(index): index for index in range(OPCODE_COUNT)}

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.locked = True
        self.lookups += 1

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.locked = False

    def seed_symbols(self, connected, secondary, variant):
        node = SYMBOL_MAP + 0x20
        self.put(CONTEXT + 0x2F0, "Q", SYMBOL_MAP)
        self.put(CONTEXT + 0x300, "Q", SYMBOL_MAP + 0x40)
        self.put(CONTEXT + 0x318, "Q", 0)
        endpoint = node if connected else SYMBOL_MAP
        self.put(SYMBOL_MAP + 0x40, "2Q", endpoint, endpoint)
        self.put(node + 8, "3Q", SYMBOL_MAP, TARGET, CALLEE)
        self.put(EXPRESSION, "B3xIQQ", 2, int(variant), 0, TARGET)
        self.put(CALLEE + 0x30, "QI", ALIASES, 1)
        self.put(ALIASES, "Q", PRIMARY if secondary else TARGET)
        self.put(CALLEE + 0xE0, "Q3I", ENTRY_MAP, int(secondary), 0, 8)
        for index in range(8):
            self.put(ENTRY_MAP + 16 * index, "2Q", EMPTY_KEY, 0)
        slot = ((ENTRY_LABEL ^ (ENTRY_LABEL >> 5)) >> 4) & 7
        if secondary:
            self.put(ENTRY_MAP + slot * 16, "2Q", ENTRY_LABEL, TARGET)
        put_address_tree(self, ENTRY_TREE, ((0, ENTRY_LABEL),))
        self.put(CALLEE + 0x2E0, "Q", ENTRY_TREE)

    def collect(self, program, *, resolution, known, auxiliary, zero_count):
        self.heap_cursor, self.allocations = HEAP, {}
        self.locked, self.lookups = False, 0
        self.seed_symbols(resolution != "missing", resolution == "secondary", resolution == "variant")
        self.put(EXTRA + 0x18, "2Q", EXTRA + 0x40, EXTRA + 0x40 + 8 * auxiliary)
        self.put(CALLEE + 0x3E0, "QII", BLOCKS, len(program), len(program))
        for index, (rows, successors, _) in enumerate(program):
            block, code = CALLEE_BLOCKS + 0x100 * index, CODE + 0x100 * index
            self.put(BLOCKS + index * 8, "Q", block)
            self.put(block, "2Q", code, code + len(rows) * 32)
            self.put(block + 0x30, "I", successors)
            self.put(block + 0x68, "2Q", CALLEE, ENTRY_LABEL if index == 0 else 0)
            for i, (opcode, operands) in enumerate(rows):
                self.put_instruction(code + 32 * i, OPERANDS + 512 * index + 64 * i, self.opcodes[opcode], 0, 0, operands)
        self.put(CALLER_BLOCK + 0x98, "Q", 0 if zero_count else 10_000)
        self.put_instruction(CALL, CALL_OPERANDS, self.opcodes["CALL64pcrel32"], 0, 0,
                             ((SYMBOL, EXPRESSION), (MARKER, 0), (IMMEDIATE, 11)))
        self.machine.mem_write(RECORDS, bytes(64 * 72))
        for index in range(64):
            self.put(RECORDS + 72 * index, "Q", EMPTY_KEY)
        slot = RECORDS + 72 * (((CALLEE ^ (CALLEE >> 5)) >> 4) & 63)
        old_site = CALL + 32
        if known:
            self.put(slot, "3Q", CALLEE, CALLER_BLOCK, old_site)
        self.put(CALL_MAP, "Q3I", RECORDS, int(known), 0, 64)
        result = self.call(CALL_FORM, ((UC_X86_REG_RCX, STATE), (UC_X86_REG_RDX, CALLER_BLOCK),
                                      (UC_X86_REG_R8, CALL), (UC_X86_REG_R9, CALL_MAP)), count=160_000) & 255
        assert result in (0, 1) and not self.locked
        key, block, site = self.get(slot, "3Q")
        expected_key = CALLEE if known or result and not zero_count else EMPTY_KEY
        assert key == expected_key
        assert block == (CALLER_BLOCK if key == CALLEE else 0)
        assert site == (old_site if known else CALL if key == CALLEE else 0)
        assert self.get(CALL_MAP, "Q3I") == (RECORDS, int(key == CALLEE), 0, 64)
        ret_map, ret_count, _, ret_capacity = self.get(slot + 0x18, "Q3I")
        exit_set, exit_count, _, exit_capacity = self.get(slot + 0x30, "Q3I")
        returns = tuple(sorted(pair for i in range(ret_capacity) if (pair := self.get(ret_map + 16 * i, "2Q"))[0] not in EMPTY_KEYS))
        exits = tuple(sorted(item for i in range(exit_capacity) if (item := self.get(exit_set + 8 * i, "Q")[0]) not in EMPTY_KEYS))
        assert (ret_count, exit_count) == (len(returns), len(exits))
        expected_allocations = {ptr: size for ptr, size in ((ret_map, ret_capacity * 16), (exit_set, exit_capacity * 8)) if ptr}
        assert self.allocations == expected_allocations
        return bool(result), self.lookups, returns, exits


def compare(image):
    probe = CalleeAdmissionProbe(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, admitted=0, symbol_lookups=0, recorded_callees=0, return_sites=0, non_returning_blocks=0)
    ret, nop, cfi = ("RET64", ()), ("NOOP", ()), ("CFI_INSTRUCTION", ((IMMEDIATE, 1),))
    tail = ("CALL64pcrel32", ((SYMBOL, EXPRESSION), (MARKER, 0), (IMMEDIATE, TAIL_CALL)))
    jump = ("JMP64r", ((REGISTER, 51),))
    table_jump = (jump[0], (*jump[1], (MARKER, 0), (IMMEDIATE, (3 << 56) | TARGET)))
    ret_block = ((ret, cfi), 0, dict(returns=True))
    shapes = (
        (), (ret_block,), (((nop,), 0, {}),), (((nop,), 1, {}),), (ret_block, ((nop,), 0, {}), ret_block),
        (ret_block, ((), 0, {})), (((cfi,), 0, {}),), (ret_block, ((tail,), 1, dict(tail_call=True))),
        (ret_block, ((jump,), 2, dict(indirect_branch=True))),
        (((table_jump,), 2, dict(indirect_branch=True, jump_table_address=TARGET)), ret_block),
        (((table_jump,), 0, dict(indirect_branch=True, jump_table_address=TARGET)),),
    )
    for (shape, program), (resolution, ordinal), known, auxiliary, zero_count in product(
        enumerate(shapes), (("primary", 0), ("secondary", 1), ("missing", None), ("variant", None)),
        (False, True), (False, True), (False, True),
    ):
        allowed = false_dependency_callee_entry(ordinal, known, auxiliary)
        returns, exits = [], []
        for index, (rows, successors, flags) in enumerate(program):
            last = next((i for i in reversed(range(len(rows))) if rows[i][0] != "CFI_INSTRUCTION"), None)
            exit_kind = false_dependency_callee_exit(successors, **(
                dict(has_instruction=last is not None, returns=False, tail_call=False,
                     indirect_branch=False, jump_table_address=0) | flags
            ))
            block = CALLEE_BLOCKS + 0x100 * index
            allowed &= exit_kind != CalleeExit.REJECT
            if exit_kind == CalleeExit.RETURN:
                returns.append((block, CODE + 0x100 * index + last * 32))
            if exit_kind == CalleeExit.NON_RETURNING:
                exits.append(block)
        expected = (zero_count or allowed, int(not zero_count), tuple(returns) if allowed and not zero_count else (),
                    tuple(exits) if allowed and not zero_count else ())
        actual = probe.collect(program, resolution=resolution, known=known, auxiliary=auxiliary, zero_count=zero_count)
        assert actual == expected, (shape, resolution, known, auxiliary, zero_count, actual, expected)
        digest.update(json.dumps((shape, resolution, known, auxiliary, zero_count, actual)).encode())
        totals["cases"] += 1
        totals["admitted"] += actual[0]
        totals["symbol_lookups"] += actual[1]
        totals["recorded_callees"] += actual[0] and not zero_count
        totals["return_sites"] += len(actual[2])
        totals["non_returning_blocks"] += len(actual[3])
    return dict(**totals, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
