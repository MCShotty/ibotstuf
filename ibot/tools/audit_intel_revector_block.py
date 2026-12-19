"""Replay Intel's per-block re-vectorization from stride discovery through replacement."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_source_rewrite import RANGES as STORAGE_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore import ADD_SUB, RANGES as ARITHMETIC_RANGES, TABLES as ARITHMETIC_TABLES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vector_recipes import RecipeProbe, signed_value
from .audit_intel_vector_widening import WIDEN
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


REWRITE, STRIDE_SCAN, STRIDE_READY = 0x395A40, 0x395640, 0x395A71
IS_SUBTRACT = 0x39E360
RANGES = {
    "collect_block_strides": (STRIDE_SCAN, 0x39584C),
    "grow_stride_map": (0x395850, 0x395A32),
    "find_stride_slot": (0x397370, 0x397441),
    "rewrite_block": (REWRITE, 0x395CEA),
    "is_subtract": (IS_SUBTRACT, 0x39E367),
    **{name: ARITHMETIC_RANGES[name] for name in ("skip_add_or_subtract", "add_predicate", "subtract_predicate")},
    **{name: STORAGE_RANGES[name] for name in ("insert_instruction_range", "replace_instruction_range_storage",
                                               "copy_into_opened_slots", "move_range_to_new_slots",
                                               "free_temporary_instructions", "move_following_instructions")},
}
METHODS = ((0x168, ADD_SUB), (0x408, IS_SUBTRACT))
FIRST_IMMEDIATE_ROWS = frozenset(("ADD8ri", "ADD16ri8", "ADD32ri8", "ADD64ri8", "ADD64ri32", "ADD64rm", "SUB64ri8"))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x3956AD, "call", "qword ptr [rax + 0x168]"),
        (0x3956D5, "cmp", "byte ptr [r9 + rdx*8], 2"),
        (0x3956FA, "call", "qword ptr [rax + 0x738]"),
        (0x39572E, "neg", "r14"),
        (0x395819, "mov", "qword ptr [rax + 8], r14"),
        (0x395A6C, "call", "0x395640"),
        (0x395AD8, "call", "qword ptr [rax + 0x4d0]"),
        (0x395B06, "cmp", "byte ptr [r15 + rax*8], 1"),
        (0x395BBA, "call", "qword ptr [rax + 0x358]"),
        (0x395BCB, "je", "0x395ccb"),
        (0x395C4F, "call", "0x332430"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS,
                fixtures=["decoded basic block and owning function", "runtime allocation and byte copies"])


class RevectorBlockProbe(RecipeProbe):
    def __init__(self, image):
        super().__init__(image)
        tables = tuple((rva, rva + 4 + count) for name, (rva, _, _, count) in ARITHMETIC_TABLES.items()
                       if name in ("add_opcodes", "subtract_opcodes"))
        map_ranges(self.machine, image, (*RANGES.values(), *tables), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for site, callback in ((STRIDE_READY, self.note_strides), (WIDEN, self.note_recipe)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def note_strides(self, uc, address, size, data):
        storage, used, removed, capacity = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x40, "Q3I")
        entries = (self.get(storage + index * 16, "H6xq") for index in range(capacity))
        self.strides = {register: stride for register, stride in entries if register not in (0xFFFF, 0xFFFE)}
        assert used == len(self.strides) and removed == 0
        self.capacity = capacity

    def note_recipe(self, uc, address, size, data):
        instruction = uc.reg_read(UC_X86_REG_R8)
        stride, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x30, "q")
        self.visits.append((self.instruction(instruction)[2], stride))

    def rewrite(self, rows, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.visits = []
        context, owner, block = (self.reserve(size) for size in (0x480, 0x500, 0xD0))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(owner + 0xA0, "Q", context)
        self.put(block + 0x68, "Q", owner)
        self.write_block_code(block, rows, spare)
        status = self.call(REWRITE, ((UC_X86_REG_RCX, block), (UC_X86_REG_RDX, context)), count=100_000)
        assert status in (0, 1)
        return bool(status), self.read_block_code(block)


def model_strides(rows):
    strides = {}
    for row in rows:
        if row.opcode in FIRST_IMMEDIATE_ROWS:
            kind, register = row.operands[0]
            assert kind == REGISTER
            value = next(value for kind, value in row.operands if kind == IMMEDIATE)
            strides[register] = -value if row.opcode.startswith("SUB") else value
    return strides


def replacement(probe, row, stride):
    if row.opcode in ("ADD64ri8", "CMP32mi8", "CMP32ri8"):
        value = row.operands[-1][1] * 2
        return (row._replace(operands=(*row.operands[:-1], (IMMEDIATE, value))),)
    if row.opcode == "VADDPSYrr":
        return (row._replace(opcode="VADDPSZrr"),)
    if row.opcode == "JCC_1":
        return (row,)
    if row.opcode not in ("VADDPSYrm", "VMOVUPSYmr") or not stride:
        return ()
    if row.opcode == "VMOVUPSYmr":
        displacement = row.operands[3][1] * 2
        return (row._replace(opcode="VMOVUPSZmr", operands=(*row.operands[:3], (IMMEDIATE, displacement),
                                                          *row.operands[4:])),)
    scale = row.operands[3][1]
    displacement = row.operands[5][1] * 2
    low = row._replace(operands=(*row.operands[:5], (IMMEDIATE, displacement), *row.operands[6:]))
    if stride == 32 or ((stride * scale) & 0xFFFFFFFF) == 32:
        return (low._replace(opcode="VADDPSZrm"),)
    temporary = probe.register("YMM16")
    high = low._replace(opcode="VADDPSZ256rm", operands=(temporary, *low.operands[1:5],
                                                        (IMMEDIATE, displacement + stride), *low.operands[6:]))
    lane = low._replace(opcode="VINSERTI32x8Zrr", operands=(low.operands[0], low.operands[0], temporary, (IMMEDIATE, 1)))
    return low, high, lane


def model_block(probe, rows, strides):
    result, visits = [], []
    memory_forms = {"VADDPSYrm", "VMOVUPSYmr", "CMP32mi8", "ADD64rm", "ADD64mi8"}
    for index, row in enumerate(rows):
        stride = 0
        if row.opcode in memory_forms:
            stride = next((strides[reg] for kind, reg in row.operands if kind == REGISTER and reg in strides), 0)
        visits.append((row.location, stride))
        rewritten = replacement(probe, row, stride)
        if not rewritten:
            return (False, (*result, *rows[index:])), visits
        result.extend(rewritten)
    return (True, tuple(result)), visits


def compare(image):
    probe = RevectorBlockProbe(image)
    a, b, c, eax = map(probe.register, ("RAX", "RCX", "RDX", "EAX"))
    y0, y1, y2 = map(probe.register, ("YMM0", "YMM1", "YMM2"))

    def row(opcode, *operands):
        return Row(opcode, 0, operands, 0x40)

    def update(register, stride, opcode="ADD64ri8", input_register=None):
        return row(opcode, register, input_register or register, (IMMEDIATE, stride))

    def mem(scale=1, displacement=-72):
        return row("VADDPSYrm", y0, y1, *probe.memory(scale, displacement))

    vector_add = row("VADDPSYrr", y0, y1, y2)
    branch = row("JCC_1", (SYMBOL, EXPRESSION), (IMMEDIATE, 4))
    store = row("VMOVUPSYmr", *probe.memory(8, 15), y2)
    compare_row = row("CMP32mi8", *probe.memory(1, -72), (IMMEDIATE, 64))
    no_mapping = row("NOOP")
    examples = {
        "empty": (),
        "register_only": (vector_add,),
        "no_stride": (mem(),),
        "base_before_index": (mem(), update(b, 8), update(a, 32)),
        "index_without_base": (mem(4), update(b, 8)),
        "zero_base_precedes_index": (mem(4), update(a, 0), update(b, 8)),
        "distinct_def_and_use": (mem(2), update(a, 16, input_register=c)),
        "register_alias_ignored": (mem(), update(eax, 32, "ADD32ri8")),
        "register_update_has_no_immediate": (mem(), row("ADD64rr", a, a, b)),
        "memory_destination_defines_no_register": (mem(), row("ADD64mi8", *probe.memory(4, -72), (IMMEDIATE, 32))),
        "memory_source_scale_is_first_immediate": (mem(), row("ADD64rm", a, a, *probe.memory(8, 64))),
        "positive_subtract_overwrites_stride": (mem(), update(a, 32), update(a, 16, "SUB64ri8")),
        "negative_subtract_overwrites_stride": (mem(2), update(a, 32), update(a, -16, "SUB64ri8")),
        "add_overwrites_subtract": (mem(), update(a, 16, "SUB64ri8"), update(a, 32)),
        "partial_block_before_unsupported": (vector_add, update(a, 64), no_mapping, mem(), compare_row),
        "unsupported_first": (no_mapping, vector_add, update(a, 32)),
        "keeps_symbolic_branch": (mem(), update(a, 32), compare_row, branch),
        "wide_store_with_nonzero_stride": (store, update(a, -8)),
        "stride_immediate_wrap": (mem(), update(a, 64), compare_row),
        "displacement_wrap": (mem(1, 1 << 30), update(a, 32), compare_row),
    }
    aliases = tuple(
        update(probe.register(name), index + 1, opcode)
        for opcode, legacy, suffix in (
            ("ADD8ri", ("AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL"), "B"),
            ("ADD16ri8", ("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"), "W"),
            ("ADD32ri8", ("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"), "D"),
            ("ADD64ri8", ("RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"), ""),
        )
        for index, name in enumerate((*legacy, *(f"R{i}{suffix}" for i in range(8, 16))))
    )
    examples["grow_stride_map"] = (mem(), *aliases, update(a, 32))
    cases = list(examples.items())
    for scale, register, stride in product((1, 2, 4, 8), (a, b, c), (-128, -64, -8, 0, 4, 8, 16, 32, 63, 64, 127)):
        pair = mem(scale), update(register, stride)
        cases.extend(((None, pair), (None, pair[::-1])))
    totals, samples = Counter(), {}
    for (label, rows), spare in product(cases, (0, 8)):
        source = tuple(row._replace(location=0x4400 + i) for i, row in enumerate(rows))
        strides = model_strides(source)
        expected, visits = model_block(probe, source, strides)
        actual = probe.rewrite(source, spare)
        assert probe.strides == strides and probe.visits == visits, (label, source, probe.strides, strides, probe.visits, visits)
        assert actual == expected, (label, spare, actual, expected)
        success, result = actual
        totals.update(cases=1, successes=success, prefix_modified_on_failure=not success and result != source,
                      visited=len(visits), expanded_rows=len(result) - len(source), grown_maps=probe.capacity > 64)
        if label in ("stride_immediate_wrap", "displacement_wrap") and not spare:
            encoded = [probe.emit(inst) for inst in result]
            for inst, (decoded, _) in zip(result, encoded):
                if inst.opcode == "ADD64ri8":
                    assert decoded.operands[-1].imm == signed_value(inst.operands[-1][1], 8)
            if label == "stride_immediate_wrap":
                assert encoded[-2][0].operands[-1].imm == -128 and encoded[-1][0].operands[-1].imm == -128
            else:
                assert encoded[0][0].operands[-1].mem.disp == -(1 << 31)
        if label is not None and not spare:
            samples[label] = dict(succeeded=success, map_capacity=probe.capacity, stride_keys=len(strides),
                                  visits=[(location - 0x4400, stride) for location, stride in visits],
                                  output_opcodes=[row.opcode for row in result])
            if label in ("stride_immediate_wrap", "displacement_wrap"):
                samples[label]["emitted"] = [(inst.mnemonic, inst.op_str, raw) for inst, raw in encoded]
    return dict(totals=dict(totals), cases=samples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
