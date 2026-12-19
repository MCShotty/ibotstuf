"""Replay Intel's de-vectorization and re-vectorization loop-pair selection."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_builders import OPCODE_INDEX, OPCODE_TEXT
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_jump_memory import RANGES as VECTOR_RANGES
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_inline_clone_worker import InlineCloneProbe, Row
from .audit_intel_mispredict_spill_exclusions import CLASS_COUNT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, INST, MC_INFO, OPCODE_COUNT, RETURN, VTABLE, map_ranges


DEVECTOR, REVECTOR = 0x390CC0, 0x394B20
DE_PAIR, RE_PAIR, RE_OVERSIZE = 0x3911CF, 0x395259, 0x39535E
REGISTER_INFO = 0x5D00000
METHODS = ((0x130, 0x39BF00), (0x138, 0x39D070), (0x158, 0x39D200), (0x398, 0x39D680))
OPTIONS = {
    "de-vector-size-filter": (0x220B620, 0x21562B, 0x21566B, 0),
    "de-vector-bb-size-threshold": (0x220B700, 0x21597B, 0x2159BB, 40),
    "de-vector-threshold": (0x220B8C0, 0x21585B, 0x21589B, 30_000),
    "de-vector-check-alo": (0x220B7E0, 0x215CC8, 0x215D08, 1),
    "re-vector-loop-size-threshold": (0x220BD20, 0x215DDB, 0x215E1B, 11),
    "re-vector-bb-size-threshold": (0x220BFC0, 0x215EFB, 0x215F3B, 100),
    "re-vector-threshold": (0x220BEE0, 0x21601B, 0x21605B, 30_000),
    "re-vector-check-alo": (0x220BE00, 0x216138, 0x216178, 1),
}
RANGES = {
    "select_devector_loop_pair": (DEVECTOR, 0x3912A0),
    "select_revector_loop_pair": (REVECTOR, 0x3953E9),
    "classify_excluded_vector_opcodes": (0x39BF00, 0x39D062),
    "classify_revector_exclusions": (0x39D070, 0x39D0CA),
    "recognize_vector_operand_class_and_mnemonic": (0x39D200, 0x39D3C8),
    "identify_arithmetic_family": (0x39D680, 0x39D8D8),
    "append_mnemonic_character": (0x34B60, 0x34CB3),
    "grow_pointer_vector": VECTOR_RANGES["grow_slot_vector"],
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
}
OPTION_CODE = {name: (name_site, value_site + (7 if "-alo" in name else 10))
               for name, (_, name_site, value_site, _) in OPTIONS.items()}
TABLES = ((0x307000, 0x30B000), (0x39D8D8, 0x39DB82))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES | OPTION_CODE)
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + target
    defaults = {}
    for name, (value_rva, name_site, value_site, value) in OPTIONS.items():
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)).decode("ascii") == name
        assert rip_target(instructions[value_site], 0) == value_rva and instructions[value_site].operands[1].imm == value
        defaults[name] = dict(rva=value_rva, value=value)
    for site, mnemonic, operands in (
        (0x390D2D, "cmp", "rcx, rax"), (0x390D38, "mov", "r8d, ecx"), (0x394B7C, "cmp", "rcx, rax"),
        (0x394B86, "mov", "edx, ecx"), (0x390E50, "cmp", "rax, 8"), (0x394C61, "cmp", "rax, 0x10"),
        (0x390FEE, "cmp", "qword ptr [r14 + 0x98], 0"), (0x39502A, "cmp", "rcx, qword ptr [r13 + 0x98]"),
        (0x3910EB, "cmp", "r15d, eax"), (0x3950D0, "cmp", "r12d, eax"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, options=defaults, builder_methods=METHODS,
                classifier_table_sha256={hex(start): hashlib.sha256(read_rva(image, start, stop - start)).hexdigest()
                                         for start, stop in TABLES},
                fixtures=["loop trees, block samples and decoded instructions", "allocation and C-locale string services"])


class VectorPairProbe(InlineCloneProbe):
    def __init__(self, image):
        super().__init__(image)
        self.heap_cursor, self.allocations = self.heap_base, {}
        handlers = ((0x172D390, self.length), (0x17097D0, self.is_lower))
        map_ranges(self.machine, image, (*RANGES.values(), *TABLES, *((site, site + 1) for site, _ in handlers)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8), (0x1753750, 0x1753760),
                                          (REG_CLASS_TABLE, REG_CLASS_TABLE + CLASS_COUNT * 32),
                                          (OPCODE_TEXT, OPCODE_INDEX + OPCODE_COUNT * 4)), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(REGISTER_INFO, 0x1000, UC_PROT_READ)
        self.machine.mem_map(0x220B000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(REGISTER_INFO + 0x18, "Q", REG_CLASS_TABLE)
        self.put(BUILDER + 0x60, "Q", REGISTER_INFO)
        self.put(MC_INFO, "3Q", DESCRIPTORS, OPCODE_INDEX, OPCODE_TEXT)
        self.registers, _, _ = decode_aliases(image)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for site, callback in handlers:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        for site in (DE_PAIR, RE_PAIR, RE_OVERSIZE):
            self.machine.hook_add(UC_HOOK_CODE, self.note_result, begin=site, end=site)

    def length(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, bytes(uc.mem_read(pointer, 64)).index(0))

    def is_lower(self, uc, address, size, data):
        char = uc.reg_read(UC_X86_REG_RCX) & 0xFF
        uc.reg_write(UC_X86_REG_RAX, 2 if ord("a") <= char <= ord("z") else 0)

    def note_result(self, uc, address, size, data):
        if address == DE_PAIR:
            raw = uc.reg_read(UC_X86_REG_R13), uc.reg_read(UC_X86_REG_R12)
        else:
            storage, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x60, "Q")
            raw = self.get(uc.reg_read(UC_X86_REG_R14), "Q")[0], self.get(storage, "Q")[0]
        self.pair = tuple(self.block_ids[block] for block in raw)
        uc.emu_stop()

    def opcode_classes(self, names):
        rows = {}
        cursor = self.heap_cursor
        for name in names:
            self.put(INST, "I", self.opcodes[name])
            rows[name] = tuple(self.call(method, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST)), count=20_000) & 0xFF
                               for _, method in METHODS)
            # The original routine frees its temporary mnemonic string before returning.
            self.heap_cursor = cursor
        return rows

    def make_loop(self, blocks, children):
        loop = self.reserve(0x48)
        if children:
            owned = self.reserve(8 * len(children))
            self.put(owned, f"{len(children)}Q", *children)
            self.put(loop + 8, "3Q", owned, owned + 8 * len(children), owned + 8 * len(children))
        owned = self.reserve(8 * len(blocks))
        self.put(owned, f"{len(blocks)}Q", *blocks)
        self.put(loop + 0x20, "3Q", owned, owned + 8 * len(blocks), owned + 8 * len(blocks))
        return loop

    def replay(self, method, weights, child_codes, shape, options):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.pair = None
        self.block_ids = {}
        function, context, state = (self.reserve(n) for n in (0x500, 0x480, 0x48))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(function + 0xA0, "Q", context)

        def block(weight, code):
            address = self.reserve(0xD0)
            self.put(address + 0x68, "Q", function)
            self.put(address + 0x98, "Q", weight)
            self.write_block_code(address, code, 0)
            self.block_ids[address] = len(self.block_ids)
            return address

        blocks = tuple(block(weight, code) for weight, code in zip(weights, child_codes, strict=True))
        extra = block(0, ())
        children = (self.make_loop(blocks[:1], ()), self.make_loop(blocks[1:2], ()))
        if shape == "nested":
            children = (children[0], self.make_loop(blocks[1:2], (children[1],)))
        elif shape == "wide":
            children = (self.make_loop((blocks[0], extra), ()), children[1])
        elif shape == "single":
            children = children[:1]
        parent = self.make_loop((*blocks, extra) if shape == "wide" else blocks, children)
        for name, (address, _, _, default) in OPTIONS.items():
            self.put(address, "B" if name.endswith("-alo") else "I", options.get(name, default))
        retained = self.allocations.copy()
        self.put(self.stack_pointer, "Q", RETURN)
        for register, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, state),
                                (UC_X86_REG_RDX, parent), (UC_X86_REG_R8, context)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(method, RETURN, count=500_000)
        stop = self.machine.reg_read(UC_X86_REG_RIP)
        if stop == RETURN:
            assert not self.machine.reg_read(UC_X86_REG_RAX) & 0xFF and self.pair is None
            assert self.allocations == retained
            return "rejected", self.pair
        assert stop in (DE_PAIR, RE_PAIR, RE_OVERSIZE) and self.pair is not None
        return ("overlong" if stop == RE_OVERSIZE else "paired"), self.pair


def compare(image):
    probe = VectorPairProbe(image)
    classifications = {
        "VADDPSYrr": (0, 0, 1, 12), "VADDSSrr": (0, 0, 0, 12), "VSUBPSYrr": (0, 0, 1, 10), "VSUBSSrr": (0, 0, 0, 10),
        "ADDPSrr": (0, 0, 1, 0), "ADDSSrr": (0, 0, 0, 0), "VMOVDQUYmr": (1, 0, 1, 0),
        "VPXORYrr": (0, 1, 1, 0), "VADDPSZrr": (0, 0, 1, 0), "VPADDDYrr": (0, 0, 1, 2),
        "NOOP": (0, 0, 0, 0), "MOV64rr": (1, 0, 0, 0), "MOVSSrr": (1, 0, 0, 0),
    }
    assert probe.opcode_classes(classifications) == classifications
    regs = {name: probe.registers.index(name) for name in ("RAX", "RCX", "XMM0", "XMM1", "YMM0", "YMM1")}

    def vector(opcode, width):
        first, second = regs[f"{width}MM0"], regs[f"{width}MM1"]
        return Row(opcode, 0x4000, ((REGISTER, first), (REGISTER, first), (REGISTER, second)))

    add = vector("VADDPSYrr", "Y")
    scalar = vector("VADDSSrr", "X")
    subtract = vector("VSUBSSrr", "X")
    legacy = vector("ADDPSrr", "X")
    move = Row("MOV64rr", 0x4010, ((REGISTER, regs["RAX"]), (REGISTER, regs["RCX"])))
    vector_store = Row("VMOVDQUYmr", 0x4020, ((REGISTER, regs["RAX"]), (IMMEDIATE, 1), (REGISTER, 0),
                                               (IMMEDIATE, 0), (REGISTER, 0), (REGISTER, regs["YMM0"])))
    cases = {
        "matching": ((add,), (scalar,)),
        "reverse": ((scalar,), (add,)),
        "different_arithmetic": ((add,), (subtract,)),
        "family_unknown": ((legacy,), (scalar,)),
        "unrelated_mov": ((add,), (move,)),
        "move_without_vector_arithmetic": ((vector_store,), (scalar,)),
        "xor_exclusion": ((vector("VPXORYrr", "Y"),), (scalar,)),
        "two_vector_blocks": ((add,), (vector("VSUBPSYrr", "Y"),)),
        "two_scalar_blocks": ((scalar,), (subtract,)),
    }
    weights = ((0, 30_000), (30_000, 0), (30_000, 30_000), (29_999, 30_001), (30_001, 29_999), (0, 29_999),
               (0, 0), (0, (1 << 32) + 16), (1 << 32, 30_000), (30_000, 1 << 32), (UNKNOWN_COUNT, 0))
    options = ({}, {"de-vector-size-filter": 2}, {"de-vector-size-filter": 3},
               {"de-vector-bb-size-threshold": 1, "re-vector-loop-size-threshold": 1},
               {"de-vector-check-alo": 0, "re-vector-check-alo": 0})
    totals, witnesses = Counter(), {}
    for method, samples, (fixture, code), shape, overrides in product(
        (DEVECTOR, REVECTOR), weights, cases.items(), ("pair", "single", "nested", "wide"), options,
    ):
        actual = probe.replay(method, samples, code, shape, overrides)
        expected = predict_pair(method, samples, code, shape, overrides, classifications)
        assert actual == expected, (method, samples, fixture, shape, overrides, actual, expected)
        kind = "devector" if method == DEVECTOR else "revector"
        totals.update(cases=1, **{f"{kind}_{actual[0]}": 1})
        if shape == "pair" and fixture == "matching" and not overrides:
            witnesses[f"{kind}_{samples[0]}_{samples[1]}"] = actual
    for size in (99, 100, 101):
        code = ((add,) * size, (scalar,))
        actual = probe.replay(REVECTOR, (30_001, 30_000), code, "pair", {})
        assert actual == predict_pair(REVECTOR, (30_001, 30_000), code, "pair", {}, classifications)
        totals.update(cases=1, **{f"revector_{actual[0]}": 1})
    return dict(comparison=dict(totals), opcode_examples=classifications, profile_witnesses=witnesses)


def predict_pair(method, weights, code, shape, overrides, classifications):
    de = method == DEVECTOR
    prefix = "de-vector" if de else "re-vector"

    def option(suffix):
        name = f"{prefix}-{suffix}"
        return overrides.get(name, OPTIONS[name][3])

    reject = "rejected", None
    count = len(weights) + int(shape == "wide")
    maximum = option("bb-size-threshold" if de else "loop-size-threshold")
    if count > maximum or de and option("size-filter") not in (0, count):
        return reject
    profile = 0
    for samples in weights:
        if samples > profile:
            profile = samples & 0xFFFFFFFF
    if profile < option("threshold") or shape in ("single", "nested") or de and shape == "wide":
        return reject

    if shape == "wide":
        weights = (*weights, 0)
        code = (*code, ())
        block_order = (0, 2, 1)
    else:
        block_order = (0, 1)

    def vector_instruction(row):
        excluded, re_excluded, vector, _ = classifications[row.opcode]
        return vector and not excluded and (de or not re_excluded)

    vector_blocks = tuple(i for i in block_order if any(vector_instruction(row) for row in code[i]))
    if de:
        hot_blocks = tuple(i for i in block_order if weights[i])
        if not vector_blocks or not hot_blocks or any(weights[i] for i in vector_blocks):
            return reject
        source, partner = vector_blocks[-1], hot_blocks[-1]
    else:
        if len(vector_blocks) != 1:
            return reject
        source, = vector_blocks
        partner = next(i for i in block_order if i != source)
        if len(code[source]) > option("bb-size-threshold"):
            return "overlong", (source, partner)
        if weights[source] < max(option("threshold"), weights[partner]):
            return reject
    if option("check-alo"):
        operations = {classifications[row.opcode][3] for row in code[source] if vector_instruction(row)} - {0}
        if not any(classifications[row.opcode][3] in operations for row in code[partner]):
            return reject
    return "paired", (source, partner)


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
