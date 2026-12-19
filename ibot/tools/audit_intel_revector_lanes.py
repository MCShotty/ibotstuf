"""Replay Intel's final re-vectorization lane initialization and loop result."""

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
    UC_X86_REG_R8, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDI, UC_X86_REG_RDX,
)

from .audit_intel_false_dep_register_reads import RANGES as REPEAT_RANGES
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_icp_live_state import RANGES as STATE_RANGES, STATE_TAG
from .audit_intel_icp_live_transfer import (
    LiveTransferProbe, MEMSET, METHODS as LIVE_METHODS, RANGES as LIVE_RANGES, REGISTER_COUNT, WORD_COUNT,
)
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_block import model_block, model_strides
from .audit_intel_revector_scalar_path import AFTER_ADJUST, ScalarPathProbe
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_register_aliases import LIST_ROW_SIZE, decode_aliases
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, RETURN, VTABLE, map_ranges


INITIALIZE_LANES, CLASS_PREDICATE = 0x396700, 0x3A78A0
USED_REGISTERS, LIVE_REGISTERS, ELIGIBLE_REGISTERS, DEFINITION, INSERTION = (
    0x3968C3, 0x396B3C, 0x396BB7, 0x396E18, 0x397043
)
ALIASES, ALIAS_MASKS, LIST_HEADERS, LIST_REGISTERS = 0x5E00000, 0x5E07000, 0x5E0D000, 0x5E10000
CLASS_INDICES = (128, 130)
RANGES = {
    "initialize_upper_lanes": (INITIALIZE_LANES, 0x3972A1),
    "test_widenable_register_classes": (CLASS_PREDICATE, 0x3A797E),
    "collect_instruction_register_reads": (0x310630, 0x31090A),
    "read_cached_register_alias_list": (0x784180, 0x7841E6),
    **{key: REPEAT_RANGES[key] for key in ("exact_repeat_prefix", "add_repeat_counter")},
    "has_annotation": (0x310A10, 0x310A6D),
    "read_instruction_live_state": STATE_RANGES["get_live_in_annotation"],
    **{key: LIVE_RANGES[key] for key in ("aliases", "is_call", "is_pseudo", "is_cfi", "descriptor_is_call",
                                        "fill_words", "union_bits", "copy_words", "assign_words")},
}
METHODS = ((0x338, CLASS_PREDICATE), (0x6A0, 0x310630), (0x3C0, 0x39E150), (0x658, 0x3A0190),
           *(LIVE_METHODS[key] for key in ("aliases", "is_call", "is_pseudo", "is_cfi")))
MASK_STAGES = (USED_REGISTERS, LIVE_REGISTERS, ELIGIBLE_REGISTERS)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x3968B4, "call", "qword ptr [rax + 0x6a0]"), (0x39694D, "call", "0x335250"),
        (0x396AD6, "btr", "rax, r8"), (0x396B8D, "call", "qword ptr [rax + 0x338]"),
        (0x396BE2, "call", "0x292080"), (0x396E76, "call", "0x784180"),
        (0x396EC2, "sub", "r15, 1"), (0x396FF7, "mov", "r14, qword ptr [r15 + 8]"),
        (0x397072, "mov", "byte ptr [rsp + 0x20], 1"), (0x39707A, "call", "qword ptr [rax + 0x358]"),
        (0x3970A4, "call", "0x332430"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    classes = {}
    for index in CLASS_INDICES:
        record = read_rva(image, REG_CLASS_TABLE + 32 * index, 32)
        address, = struct.unpack_from("<Q", record, 8)
        size, = struct.unpack_from("<H", record, 22)
        rva = address - image.OPTIONAL_HEADER.ImageBase
        classes[index] = dict(rva=rva, size=size, sha256=hashlib.sha256(read_rva(image, rva, size)).hexdigest())
    return dict(ranges=ranges, builder_methods=METHODS, eligible_class_masks=classes,
                fixtures=["decoded blocks and dominator links", "liveness analysis construction and per-instruction masks",
                          "register alias caches and runtime allocation"])


class LaneInitializationProbe(ScalarPathProbe):
    stop_stage = RETURN
    max_fill = 0x200

    def __init__(self, image):
        super().__init__(image)
        callbacks = ((MEMSET, self.fill), (0x81D070, self.skip_constructor), (0x821E80, self.skip_constructor),
                     (0x823440, self.cached_analysis), (0x35DAB0, self.annotate), (0x369AE0, self.keep_annotations))
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site, _ in callbacks)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for index in CLASS_INDICES:
            address = REG_CLASS_TABLE + index * 32
            bitmap, = self.get(address + 8, "Q")
            size, = self.get(address + 22, "H")
            rva = bitmap - image.OPTIONAL_HEADER.ImageBase
            map_ranges(self.machine, image, ((rva, rva + size),), UC_PROT_READ, reuse_pages=True)
            self.put(address + 8, "Q", rva)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        self.put(ANALYSIS_VTABLE + 0x38, "Q", LIVE_RANGES["descriptor_is_call"][0])
        self.machine.mem_map(ALIASES, 0x17000, UC_PROT_READ | UC_PROT_WRITE)
        _, self.aliases, _ = decode_aliases(image)
        self.put(BUILDER + 0x1A8, "Q", ALIASES)
        self.put(REGISTER_INFO + 8, "I", REGISTER_COUNT)
        self.put(REGISTER_INFO + 0xC8, "3Q", LIST_HEADERS, LIST_HEADERS + LIST_ROW_SIZE * REGISTER_COUNT,
                 LIST_HEADERS + LIST_ROW_SIZE * REGISTER_COUNT)
        cursor = LIST_REGISTERS
        for register, aliases in self.aliases.items():
            LiveTransferProbe.put_mask(self, ALIASES + 72 * register, ALIAS_MASKS + WORD_COUNT * 8 * register, aliases)
            values = (*sorted(aliases - {register}), register)
            end = cursor + 2 * len(values)
            self.put(cursor, f"{len(values)}H", *values)
            self.put(LIST_HEADERS + LIST_ROW_SIZE * register, "3Q", cursor, end, end)
            cursor = end
        assert cursor <= ALIASES + 0x17000
        for site, callback in callbacks:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.note_entry, begin=INITIALIZE_LANES, end=INITIALIZE_LANES)
        for site in (*MASK_STAGES, DEFINITION, INSERTION):
            self.machine.hook_add(UC_HOOK_CODE, self.note_lane_step, begin=site, end=site)

    def note_entry(self, uc, address, size, data):
        self.vector = uc.reg_read(UC_X86_REG_RCX)
        self.context = uc.reg_read(UC_X86_REG_RDX)
        self.analysis = self.reserve(0x90)
        self.put(self.analysis + 8, "IB", STATE_TAG, 1)
        self.put(self.analysis + 0x10, "Q", self.context)
        self.masks, self.definitions, self.insertion = {}, [], None

    def skip_constructor(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        assert self.allocations.pop(pointer) in (0xB0, 0x48)
        uc.reg_write(UC_X86_REG_RAX, 0)

    def cached_analysis(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.analysis)

    def fill(self, uc, address, size, data):
        LiveTransferProbe.fill(self, uc, address, size, data)

    def annotate(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.analysis
        start, end = self.get(self.vector, "2Q")
        for inst, live in zip(range(start, end, 32), self.live_masks, strict=True):
            owner, mask = self.reserve(0x50), self.reserve(WORD_COUNT * 8)
            LiveTransferProbe.put_mask(self, owner + 8, mask, live)
            operands, count = self.get(inst + 0x10, "QI")
            expanded = self.reserve(16 * (count + 2))
            if count:
                self.machine.mem_write(expanded, bytes(self.machine.mem_read(operands, 16 * count)))
            self.put(expanded + 16 * count, "B7xQB7xQ", MARKER, 0, IMMEDIATE, (STATE_TAG << 56) | owner)
            if operands and operands != inst + 32:
                self.allocations.pop(operands)
            self.put(inst + 0x10, "QII", expanded, count + 2, count + 2)

    def keep_annotations(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.analysis

    def note_lane_step(self, uc, address, size, data):
        if address == DEFINITION:
            inst = uc.reg_read(UC_X86_REG_RDI)
            self.definitions.append(self.get(inst + 8, "Q")[0])
        elif address == INSERTION:
            pending, end = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x80, "2Q")
            if pending != end:
                self.insertion = self.blocks.index(uc.reg_read(UC_X86_REG_R15)), uc.reg_read(UC_X86_REG_R14) + 1
        else:
            frame = uc.reg_read(UC_X86_REG_RBP)
            storage, count = self.get(frame + 0x88, "QI")
            assert count == WORD_COUNT
            values = self.get(storage, f"{count}Q")
            self.masks[address] = {reg for reg in range(REGISTER_COUNT) if values[reg // 64] & (1 << (reg % 64))}

    def initialize(self, bodies, live_masks, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.visits, self.live_masks = [], live_masks
        context, function, tree = (self.reserve(size) for size in (0x480, 0x500, 0x80))
        self.blocks = tuple(self.reserve(0xD0) for _ in bodies)
        self.put(context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        self.put(function + 0xA0, "Q", context)
        nodes = tuple(self.reserve(0x50) for _ in bodies)
        for index, (node, block, rows) in enumerate(zip(nodes, self.blocks, bodies, strict=True)):
            self.put(node, "QQI", block, nodes[index - 1] if index else 0, index)
            self.put(block + 0x68, "Q", function)
            self.write_block_code(block, rows, spare)
        MispredictRegionProbe.seed_map(self, tree + 0x18, tuple(zip(self.blocks, nodes, strict=True)), 16)
        self.call(INITIALIZE_LANES, ((UC_X86_REG_RCX, self.blocks[-1]), (UC_X86_REG_RDX, context),
                                    (UC_X86_REG_R8, tree)), count=200_000)
        return tuple(self.read_block_code(block) for block in self.blocks)


def lane_rows(probe, definition):
    dest = definition.operands[0]
    name = probe.registers[dest[1]]
    insert = (dest, dest, dest, (IMMEDIATE, 1))
    if name.startswith("XMM"):
        return Row("VINSERTI128rr", 0, insert), Row("VINSERTI32x8Zrr", 0, insert)
    if name.startswith("YMM"):
        return (Row("VINSERTI32x8Zrr", 0, insert),)
    return ()


def model_lanes(probe, blocks, eligible):
    gather = set(eligible)
    definitions = []
    producers = {"VADDPSrr", "VADDPSYrr", "VADDPSZrr", "MOV64rr"}
    for rows in reversed(blocks):
        for row in reversed(rows[1:]):
            if row.opcode in producers:
                matches = sorted(gather & probe.aliases[row.operands[0][1]])
                if matches:
                    definitions.append(row)
                    gather -= probe.aliases[matches[0]]
    for block in reversed(range(len(blocks))):
        rows = blocks[block]
        if any(row.opcode == "CALL64r" or (row.opcode in producers and eligible & probe.aliases[row.operands[0][1]])
               for row in rows[:-1]):
            insertion = next((index + 1 for index in reversed(range(1, len(rows))) if rows[index].opcode != "JMP_1"), None)
            if insertion is None:
                return blocks, definitions, None
            inserts = tuple(row for definition in definitions for row in lane_rows(probe, definition))
            return (*blocks[:block], (*rows[:insertion], *inserts, *rows[insertion:]), *blocks[block + 1:]), definitions, (
                (block, insertion) if definitions else None)
    return blocks, definitions, None


def compare(image):
    probe = LaneInitializationProbe(image)
    probe.heap_cursor, probe.allocations = probe.heap_base, {}
    eligible_names = {f"{width}MM{index}" for width in "XY" for index in range(16)}
    for register, name in enumerate(probe.registers):
        status = probe.call(CLASS_PREDICATE, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, register),
                                              (UC_X86_REG_R8, REGISTER_INFO)), count=500)
        assert status in (0, 1) and bool(status) == (name in eligible_names)
    eligible_registers = {probe.register(name)[1] for name in eligible_names}
    assert not probe.allocations

    def registers(*names):
        return tuple(map(probe.register, names))

    y_def = Row("VADDPSYrr", 0, registers("YMM1", "YMM1", "YMM0"))
    x_def = Row("VADDPSrr", 0, registers("XMM2", "XMM2", "XMM1"))
    z_def = Row("VADDPSZrr", 0, registers("ZMM2", "ZMM2", "ZMM0"))
    call = Row("CALL64r", 0, registers("RAX"))
    nop = Row("NOOP", 0)
    jump = Row("JMP_1", 0, ((SYMBOL, EXPRESSION),))
    vector = (
        Row("VADDPSZrr", 0x4900, registers("ZMM0", "ZMM1", "ZMM2")),
        Row("VMULPSZrr", 0x4901, registers("ZMM0", "ZMM1", "ZMM2")),
    )
    used = set(register for _, register in registers("MXCSR"))
    for _, register in registers("ZMM1", "ZMM2"):
        used.update(probe.aliases[register])
    ordinary_live = {register for _, register in registers("YMM1", "XMM2", "YMM2", "ZMM0", "RAX")}
    partial_live = ordinary_live - probe.aliases[probe.register("YMM1")[1]]
    shapes = {
        "single_dominator": ((nop, y_def, x_def, jump),),
        "skips_first_definition": ((y_def, x_def, jump),),
        "nearest_dominator": ((nop, y_def, jump), (nop, x_def, jump)),
        "nearest_call": ((nop, y_def, x_def, jump), (call, nop, jump)),
        "sole_instruction_dominator": ((nop, y_def, jump), (x_def,)),
        "already_wide_definition": ((nop, z_def, y_def, jump),),
        "no_anchor": ((nop, nop, jump),),
    }
    live_cases = {"live_throughout": (ordinary_live, ordinary_live), "dead_on_second": (ordinary_live, partial_live),
                  "unused": (set(), set()), "wide_only": (used - eligible_registers, used - eligible_registers)}
    totals, witnesses = Counter(tested_registers=len(probe.registers), eligible_registers=len(eligible_registers)), {}
    for (shape, dominators), (label, live), spare in product(shapes.items(), live_cases.items(), (0, 8)):
        blocks = tuple(tuple(row._replace(location=0x5000 + block * 0x100 + i) for i, row in enumerate(rows))
                       for block, rows in enumerate(dominators))
        filtered = used.intersection(*live)
        eligible = filtered & eligible_registers
        expected, definitions, insertion = model_lanes(probe, blocks, eligible)
        output = probe.initialize((*blocks, vector), live, spare)
        assert (output[:-1], probe.definitions, probe.insertion) == (expected, [r.location for r in definitions], insertion), (
            shape, label, spare, output[:-1], expected, probe.definitions, probe.insertion)
        assert probe.masks == {USED_REGISTERS: used, LIVE_REGISTERS: filtered, ELIGIBLE_REGISTERS: eligible}
        assert tuple(row._replace(operands=row.operands[:-2]) for row in output[-1]) == vector
        inserted = tuple(row for rows in output[:-1] for row in rows if row.location == 0)
        emitted = []
        for row in inserted:
            decoded, raw = probe.emit(row)
            assert decoded.mnemonic in ("vinserti128", "vinserti32x8") and decoded.operands[-1].imm == 1
            emitted.append((decoded.mnemonic, decoded.op_str, raw))
        totals.update(cases=1, definitions=len(definitions), inserted_instructions=len(inserted), emitted=len(emitted))
        if not spare and label in ("live_throughout", "dead_on_second"):
            witnesses[f"{shape}/{label}"] = dict(registers=sorted(probe.registers[i] for i in eligible),
                                                definitions=[row.location for row in definitions],
                                                placement=insertion, emitted=emitted)

    preheader = tuple(row._replace(location=0x5400 + index) for index, row in enumerate(shapes["single_dominator"][0]))
    rax, = registers("RAX")
    vector_input = (
        Row("VADDPSYrr", 0x5500, registers("YMM0", "YMM1", "YMM2")),
        Row("ADD64ri8", 0x5501, (rax, rax, (IMMEDIATE, 32))),
        Row("VMOVUPSYmr", 0x5502, (*probe.memory(1, 0), *registers("YMM0"))),
    )
    scalar = (Row("VADDSSrr", 0x5600, registers("XMM0", "XMM1", "XMM2")),)
    probe.live_masks = (ordinary_live,) * len(vector_input)
    result = probe.replay((preheader, vector_input, scalar), (None, 0, 0), 8)
    assert probe.status == 1 and probe.get(probe.state + 0x10, "I") == (1,)
    assert probe.stages[-1] == AFTER_ADJUST
    expected, _, insertion = model_lanes(probe, (preheader,), ordinary_live & eligible_registers)
    assert result[0] == expected[0] and result[2] == scalar
    rewritten, _ = model_block(probe, vector_input, model_strides(vector_input))
    assert rewritten == (True, tuple(row._replace(operands=row.operands[:-2]) for row in result[1]))
    witnesses["integrated"] = dict(result=probe.status, loop_counter=1, placement=insertion,
                                   preheader_opcodes=[row.opcode for row in result[0]],
                                   vector_opcodes=[row.opcode for row in result[1]])
    return dict(totals=dict(totals), samples=witnesses)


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
