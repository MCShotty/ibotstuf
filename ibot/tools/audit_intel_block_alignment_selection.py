"""Replay Intel's profile-driven basic-block alignment on synthetic x86 functions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.alignment import AlignmentBlock, AlignmentOptions, select_block_alignments
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_aggressive_index import RAX, RCX
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import ENCODER, initialize_encoder
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, SUBTARGET, VTABLE, map_ranges


WORKER, SKIP_PSEUDO, READ_NOP_ANNOTATION = 0x398450, 0x39A110, 0x30ED60
FIND_SUCCESSOR, FIND_EDGE = 0x2C42C0, 0x2C4300
QUALITY_ONE = 0x1753EF8
PASS_CALLBACK, CALLBACK_TABLE = 0x398E80, 0x1B6EE90
OPTION_SITES = (
    ("block-alignment", 0x220C420, 0x21658B, 0x2165CB),
    ("align-blocks-min-size", 0x220C0A0, 0x21624B, 0x21628B),
    ("align-blocks-threshold", 0x220C260, 0x21636B, 0x2163AB),
    ("align-blocks-fall-through-threshold", 0x220C6C0, 0x2169CB, 0x216A0B),
)
CODE = {
    "select_profiled_block_alignment": (WORKER, 0x39878A),
    "find_preceding_block_successor_by_label": (FIND_SUCCESSOR, 0x2C42FF),
    "find_preceding_block_edge_profile": (FIND_EDGE, 0x2C433D),
    "is_pseudo_instruction": (SKIP_PSEUDO, 0x39A12B),
    "read_nop_length_annotation": (READ_NOP_ANNOTATION, 0x30EDF2),
}
RANGES = {
    **CODE,
    "dispatch_alignment_callback": (PASS_CALLBACK, 0x39900C),
    **{f"name_{name}": (label, label + 7) for name, _, label, _ in OPTION_SITES},
    **{f"initialize_{name}": (init, init + 10) for name, _, _, init in OPTION_SITES},
}
ARENA = 0x57E0000
CONTEXT, FUNCTION, STATS, UNRELATED_BLOCK = (ARENA + n for n in (0, 0x500, 0xA00, 0xB00))
INITIAL_ALIGNMENT = (8, 3)
INSTRUCTIONS = {
    "r": ("RET64", (), 1),
    "m": ("MOV64rr", ((REGISTER, RAX), (REGISTER, RCX)), 3),
    "a": ("ADD64ri8", ((REGISTER, RAX), (REGISTER, RAX), (IMMEDIATE, -3)), 4),
    "w": ("MOV64ri", ((REGISTER, RAX), (IMMEDIATE, 0x102030405060708)), 10),
    "n": ("NOOP", (), 1),
    "x": ("NOOP", ((MARKER, 0), (IMMEDIATE, (8 << 56) | 23)), 23),
    "p": ("CFI_INSTRUCTION", ((IMMEDIATE, 0),), 0),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    defaults = {}
    for (name, address, label, init), value in zip(OPTION_SITES, AlignmentOptions(), strict=True):
        assert image.get_string_at_rva(rip_target(instructions[label], 1)) == name.encode("ascii")
        assert rip_target(instructions[init], 0) == address and instructions[init].operands[1].imm == value
        defaults[name] = dict(rva=address, initializer=init, default=value)
    preferred_base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in ((VTABLE, 0x68, SKIP_PSEUDO), (CALLBACK_TABLE, 0x10, PASS_CALLBACK)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (preferred_base + target,)
    assert read_rva(image, QUALITY_ONE, 4) == struct.pack("<f", 1)
    for site, mnemonic, operands in (
        (0x3984A2, "cmp", "byte ptr [rdx + 0xf8], 0"),
        (0x398566, "jbe", "0x39870d"), (0x398585, "call", "0x2c42c0"),
        (0x398595, "call", "0x2c4300"), (0x3985AF, "jb", "0x398702"),
        (0x3985FA, "call", "0x30ed60"), (0x39867D, "call", "r10"),
        (0x3986F2, "mov", "dword ptr [r14 + 0x90], eax"),
        (0x3986F9, "mov", "dword ptr [r14 + 0x94], ecx"),
        (0x398753, "lock inc", "qword ptr [rax + 0x40]"), (0x398FB4, "call", "0x398450"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, defaults=defaults, synthetic_inputs=[
        "profile counts, quality, block layout, decoded instructions, and optional NOP-length annotations",
        "initialized x86 encoder context and pass counter",
    ])


class BlockAlignmentSelectionProbe(IndexVectorProbe):
    instruction_forms = INSTRUCTIONS

    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)
        map_ranges(self.machine, image, tuple(CODE.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((QUALITY_ONE, QUALITY_ONE + 4),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x68, "Q", SKIP_PSEUDO)
        self.put(CONTEXT + 0x3B0, "Q", ENCODER)
        self.put(CONTEXT + 0x3D0, "Q", SUBTARGET)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.opcodes = {token: opcodes[name] for token, (name, _, _) in self.instruction_forms.items()}

    def prepare_function(self, rows, count, quality, has_cfg):
        self.heap_cursor, self.allocations = self.heap_base, {}
        blocks = self.prepare_blocks(rows)
        vector = self.reserve(8 * len(blocks)) if blocks else 0
        if blocks:
            self.put(vector, f"{len(blocks)}Q", *blocks)
        self.put(FUNCTION + 0xF8, "B", has_cfg)
        self.put(FUNCTION + 0x1A8, "Qf", count, quality)
        self.put(FUNCTION + 0x410, "QI", vector, len(blocks))
        return blocks

    def prepare_blocks(self, rows):
        blocks = tuple(self.reserve(0x100) for _ in rows)
        for index, (block, (count, code, edge)) in enumerate(zip(blocks, rows, strict=True)):
            data = self.reserve(32 * len(code)) if code else 0
            self.put(block, "3Q", data, data + 32 * len(code), data + 32 * len(code))
            self.put(block + 0x70, "Q", block + 0xF0)
            self.put(block + 0x90, "2IQ", *INITIAL_ALIGNMENT, count)
            for i, token in enumerate(code):
                operands = self.instruction_forms[token][1]
                storage = self.reserve(16 * len(operands)) if operands else 0
                self.put_instruction(data + 32 * i, storage, self.opcodes[token], 0, 0, operands)
            if index and edge is not None:
                previous = blocks[index - 1]
                successors, profiles = self.reserve(16), self.reserve(32)
                self.put(successors, "2Q", UNRELATED_BLOCK, block)
                self.put(profiles, "4Q", UNKNOWN_COUNT, 0, edge, 0)
                self.put(previous + 0x28, "QI4xQI", successors, 2, profiles, 2)
        return blocks

    def choose(self, rows, count, quality, has_cfg, options, *, override_encoder=False, counter=19):
        blocks = self.prepare_function(rows, count, quality, has_cfg)
        self.set_block_options(options, counter)
        allocations = self.allocations.copy()
        self.call(WORKER, ((UC_X86_REG_RCX, STATS), (UC_X86_REG_RDX, FUNCTION),
                           (UC_X86_REG_R8, ENCODER if override_encoder else 0)), count=30_000)
        assert self.allocations == allocations
        return self.read_block_alignments(blocks)

    def set_block_options(self, options, counter):
        self.put(STATS + 0x40, "Q", counter)
        for (_, option, _, _), value in zip(OPTION_SITES, options, strict=True):
            self.put(option, "I", value)

    def read_block_alignments(self, blocks):
        return tuple(self.get(block + 0x90, "2I") for block in blocks), self.get(STATS + 0x40, "Q")[0]


def compare(image):
    probe = BlockAlignmentSelectionProbe(image)
    profiles = ((0, 1.0, True), (1, 1.0, True), (100, 1.0, True), (100, 0.9, True),
                (100, float("nan"), True), (100, 1.0, False), (UNKNOWN_COUNT, 1.0, True),
                (1 << 61, 1.0, True))
    fixtures = (
        (), ((11, "r", None),), ((20, "p", None),), ((1001, "", None),),
        ((0, "m", None), (10, "m", 0), (11, "m", 0), (UNKNOWN_COUNT, "w", 0), (1000, "m", None)),
        ((10, "r", None), (1001, "m", 101), (1009, "w", 101), (1010, "a", 101), (1011, "wr", 101)),
        ((1001, "", None), (1001, "nx", 200), (1001, "pmw", 100), (1001, "wwpx", None)),
        ((17, "pn", None), (17, "app", UNKNOWN_COUNT), (UNKNOWN_COUNT - 2, "mr", 1 << 63)),
    )
    settings = (AlignmentOptions(), AlignmentOptions(32, 1), AlignmentOptions(16, 4),
                AlignmentOptions(64, 16, 0, 1), AlignmentOptions(1, 0, 99, 0))
    totals = Counter(replays=0, blocks=0, selected=0, default_selections=0, selected_functions=0)
    digest = hashlib.sha256()
    for rows, (count, quality, has_cfg), options, override in product(fixtures, profiles, settings, (False, True)):
        blocks = tuple(AlignmentBlock(samples, tuple(INSTRUCTIONS[token][2] for token in code), edge)
                       for samples, code, edge in rows)
        decisions = select_block_alignments(blocks, count, quality, has_cfg, options)
        expected = tuple(INITIAL_ALIGNMENT if record is None else record for record in decisions)
        counter = UNKNOWN_COUNT if override else 19
        changed = sum(record is not None for record in decisions)
        actual, updated = probe.choose(rows, count, quality, has_cfg, options,
                                       override_encoder=override, counter=counter)
        assert actual == expected, (rows, count, quality, has_cfg, options, actual, expected)
        assert updated == (counter + bool(changed)) & UNKNOWN_COUNT
        for boundary, budget in actual:
            digest.update(struct.pack("<2I", boundary, budget))
        digest.update(struct.pack("<Q", updated))
        totals["replays"] += 1
        totals["blocks"] += len(rows)
        totals["selected"] += changed
        totals["selected_functions"] += bool(changed)
        totals["default_selections"] += changed if options == AlignmentOptions() else 0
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
