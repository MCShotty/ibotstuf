"""Replay the x86 fragment emitter used by the split-size measurement."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_splitting import fragment_emission_offsets
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_size_accounting import RANGES as SIZE_RANGES
from .audit_intel_x86_emission import BACKEND, BACKEND_VTABLE, ENCODER, initialize_encoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, SUBTARGET, VTABLE, map_ranges


EMIT, INITIAL_DATA, SYMBOL_OFFSET = 0x7E20D0, 0xB94B10, 0x30C260
STREAM_VTABLE = 0x1D2BB80
ALIGN_BLOCKS, ALIGN_SECONDARY = 0x2223648, 0x2201808
RANGES = {
    "register_x86_elf_streamer": (0x2DFE5B, 0x2DFE62),
    "install_x86_elf_streamer_factory": (0x2DFEAE, 0x2DFEB5),
    "select_elf_streamer": (0x2EDBE2, 0x2EDC16),
    "install_x86_elf_streamer_vtable": (0x76CFC9, 0x76CFD3),
    "emit_fragment_from_function": (EMIT, 0x7E20F4),
    "emit_fragment_blocks": (0x7E2B50, 0x7E3207),
    "locate_first_fragment_block": SIZE_RANGES["locate_first_fragment_block"],
    "dereference_first_fragment_block": (0x2C2C90, 0x2C2C9F),
    "locate_fragment_block_end": SIZE_RANGES["locate_fragment_block_end"],
    "read_assembler_symbol_offset": SIZE_RANGES["read_assembler_symbol_offset"],
    "symbol_layout_address": SIZE_RANGES["symbol_layout_address"],
    "ensure_section_layout": SIZE_RANGES["ensure_section_layout"],
    "assembler_fragment_size": (0x30BCA0, 0x30C008),
    "skip_pseudo_instruction": (0x39A110, 0x39A12B),
    "is_cfi_instruction": (0x39A340, 0x39A347),
    "is_x86_nop": (0x308C50, 0x308C74),
    "classify_x86_nop": (0x39BA10, 0x39BA17),
    "read_nop_annotation": (0x30ED60, 0x30EDF2),
    "read_trap_marker": (0x39E5A0, 0x39E5B6),
    "stream_x86_instruction": (0x76CC00, 0x76CC69),
    "x86_pre_instruction": (0x76D5E0, 0x76D8B7),
    "x86_post_instruction": (0x76D910, 0x76DB64),
    "stream_instruction": (0xB92660, 0xB92A59),
    "append_encoded_instruction": (0x7CE5D0, 0x7CE825),
    "stream_label": (0x7CD240, 0x7CD284),
    "bind_label_to_fragment": (0xB91E70, 0xB91F39),
    "initialize_label_binding": (0x77E100, 0x77E27A),
    "release_pending_symbol_attributes": (0xB948A0, 0xB949AB),
    "register_assembler_symbol": (0x30CFB0, 0x30D01F),
    "stream_raw_bytes": (0xB92C00, 0xB92CB4),
    "stream_elf_alignment": (0x7CDCF0, 0x7CDD1E),
    "append_stream_bytes": (0x2AF1B0, 0x2AF21F),
    "stream_code_alignment": (0xB92E10, 0xB92E51),
    "append_alignment_fragment": (0xB92CC0, 0xB92E09),
    "create_data_fragment": (INITIAL_DATA, 0xB94BDF),
    "get_data_fragment": (0xB91CA0, 0xB91D37),
    "initialize_fragment": (0x328F30, 0x328F55),
    "observe_pending_line_entry": (0x551E50, 0x551F24),
    "observe_symbol_operands": (0x782AF0, 0x782BBF),
    "backend_align_branch_admission": (0x76D570, 0x76D594),
    "backend_force_relaxable_fragment": (0x76D5A0, 0x76D5D2),
    "backend_minimum_nop_size": (0x28E210, 0x28E216),
    "backend_default_alignment_size": (0x274520, 0x274523),
}
TABLES = ((0x308C74, 0x308C90), (0x30C008, 0x30C044), (0x1EDEDA4, 0x1EDEDA5))
METHODS = {
    VTABLE: {0x68: 0x39A110, 0xF8: 0x39BA10, 0x490: 0x39E5A0, 0x8F8: 0x39A340},
    STREAM_VTABLE: {0xC0: 0x7CD240, 0x1E8: 0xB92C00, 0x278: 0x7CDCF0, 0x280: 0xB92E10,
                    0x4B0: 0x76CC00, 0x518: 0x7CE5D0},
    BACKEND_VTABLE: {8: 0x76D570, 0x10: 0x76D5A0, 0x48: 0x274520, 0xA8: 0x28E210},
}

ARENA = 0x5780000
FUNCTION, CONTEXT, FORMAT, STREAM, ASM_CONTEXT, ASSEMBLER, SYMBOL_TABLE = (
    ARENA + offset for offset in (0, 0x500, 0xA00, 0xC00, 0x1000, 0x1C00, 0x2000)
)
FRAGMENT_STORAGE, STORAGE_END = ARENA + 0x4000, ARENA + 0xC000
SECTION_VTABLE, IS_CODE = ARENA + 0x2400, ARENA + 0x2500


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert rip_target(instructions[0x2DFE5B], 1) == 0x76CF50
    assert rip_target(instructions[0x76CFC9], 1) == STREAM_VTABLE
    assert struct.unpack("<I", read_rva(image, 0x2EDCE0, 4)) == (0x2EDBE2,)
    for table, slots in METHODS.items():
        for slot, target in slots.items():
            assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x7E20EA, "call", "0x7e2b50"), (0x7E2CAF, "call", "qword ptr [rax + 0x280]"),
        (0x7E2CC2, "call", "qword ptr [rax + 0xc0]"), (0x7E2D8A, "call", "qword ptr [rax + 0x68]"),
        (0x7E3187, "call", "qword ptr [rax + 0x4b0]"), (0x7CE77C, "call", "r10"),
        (0x7CD250, "call", "0xb91e70"), (0x76CC42, "call", "0xb92660"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, methods=METHODS, synthetic_inputs=["decoded x86 instructions and function layout",
                "initialized assembler state, x86-64 subtarget, and section classification",
                "runtime allocation and byte copy"])


class FragmentEmissionProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, TABLES, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0xC000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.machine.mem_write(IS_CODE, bytes.fromhex("b801000000c3"))
        self.put(SECTION_VTABLE + 8, "Q", IS_CODE)
        for page in {flag & -0x1000 for flag in (ALIGN_BLOCKS, ALIGN_SECONDARY, 0x22222B0)}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slots in METHODS.items():
            map_ranges(self.machine, image, tuple((table + slot, table + slot + 8) for slot in slots),
                       UC_PROT_READ, reuse_pages=True)
            for slot, target in slots.items():
                self.put(table + slot, "Q", target)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}

    def initialize(self, align_primary, align_secondary):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.machine.mem_write(ARENA, bytes(0x2300))
        self.machine.mem_write(FRAGMENT_STORAGE, bytes(STORAGE_END - FRAGMENT_STORAGE))
        self.machine.mem_write(BACKEND + 8, bytes(0x70))
        self.put(ALIGN_BLOCKS, "B", align_primary)
        self.put(ALIGN_SECONDARY, "B", align_secondary)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x380, "Q", FORMAT)
        self.put(CONTEXT + 0x3D0, "Q", SUBTARGET)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(FORMAT + 0x20, "I", 0x26)
        self.put(STREAM, "2Q", STREAM_VTABLE, ASM_CONTEXT)
        self.put(STREAM + 0x120, "Q", ASSEMBLER)
        self.put(ASM_CONTEXT + 0x150, "2Q", FRAGMENT_STORAGE, STORAGE_END)
        self.put(ASSEMBLER, "3Q", ASM_CONTEXT, BACKEND, ENCODER)
        self.put(ASSEMBLER + 0x38, "Q2I", SYMBOL_TABLE, 0, 96)

    def emit(self, fragments, *, align_primary=False, align_secondary=False):
        self.initialize(align_primary, align_secondary)
        blocks = tuple(self.reserve(0x100) for group in fragments for _ in group)
        block_vector = self.reserve(8 * len(blocks)) if blocks else 0
        if blocks:
            self.put(block_vector, f"{len(blocks)}Q", *blocks)
        layout = FUNCTION + 0x400
        self.put(layout + 0x10, "Q2I", block_vector, len(blocks), len(blocks))
        result, offset = [], 0
        for number, rows in enumerate(fragments):
            section, chain, fragment, begin, end = (self.reserve(n) for n in (0xA0, 0x18, 0x38, 0x28, 0x28))
            first = self.call(INITIAL_DATA, ((UC_X86_REG_RCX, ASM_CONTEXT),))
            self.put(first + 8, "Q", section)
            self.put(section, "2Q", SECTION_VTABLE, chain)
            self.put(section + 0x30, "B", 2)
            self.put(chain, "2Q", first, first)
            self.put(STREAM + 0x118, "Q", first)
            self.put(fragment, "Q3I", layout, number, offset, len(rows))
            group = blocks[offset:offset + len(rows)]
            labels = tuple(self.prepare_block(block, row) for block, row in zip(group, rows, strict=True))
            offset += len(rows)
            self.label(begin)
            self.call(EMIT, ((UC_X86_REG_RCX, STREAM), (UC_X86_REG_RDX, FUNCTION),
                             (UC_X86_REG_R8, fragment), (UC_X86_REG_R9, 1)), count=100_000)
            self.label(end)
            boundaries = tuple(
                self.call(SYMBOL_OFFSET, ((UC_X86_REG_RCX, ASSEMBLER), (UC_X86_REG_RDX, symbol)), count=20_000)
                for symbol in (begin, end, *labels)
            )
            result.append((boundaries, self.read_fragments(first)))
        return tuple(result)

    def prepare_block(self, block, row):
        alignment, limit, exception, instructions = row
        label = self.reserve(0x28)
        code = self.reserve(32 * len(instructions)) if instructions else 0
        for i, (opcode, operands) in enumerate(instructions):
            storage = self.reserve(16 * len(operands)) if operands else 0
            self.put_instruction(code + 32 * i, storage, self.opcodes[opcode], 0, 0, operands)
        self.put(block, "3Q", code, code + 32 * len(instructions), code + 32 * len(instructions))
        self.put(block + 0x70, "Q", label)
        self.put(block + 0x90, "2I", alignment, limit)
        self.put(block + 0x50, "I", int(exception == 1))
        self.put(block + 0xB0, "B", int(exception == 2))
        return label

    def label(self, symbol):
        self.put(symbol + 8, "I", 2)
        self.call(METHODS[STREAM_VTABLE][0xC0], ((UC_X86_REG_RCX, STREAM), (UC_X86_REG_RDX, symbol),
                                               (UC_X86_REG_R8, 0)), count=20_000)

    def read_fragments(self, fragment):
        rows = []
        while fragment:
            kind, = self.get(fragment + 0x1C, "B")
            offset, = self.get(fragment + 0x10, "Q")
            if kind == 0:
                power, code_align = self.get(fragment + 0x20, "2B")
                maximum, = self.get(fragment + 0x34, "I")
                assert code_align & 1
                rows.append((offset, 1 << power, maximum))
            else:
                assert kind == 1 and not self.get(fragment + 0x70, "I")[0]
                storage, length = self.get(fragment + 0x30, "2Q")
                rows.append((offset, bytes(self.machine.mem_read(storage, length)).hex()))
            fragment, = self.get(fragment, "Q")
        return tuple(rows)


def compare(image):
    probe = FragmentEmissionProbe(image)
    rax, rcx = ((REGISTER, probe.registers[name]) for name in ("RAX", "RCX"))
    instructions = {
        "m": ("MOV64rr", (rax, rcx), "4889c8"),
        "w": ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)), "48b80807060504030201"),
        "a": ("ADD64ri8", (rax, rax, (IMMEDIATE, -3)), "4883c0fd"),
        "n": ("NOOP", (), "90"), "r": ("RET64", (), "c3"), "v": ("VZEROUPPER", (), "c5f877"),
        "c": ("CFI_INSTRUCTION", ((IMMEDIATE, 0),), ""),
        "e": ("EH_LABEL", ((SYMBOL, 0),), ""), "p": ("PSEUDO_PROBE", ((IMMEDIATE, 17),), ""),
    }
    layouts = (
        ((),), (((0, 0, 0, ""),),), (((1, 0, 0, "cemar"), (1, 0, 2, "c")),),
        (((4, 0, 0, "m"), (12, 0, 0, "cna"), (16, 0, 0, "p"), (2, 0, 0, "r")),),
        (((1, 0, 0, "m"), (8, 4, 0, "n"), (16, 12, 0, "r")),
         ((1, 0, 0, "m"), (8, 5, 0, "n"), (16, 7, 0, "r"))),
        (((4, 1, 0, "wn"), (32, 9, 1, "n")), (), ((4, 0, 0, "r"),)),
        (((16, 0, 0, "wv"), (32, 0, 0, "ran"), (0, 0, 0, "c"), (8, 0, 0, "e")),
         ((1, 0, 0, "nmwnmwnmwnmwnmwnmw"), (4, 0, 0, "rv"))),
    )
    totals = Counter(cases=0, fragments=0, block_labels=0, encoded_bytes=0, skipped_pseudos=0,
                     exception_prefixes=0, alignment_records=0, padded_bytes=0, suppressed_padding=0)
    digest = hashlib.sha256()
    for (number, fragments), first_exception, primary, secondary in product(
        enumerate(layouts), (0, 1, 2), (False, True), (False, True),
    ):
        rows = tuple(tuple((align, limit, (exception or first_exception) if i == 0 else exception,
                            tuple(instructions[key][:2] for key in keys))
                           for i, (align, limit, exception, keys) in enumerate(group)) for group in fragments)
        observed = probe.emit(rows, align_primary=primary, align_secondary=secondary)
        for group, inputs, (labels, emitted) in zip(fragments, rows, observed, strict=True):
            codes = ["".join(instructions[key][2] for key in keys) for _, _, _, keys in group]
            trap = bool(inputs and inputs[0][2])
            expected_payload = ("cc" if trap else "") + "".join(codes)
            sizes = tuple((len(code) // 2, alignment, limit) for (alignment, limit, _, _), code in zip(group, codes, strict=True))
            end, positions = fragment_emission_offsets(sizes, align=primary or secondary, prefix_size=int(trap))
            previous_end = int(trap)
            expected_alignment = []
            for (size, alignment, limit), position in zip(sizes, positions, strict=True):
                if (primary or secondary) and alignment > 1:
                    boundary = 1 << (alignment.bit_length() - 1)
                    maximum = limit or boundary
                    expected_alignment.append((previous_end, boundary, maximum))
                    totals["suppressed_padding"] += (-previous_end) % boundary > maximum
                previous_end = position + size
            totals["skipped_pseudos"] += sum(not instructions[key][2] for _, _, _, keys in group for key in keys)
            payload = "".join(row[1] for row in emitted if len(row) == 2)
            block_alignment = [row for row in emitted if len(row) == 3]
            assert (labels, payload, block_alignment) == ((0, end, *positions), expected_payload, expected_alignment), (
                number, first_exception, primary, secondary, labels, emitted, end, positions,
            )
            totals["fragments"] += 1
            totals["block_labels"] += len(group)
            totals["encoded_bytes"] += len(payload) // 2
            totals["exception_prefixes"] += trap
            totals["alignment_records"] += len(block_alignment)
            totals["padded_bytes"] += end - len(payload) // 2
        totals["cases"] += 1
        digest.update(json.dumps((number, first_exception, primary, secondary, observed)).encode())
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
