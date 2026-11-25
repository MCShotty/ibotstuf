"""Replay the Intel writer's block alignment decisions and padding bytes."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RSI

from .audit_intel_function_data_emission import WRITER, FunctionDataEmissionProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


PLACE, PLACED = 0x155631, 0x155753
PAD, PADDED = 0x156BD8, 0x156F2C
OPTIONS_GLOBAL, DEFAULT_THRESHOLD = 0x22502B0, 32
NOP_TABLE = 0x1EC5C80
NOP_BYTES = tuple(bytes.fromhex(code) for code in (
    "", "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000",
    "0f1f8000000000", "0f1f840000000000", "660f1f840000000000", "662e0f1f840000000000",
))
RANGES = {
    "place_one_block": (PLACE, PLACED),
    "emit_block_padding": (PAD, PADDED),
    "configure_alignment_jump_threshold": (0x65D69, 0x65DC9),
    "install_option_objects": (0x67C4D, 0x67C9D),
    "construct_global_options": (0x1FED16, 0x1FED34),
    "publish_global_options": (0x1FED67, 0x1FED7C),
}
ARENA = 0x5300000
DESCRIPTOR, BLOCK, OPTIONS, THRESHOLD = (ARENA + offset for offset in (0, 0x100, 0x200, 0x600))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x156D96], 1) == OPTIONS_GLOBAL
    assert rip_target(instructions[0x1FED75], 0) == OPTIONS_GLOBAL
    assert rip_target(instructions[0x156EB4], 1) == NOP_TABLE + 9 * 15
    assert rip_target(instructions[0x156F0D], 1) == NOP_TABLE
    name = image.get_string_at_rva(rip_target(instructions[0x65D88], 1)).decode("ascii")
    assert name == "Settings::AlignerJmpNopSize"
    assert instructions[0x65D70].operands[1].imm == DEFAULT_THRESHOLD
    for site, mnemonic, operands in (
        (0x15568D, "jbe", "0x1556d0"), (0x155698, "test", "byte ptr [rbp + 0xc0], 1"),
        (0x1556AB, "jb", "0x155753"), (0x1556E8, "mov", "dword ptr [rdi + 0x90], 1"),
        (0x156D9D, "mov", "rax, qword ptr [rax + 0x220]"), (0x156DA4, "movsxd", "rax, dword ptr [rax + 0x30]"),
        (0x156DA8, "cmp", "rbx, rax"), (0x156E6A, "mov", "byte ptr [rbp + 0x2a0], 0xeb"),
        (0x65D69, "lea", "rsi, [rbp + 0x388]"), (0x65DC6, "mov", "qword ptr [rsi], rax"),
        (0x67C69, "mov", "rax, qword ptr [rbp + rsi*8 + 0x168]"),
        (0x67C88, "mov", "qword ptr [rdx + rsi*8], rax"), (0x1FED2F, "call", "0x61530"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    for length, code in enumerate(NOP_BYTES[1:], start=1):
        assert read_rva(image, NOP_TABLE + (length - 1) * 15, length) == code
    return dict(ranges=ranges, threshold_option=name, threshold_default=DEFAULT_THRESHOLD,
                nop_table_sha256=hashlib.sha256(read_rva(image, NOP_TABLE, 9 * 15 + 10)).hexdigest(),
                synthetic_inputs=["current block position, size and optional alignment flag",
                                  "previous placement and prior branch shortening flag", "writer byte vector"])


class BlockAlignmentProbe(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, ((NOP_TABLE, NOP_TABLE + 9 * 15 + 10),), UC_PROT_READ)
        self.put(OPTIONS_GLOBAL, "Q", OPTIONS)
        self.put(OPTIONS + 0x220, "Q", THRESHOLD)

    def place(self, running, previous, size, align, *, optional, shortened):
        self.put(BLOCK + 0x90, "2I", align, int(optional))
        self.put(DESCRIPTOR + 4, "II4x2Q", align, 0, size, previous)
        self.put(FRAME + 0xC0, "Q", int(shortened))
        self.run_span(PLACE, PLACED, ((UC_X86_REG_RDI, BLOCK), (UC_X86_REG_RSI, running),
                                      (UC_X86_REG_R12, DESCRIPTOR)))
        position, = self.get(DESCRIPTOR + 0x18, "Q")
        padding, = self.get(DESCRIPTOR + 8, "I")
        alignment, = self.get(BLOCK + 0x90, "I")
        assert self.machine.reg_read(UC_X86_REG_R13) == position
        return position, padding, alignment

    def pad(self, running, *, threshold, reserved):
        self.put(THRESHOLD + 0x30, "i", threshold)
        self.cursor, self.allocations = HEAP, {}
        self.diagnostics = []
        storage = self.reserve(reserved) if reserved else 0
        self.put(WRITER + 0x20, "3Q", storage, storage, storage + reserved)
        self.run_span(PAD, PADDED, ((UC_X86_REG_R13, running), (UC_X86_REG_RCX, DESCRIPTOR)))
        assert not self.diagnostics
        begin, end, capacity = self.get(WRITER + 0x20, "3Q")
        assert begin <= end <= capacity and self.machine.reg_read(UC_X86_REG_R13) == running + end - begin
        return bytes(self.machine.mem_read(begin, end - begin)) if end > begin else b""


def expected_position(running, previous, size, align, optional, shortened, effective_alignment=None):
    if effective_alignment is None:
        effective_alignment = align
    if align == 0:
        return running, 0, effective_alignment
    padding = (-running) % align
    if optional and padding > size:
        if running < previous and not shortened:
            return previous, padding, effective_alignment
        return running, 0, 1
    aligned = running + padding
    if aligned < previous and not shortened:
        return previous, 0, 1
    return aligned, padding, align if optional else effective_alignment


def compare(image):
    probe = BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    placement = suppressed = prior_position = 0
    for running, difference, size, align, optional, shortened in product(
        (0, 1, 10, 31, 32, 33, (1 << 32) - 1, (1 << 32) + 1), (-8, 0, 4, 64),
        (0, 4, 15, 64), (0, 1, 8, 16, 32), (False, True), (False, True),
    ):
        previous = max(0, running + difference)
        native = probe.place(running, previous, size, align, optional=optional, shortened=shortened)
        expected = expected_position(running, previous, size, align, optional, shortened)
        assert native == expected, (running, previous, size, align, optional, shortened, native, expected)
        placement += 1
        suppressed += align > 1 and native[2] == 1
        prior_position += align > 0 and native[0] == previous and previous > running + (-running) % align

    emitted, jumps, default_jumps = 0, 0, 0
    for size, threshold, reserve in product(range(130), (-1, 1, 9, DEFAULT_THRESHOLD, 129), (0, 0x100)):
        align = 1 << size.bit_length()
        running = 4 * align - size
        assert probe.place(running, 0, 128, align, optional=False, shortened=False) == (4 * align, size, align)
        data = probe.pad(running, threshold=threshold, reserved=reserve)
        jump = 0 <= threshold < size
        head = bytes((0xEB, size - 2)) if jump else b""
        full, remainder = divmod(size - len(head), 10)
        assert data == head + NOP_BYTES[10] * full + NOP_BYTES[remainder]
        decoded = list(decoder.disasm(data, running))
        assert sum(instruction.size for instruction in decoded) == size
        if jump:
            first = decoded.pop(0)
            assert first.mnemonic == "jmp" and int(first.op_str, 16) == running + size
        assert all(instruction.mnemonic == "nop" for instruction in decoded)
        emitted += 1
        jumps += jump
        default_jumps += jump and threshold == DEFAULT_THRESHOLD
    return dict(placement_cases=placement, suppressed_alignments=suppressed, retained_prior_positions=prior_position,
                byte_cases=emitted, short_jumps=jumps, default_short_jumps=default_jumps)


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
