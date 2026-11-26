"""Replay Intel's re-vectorization adjustments to sibling blocks and the loop preheader."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_aggressive_index import REGISTER_DATA, REGISTER_DESCS, SUPER_REGISTERS
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_inline_candidates import RANGES as STACK_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_admission import LATE_REWRITE, RevectorAdmissionProbe
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_vector_recipes import signed_value
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


ADJUST, PREHEADER, AFTER_ADJUST = 0x396020, 0x292850, 0x3953A4
METHODS = ((0x170, 0x39BD90), (0x178, 0x39BDA0), (0x318, 0x3A7260), (0x538, 0x3A1050))
RANGES = {
    "adjust_other_loop_blocks": (ADJUST, 0x3964C5),
    "find_unique_loop_preheader": (PREHEADER, 0x29291B),
    "find_loop_membership": (0x291AB0, 0x291B2D),
    "is_and_family": (0x39BD90, 0x39BD97),
    "select_and_opcode": (0x308090, 0x3080BF),
    "promote_immediate_encoding": (0x39BDA0, 0x39BE47),
    "end_of_memory_operands": (0x3A7260, 0x3A7287),
    "register_units_overlap": (0x784EB0, 0x784FC0),
    "stack_pointer": STACK_RANGES["stack_pointer_register"],
}
LONG_IMMEDIATE = {"ADD32ri8": "ADD32ri", "ADD64ri8": "ADD64ri32"}
STACK_POINTERS = {"SP", "ESP", "RSP", "SPL"}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x3960E1, "call", "0x292850"), (0x396164, "cmp", "rdi, r15"),
        (0x39620F, "cmp", "r8, 0x1f"), (0x39621F, "cmp", "r8, -0x20"),
        (0x396235, "and", "rcx, r8"), (0x39626B, "not", "rcx"),
        (0x39636E, "call", "0x784eb0"), (0x396391, "call", "qword ptr [rax + 0x178]"),
        (0x3963FB, "cmp", "qword ptr [rcx + rsi + 8], 0x20"),
        (0x2928C6, "cmp", "rbx, rsi"), (0x2928EC, "lea", "rcx, [rax + 8]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    table = read_rva(image, 0x3080C0, 4 + 156)
    assert table == struct.pack("<I", 0x3080B9) + bytes(156)
    return dict(ranges=ranges, builder_methods=METHODS, and_opcodes=dict(first=0x2EA, count=156,
                                                                       table_sha256=hashlib.sha256(table).hexdigest()),
                fixtures=["decoded loop and predecessor vectors", "x86 register descriptors and units",
                          "runtime allocation and prior loop inputs for the integrated replay"])


class ScalarPathProbe(RevectorAdmissionProbe):
    stop_stage = AFTER_ADJUST

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, REGISTER_DATA, UC_PROT_READ, reuse_pages=True)
        self.put(REGISTER_INFO, "Q", REGISTER_DESCS)
        self.put(REGISTER_INFO + 0x30, "Q", SUPER_REGISTERS)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        self.machine.hook_add(UC_HOOK_CODE, self.note_stage, begin=AFTER_ADJUST, end=AFTER_ADJUST)
        self.machine.hook_add(UC_HOOK_CODE, self.set_register_context, begin=ADJUST, end=ADJUST)

    def set_register_context(self, uc, address, size, data):
        context = uc.reg_read(UC_X86_REG_R8)
        self.put(context + 0x3F0, "Q", REGISTER_INFO)

    def pointer_vector(self, slot, blocks):
        storage = self.reserve(8 * len(blocks)) if blocks else 0
        if blocks:
            self.put(storage, f"{len(blocks)}Q", *blocks)
        self.put(slot, "Q2I", storage, len(blocks), len(blocks))

    def adjust(self, rows, shape):
        self.heap_cursor, self.allocations = self.heap_base, {}
        context, loop = self.reserve(0x480), self.reserve(0x70)
        vector, sibling, preheader, other = blocks = tuple(self.reserve(0xD0) for _ in range(4))
        self.put(context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        owned = self.reserve(16)
        self.put(owned, "2Q", vector, sibling)
        self.put(loop + 0x20, "3Q", owned, owned + 16, owned + 16)
        self.put(loop + 0x38, "QQII", owned, owned, 0, 2)
        predecessors = {
            "no_predecessor": (), "inside_only": (sibling,), "one_external": (sibling, preheader),
            "repeated_external": (preheader, sibling, preheader), "two_external": (preheader, other, sibling),
            "no_preheader_successor": (sibling, preheader), "two_preheader_successors": (sibling, preheader),
        }
        self.pointer_vector(vector + 0x18, predecessors[shape])
        self.pointer_vector(preheader + 0x28, {
            "no_preheader_successor": (), "two_preheader_successors": (vector, sibling),
        }.get(shape, (vector,)))
        self.pointer_vector(other + 0x28, (vector,))
        for block in blocks:
            self.write_block_code(block, rows, 0)
        self.call(ADJUST, ((UC_X86_REG_RCX, loop), (UC_X86_REG_RDX, vector), (UC_X86_REG_R8, context)), count=100_000)
        return tuple(self.read_block_code(block) for block in blocks)


def immediate_rewrite(opcode, register_name, immediate):
    if opcode.startswith("AND"):
        if immediate == 31:
            return 63
        if immediate == -32:
            return -64
        lowest = immediate & -immediate
        if lowest in (2, 4, 8, 16) and (immediate | (lowest - 1)) in (-1, 0x7FFFFFFF, 0x7FFFFFFFFFFFFFFF):
            return immediate & ~lowest
    elif opcode.startswith(("CMP", "TEST")) and immediate == 32:
        return 64
    elif opcode.startswith("ADD") and register_name and register_name not in STACK_POINTERS:
        if immediate > 0 and immediate % 32 == 0:
            return immediate * 2
    return immediate


def compare(image):
    probe = ScalarPathProbe(image)
    fixtures = (
        ("AND64ri8", "RAX", (31, -32, -16, -8, -4, -2, -3, -64, 15, 32, 63, 0, -1)),
        ("AND32ri", "EAX", (0x7FFFFFFE, 0x7FFFFFF0, 0x7FFFFFF8, 0x7FFFFFE0, 0x7FFFFEFF, -32, -16, 31)),
        ("ADD64ri8", "RAX", (64, 32, 31, 96, -64, 0, 127)),
        ("ADD64ri8", "R12", (32, 64)), ("ADD64ri8", "RSP", (32, 64)),
        ("ADD32ri8", "ESP", (32, 64)), ("ADD32ri8", "EAX", (32, 64, 96)),
        ("ADD16ri8", "SP", (32, 64)), ("ADD16ri8", "AX", (32, 64, 96)),
        ("ADD64ri32", "RAX", (128, 0xFFFFE0)), ("SUB64ri8", "RAX", (32, 64)),
        ("CMP64ri8", "RAX", (32, 64)), ("CMP32ri8", "EAX", (31, 32, 64)), ("TEST64ri32", "RAX", (31, 32, 64)),
        ("ADD64mi8", None, (31, 32, 64, 96)), ("AND64mi8", None, (31, -32, 32, 64)),
        ("CMP32mi8", None, (31, 32, 64, 96)),
    )
    pairs, witnesses = [], {}
    for opcode, name, values in fixtures:
        operands = probe.memory(4, 32) if name is None else (probe.register(name),) * (
            1 if opcode.startswith(("CMP", "TEST")) else 2)
        for value in values:
            source = Row(opcode, 0x4600 + len(pairs), (*operands, (IMMEDIATE, value)))
            immediate = immediate_rewrite(opcode, name, value)
            target = LONG_IMMEDIATE.get(opcode, opcode) if immediate != value and immediate > 127 else opcode
            expected = source._replace(opcode=target, operands=(*operands, (IMMEDIATE, immediate)))
            pairs.append((source, expected))
    memory_source = Row("ADD64rm", 0x4710, (probe.register("RAX"), probe.register("RAX"), *probe.memory(4, 32)))
    pairs.append((memory_source, memory_source))
    source, changed = tuple(zip(*pairs, strict=True))
    totals = Counter(distinct_inputs=len(source))
    for shape in ("no_predecessor", "inside_only", "one_external", "repeated_external", "two_external",
                  "no_preheader_successor", "two_preheader_successors"):
        expected_preheader = changed if shape in ("one_external", "repeated_external") else source
        actual = probe.adjust(source, shape)
        for block, (actual_rows, expected_rows) in enumerate(zip(actual, (source, changed, expected_preheader, source), strict=True)):
            for actual_row, expected_row in zip(actual_rows, expected_rows, strict=True):
                assert actual_row == expected_row, (shape, block, actual_row, expected_row)
        totals.update(cfg_cases=1, rewritten_sibling_rows=sum(a != b for a, b in zip(source, changed, strict=True)),
                      rewritten_preheader_rows=sum(a != b for a, b in zip(source, expected_preheader, strict=True)))

    for original, row in pairs:
        if original == row:
            continue
        decoded, raw = probe.emit(row)
        value = row.operands[-1][1]
        encoded = signed_value(decoded.operands[-1].imm, decoded.operands[-1].size * 8)
        expected = signed_value(value, 8) if row.opcode == "ADD16ri8" else value
        assert encoded == expected, (row, decoded.op_str)
        totals.update(emitted_changes=1, longer_immediate_forms=original.opcode != row.opcode,
                      wrapped_immediates=encoded != value)
        if (original.opcode, original.operands[-1][1]) in (
            ("AND64ri8", -8), ("AND64ri8", 31), ("AND32ri", 0x7FFFFFFE), ("ADD64ri8", 64),
            ("ADD16ri8", 64), ("ADD32ri8", 96), ("CMP32mi8", 32), ("TEST64ri32", 32),
        ):
            key = f"{original.opcode}/{original.operands[0][1]}/{original.operands[-1][1]}"
            witnesses[key] = dict(opcode=row.opcode, immediate=value, decoded=decoded.op_str, bytes=raw)

    rax, eax = probe.register("RAX"), probe.register("EAX")
    y0, y1, y2 = map(probe.register, ("YMM0", "YMM1", "YMM2"))
    x0, x1, x2 = map(probe.register, ("XMM0", "XMM1", "XMM2"))
    vector = (
        Row("VADDPSYrm", 0x4700, (y0, y1, *probe.memory(1, -72))),
        Row("ADD64ri8", 0x4701, (rax, rax, (IMMEDIATE, 64))),
        Row("VMOVUPSYmr", 0x4702, (*probe.memory(1, 24), y2)),
    )
    scalar = (
        Row("VADDSSrr", 0x4800, (x0, x1, x2)),
        Row("ADD64ri8", 0x4801, (rax, rax, (IMMEDIATE, 64))),
        Row("CMP32ri8", 0x4802, (eax, (IMMEDIATE, 32))),
    )
    rows = probe.replay(((), vector, scalar), (None, 0, 0), 0)
    assert probe.stages[-2:] == [LATE_REWRITE, AFTER_ADJUST]
    assert rows[-1][-2:] == (
        scalar[-2]._replace(opcode="ADD64ri32", operands=(rax, rax, (IMMEDIATE, 128))),
        scalar[-1]._replace(operands=(eax, (IMMEDIATE, 64))),
    )
    add_vector = next(row for row in rows[-2] if row.opcode == "ADD64ri8")
    for key, row, immediate in (("integrated_vector", add_vector, -128), ("integrated_scalar", rows[-1][-2], 128)):
        decoded, raw = probe.emit(row)
        assert decoded.operands[-1].imm == immediate
        witnesses[key] = dict(opcode=row.opcode, decoded=decoded.op_str, bytes=raw)
    return dict(totals=dict(totals), examples=witnesses)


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
