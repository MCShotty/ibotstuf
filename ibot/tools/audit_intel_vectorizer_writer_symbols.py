"""Replay the native writer on the vectorizer's resolved calls and RIP-relative data."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from .audit_intel_branch_fixup import ASSEMBLER, BIND, BOUND, FRAGMENT, BranchFixupProbe
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import (
    FIRST_SYMBOL_MAP, IMAGE_BASE, LAYOUT_BASE, RESOLVE, RESOLVED, SECOND_SYMBOL_MAP, WRITER,
)
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_relocated_calls import LAYOUTS, check_layout
from .audit_intel_x86_emission import EmissionProbe


ORIGINAL_BASE = IMAGE_BASE - 0x1000
TARGETS = ("source_helper", "final_helper", "literal")
SYMBOL_MAPS = {
    "first": (TARGETS, ()),
    "second": ((), TARGETS),
    "outside": ((), ()),
    "mixed": (("source_helper",), ("final_helper",)),
}
RANGES = {
    "prepare_writer_lookup_frame": (0x15557D, 0x155591),
    "classify_rip_and_branch_fixup_kinds": (0x158599, 0x1585C1),
    "write_the_resolved_displacement": (0x158755, 0x15877D),
    "calculate_target_offset_from_the_original_image_base": (0x15885F, 0x15887F),
    "calculate_target_offset_from_the_new_image_base": (0x1589F9, 0x158A38),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x15558A, "mov", "qword ptr [rbp + 0x3a8], rax"), (0x15859E, "cmp", "eax, 0x80"),
        (0x1585A9, "cmp", "edi, 0x88"), (0x15875D, "mov", "dword ptr [rcx + rdx], eax"),
        (0x158866, "mov", "rdx, qword ptr [rcx + 0x90]"), (0x158A0B, "mov", "rdx, qword ptr [rcx + 0x2b8]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["call and RIP-relative rows from the returned native vectorizer graph",
                                         "first and second writer symbol maps, individually and in combination",
                                         "same-fragment symbol definitions and independent original and new image bases",
                                         "the original writer binds fixup fields, emits bytes, and records relocations"])


def symbolic_inputs(decoder, part, rows):
    start = part["address"]
    decoded = tuple(decoder.disasm(bytes.fromhex(part["code"]), start))
    references = {row["offset"]: row for row in part["references"]}
    for instruction, row in zip(decoded, rows, strict=True):
        relation = references.get(instruction.address - start)
        if relation is not None:
            field = instruction.imm_offset if row.opcode == "CALL64pcrel32" else instruction.disp_offset
            assert field + 4 == instruction.size and any(kind == SYMBOL for kind, _ in row.operands)
            yield instruction.address, field, bytes(instruction.bytes), row, relation


def encoded_inputs(probe, decoder, witness):
    caller = probe.pointer_vector(probe.function + 0x3E0)
    source, = probe.pointer_vector(probe.helper + 0x3E0)
    final, = probe.pointer_vector(probe.final_helper + 0x3E0)
    groups = {
        "scalar_calls": probe.read_block_code(caller[2])[:3],
        "packed_calls": probe.read_block_code(caller[-1])[:3],
        "source_helper": probe.read_block_code(source),
        "final_helper": probe.read_block_code(final),
    }
    for name, rows in groups.items():
        yield from symbolic_inputs(decoder, witness[name], rows)


class VectorizerWriterSymbolProbe(BranchFixupProbe):
    def prepare_symbolic_instruction(self, opcode, row, symbol, raw, field, kind):
        inst, descriptor, fixup, expr, reference, constant, output, storage = (
            self.reserve(size) for size in (32, 0x48, 0x40, 0x20, 0x20, 0x18, 0x20, 16 * len(row.operands))
        )
        self.put(inst, "IIQQII", opcode, row.flags, row.location, storage, len(row.operands), len(row.operands))
        for i, (operand_type, value) in enumerate(row.operands):
            self.put(storage + 16 * i, "B7xQ", operand_type, reference if operand_type == SYMBOL else value)
        self.put(descriptor, "QII3Q", fixup, 1, 2, output, len(raw), 0x20)
        self.put(descriptor + 0x40, "Q", field)
        self.put(fixup, "QQI4xQ", expr, field, kind, 0)
        self.put(expr, "B3xI3Q", 0, 0, 0, reference, constant)
        self.put(reference, "B7x2Q", 2, 0, symbol)
        self.put(constant, "B15xq", 1, -4)
        self.machine.mem_write(output, raw)
        return inst, descriptor, fixup, output

    def check_symbols(self, opcodes, inputs, layout, placement):
        self.cursor, self.allocations = HEAP, {}
        self.machine.mem_write(WRITER, bytes(0x1A0))
        addresses = {name: layout[name]["address"] for name in TARGETS[:2]}
        addresses["literal"] = layout["literal_address"]
        actual = self.apply_symbols(opcodes, inputs, addresses, placement)
        return dict(layout=layout["layout"], taken_exit=layout["taken_exit"], symbol_maps=placement,
                    new_image_rows=len(actual[0]), original_image_rows=len(actual[1]),
                    first_new_image_row=actual[0][0] if actual[0] else None,
                    first_original_image_row=actual[1][0] if actual[1] else None)

    def apply_symbols(self, opcodes, inputs, relative_addresses, placement):
        self.diagnostics, self.local_resolutions = [], 0
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(CONTROLLER + 0x90, "Q", ORIGINAL_BASE)
        addresses = {name: LAYOUT_BASE + offset for name, offset in relative_addresses.items()}
        symbols = {name: self.reserve(0x28) for name in TARGETS}
        for name, symbol in symbols.items():
            self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, addresses[name])
        first, second = SYMBOL_MAPS[placement]
        for head, entries in ((FIRST_SYMBOL_MAP, first), (SECOND_SYMBOL_MAP, second)):
            put_address_tree(self, head, ((symbols[name], 0) for name in entries))
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, len(first), SECOND_SYMBOL_MAP, len(second))

        records, expected = [], (self.data_rows(WRITER + 0xF0), self.data_rows(WRITER + 0xD8))
        for address, field, fixed, row, relation in inputs:
            name, kind = relation["target"], relation["kind"]
            assert kind == (136 if row.opcode == "CALL64pcrel32" else 128)
            inst, descriptor, fixup, output = self.prepare_symbolic_instruction(
                opcodes[row.opcode], row, symbols[name], fixed[:field] + bytes(4), field, kind,
            )
            self.run_span(BIND, BOUND, ((x86.UC_X86_REG_R12, descriptor), (x86.UC_X86_REG_R13, address)))
            assert self.get(fixup + 8, "Q") == (LAYOUT_BASE + address + field,)
            records.append((inst, descriptor, output, fixed))
            mapped = name in first or name in second
            base = IMAGE_BASE if mapped else ORIGINAL_BASE
            start = LAYOUT_BASE + address - IMAGE_BASE
            expected[0 if mapped else 1].append((1, int(mapped), 1, addresses[name] - base, start, start + field, 4))

        head = self.reserve(NODE_SIZE * (len(records) + 1))
        put_address_tree(self, head, ((instruction, descriptor) for instruction, descriptor, _, _ in records))
        self.put(CONTROLLER + 0x358, "2Q", head, len(records))
        queue = self.reserve(8 * len(records))
        self.put(queue, f"{len(records)}Q", *(instruction for instruction, _, _, _ in records))
        end = queue + 8 * len(records)
        self.put(CONTROLLER + 0x300, "3Q", queue, end, end)
        self.run_span(RESOLVE, RESOLVED, ((x86.UC_X86_REG_RAX, queue), (x86.UC_X86_REG_RDX, 0),
                                         (x86.UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert not self.diagnostics and self.local_resolutions == len(records) == 38
        for _, _, output, fixed in records:
            assert bytes(self.machine.mem_read(output, len(fixed))) == fixed
        actual = self.data_rows(WRITER + 0xF0), self.data_rows(WRITER + 0xD8)
        assert actual == expected
        return actual


def compare(probe, encoder, writer):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = []
    for taken_exit, direction in product((False, True), LAYOUTS):
        layout = check_layout(probe, encoder, decoder, taken_exit, direction)
        inputs = tuple(encoded_inputs(probe, decoder, layout))
        witnesses.extend(writer.check_symbols(probe.opcodes, inputs, layout, placement) for placement in SYMBOL_MAPS)
    return dict(cases=len(witnesses), fixups=sum(row["new_image_rows"] + row["original_image_rows"] for row in witnesses),
                witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image),
                  **compare(VectorizerDriverReturnProbe(image), EmissionProbe(image), VectorizerWriterSymbolProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
