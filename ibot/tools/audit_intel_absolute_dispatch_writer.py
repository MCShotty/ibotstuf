"""Follow a compiled switch's symbolic dispatch and table slots through the Intel writer together."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from . import audit_intel_function_data as data
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, NOP_BYTES, NOP_TABLE, OPTIONS_GLOBAL, PAD, PADDED
from .audit_intel_branch_fixup import ASSEMBLER, FRAGMENT
from .audit_intel_branch_layout import BUILDER
from .audit_intel_compiled_absolute_switch import CompiledAbsoluteSwitch, build
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import APPEND, APPENDED, FIRST_SYMBOL_MAP, RELOCATION_FLAG, WRITER
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_annotations import TAGS
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pic_load_relocation import LITERAL, NAME, TAG, PicLoadWriter
from .audit_intel_pic_table_lowering import NativePicTableLowerer, TableRecord
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach, decode_switch, workloads
from .audit_intel_profiled_switch_output import emit, repair
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import SIB_SCALE_ENCODINGS, EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import DESCRIPTORS, MASK64, map_ranges
from .audit_package_profile_records import RecordAttachmentProbe


CLASSIFY, CLASSIFIED = 0x151461, 0x152665
RANGES = {
    "find_symbolic_operands_in_placed_blocks": (0x151450, 0x151856),
    "continue_without_original_address_annotation": (0x151C13, 0x151C18),
    "find_x86_displacement_operand": (0x39F880, 0x39F8BA),
    "insert_relative_instruction": (0x1420E0, 0x14242E),
    "encode_symbol_and_identify_branch": (0x1548C4, 0x154983),
    "admit_signed_fixup_for_indirect_branch": (0x154E40, 0x154F82),
    "enqueue_symbolic_instruction": (0x15520B, 0x15527E),
    "emit_padding_before_table": (PAD, PADDED),
    "bind_registered_instruction_field": (0x1571FA, 0x157441),
    "dispatch_signed_fixup": (0x158599, 0x1585C1),
    "resolve_signed_fixup": (0x1588C5, 0x158931),
    "write_signed_descriptor_and_layout_row": (0x158B05, 0x158CA6),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_qword_at_rva(VTABLE + 0x508) == image.OPTIONAL_HEADER.ImageBase + 0x39F880
    for site, op in ((0x151733, "qword ptr [rax + 0x508]"), (0x151768, "byte ptr [rcx + rax], 5"),
                     (0x15178F, "0x1420e0"), (0x154F77, "qword ptr [rax + 0x40]"), (0x155224, "0x7d2d0"),
                     (0x1585B5, "edi, 0x84"), (0x158C6F, "dword ptr [rcx + rdx], eax"),
                     (0x158C87, "rcx, qword ptr [rbp + 0xf0]"), (0x158C95, "edx, 4")):
        assert code[site].op_str == op, hex(site)
    assert rip_target(code[0x1588DA], 1) == LITERAL and image.get_string_at_rva(LITERAL) == NAME
    assert image.get_string_at_rva(rip_target(code[0x158B6A], 1)) == b'BC->MIB->hasAnnotation(*inst, "Mov32PICJumpTableMov")'
    return ranges


class DispatchWriter(NativePicTableLowerer, PicLoadWriter):
    code_ranges = {**NativePicTableLowerer.code_ranges, **PicLoadWriter.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.image = image
        self.put(VTABLE + 0x508, "Q", 0x39F880)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        constants = ((0x1EC2510, 0x1EC2530), (SIB_SCALE_ENCODINGS, SIB_SCALE_ENCODINGS + 36), (NOP_TABLE, NOP_TABLE + 145))
        map_ranges(self.machine, image, constants,
                   UC_PROT_READ, reuse_pages=True)
        self.signed_evaluations = []
        self.mapped_opcodes = set()
        self.machine.hook_add(UC_HOOK_CODE, self.record_evaluation, begin=0x158C6F, end=0x158C6F)

    def record_evaluation(self, machine, pc, size, unused):
        self.signed_evaluations.append((self.get(FRAME + 0xC8, "Q")[0], self.get(FRAME + 0xF0, "q")[0]))

    def lock(self, machine, *args):
        assert not self.locked and machine.reg_read(x86.UC_X86_REG_RCX) in (data.BINARY_CONTEXT + 0x328, BUILDER + 0x198)
        self.locked = True

    def unlock(self, machine, *args):
        assert self.locked and machine.reg_read(x86.UC_X86_REG_RCX) in (data.BINARY_CONTEXT + 0x328, BUILDER + 0x198)
        self.locked = False

    def expression(self, symbol):
        expression = self.reserve(0x20)
        self.put(expression, "B7x2Q", 2, 0, symbol)
        return expression

    def put_code(self, block, rows, layout, labels, table_label, source_table):
        begin = self.reserve(32 * len(rows))
        self.put(block, "3Q", begin, begin + 32 * len(rows), begin + 32 * len(rows))
        instructions = {}
        for i, row in enumerate(rows):
            at = begin + 32 * i
            operands = self.reserve(16 * len(row.operands)) if row.operands else 0
            self.put(at, "2I2Q2I", layout.opcodes[row.opcode], row.flags, row.location, operands, len(row.operands), len(row.operands))
            instructions[at] = row
            annotation = False
            for ordinal, (kind, value) in enumerate(row.operands):
                if kind == SYMBOL:
                    if value == ("source", 0):
                        assert (row.opcode, ordinal) in (("JMP64m", 3), ("LEA64r", 4))
                        value = self.expression(table_label)
                    else:
                        assert row.opcode == "JCC_1" and isinstance(value, int)
                        value = self.expression(labels[value])
                elif kind == MARKER:
                    annotation = True
                elif annotation:
                    assert kind == IMMEDIATE
                    tag, payload = value >> 56, value & ((1 << 56) - 1)
                    if tag == 3:
                        assert payload == source_table
                    else:
                        assert tag in TAGS.values() and layout.allocations[payload] == 16
                        copy = self.reserve(16)
                        self.machine.mem_write(copy, bytes(layout.machine.mem_read(payload, 16)))
                        value = tag << 56 | copy
                self.put(operands + 16 * ordinal, "B7xQ", kind, value & MASK64)
        return instructions

    def stage_blocks(self, s, bindings, layout, graph, offsets, translated, *, pic):
        # Give case blocks and table slots the same symbols. Intel places all their addresses.
        self.put(data.CONTROLLER + 0x218, "Q", data.SECTION)
        record = TableRecord(s.base + s.table, bindings, s.case_offsets, 0, pic)
        ((table, items),), leading = self.lower_tables((record,), 0, 1, 0, layout_base=translated)
        assert leading is None and self.get(RELOCATION_FLAG, "2B") == (0, 0)
        self.put(data.CONTROLLER + 0x218, "Q", FRAGMENT)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.seed_name(True, name=NAME, tag=TAG, literal=LITERAL)
        case_symbols = {}
        for offset, inst in zip(s.case_offsets, items, strict=True):
            operand, = self.get(inst + 0x10, "Q")
            expression, = self.get(operand + 8, "Q")
            case_symbols[offset], = self.get(expression + 0x10, "Q")
        labels = [case_symbols[offset] if offset in case_symbols else self.reserve(0x30) for offset in offsets]
        table_label, = self.get(table + 0x70, "Q")
        for label in (*labels, table_label):
            has_name = self.get(label + 8, "I")[0] & 1
            self.put(label, "QI12xQ", FRAGMENT, has_name, 0)
        blocks, original = [], {}
        for (_, rows, _, _), label in zip(graph, labels, strict=True):
            block, instructions = self.add_code_block(rows, layout, labels, label, table_label, s.base + s.table)
            original.update(instructions)
            blocks.append(block)
        descriptors, encoded = self.prepare_code_and_tables(blocks, (table,), translated)
        tracked = {}
        for block in blocks:
            head, count = self.get(descriptors[block] + 0x20, "2Q")
            # The set stores instruction keys and no mapped value.
            if count:
                assert count == 1
                node, = self.get(head + 8, "Q")
                inst, = self.get(node + 0x20, "Q")
                tracked[original[inst].opcode] = inst
        address_instruction = "LEA64r" if pic else "JMP64m"
        assert set(tracked) == {"JCC_1", address_instruction} and not self.diagnostics
        queue = self.pointers(data.CONTROLLER + 0x300)
        assert queue == (tracked["JCC_1"], tracked[address_instruction], *items) and not self.diagnostics
        return (*blocks, table), descriptors, encoded, tracked, items

    def add_code_block(self, rows, layout, labels, label, table_label, source_table, *, owner=data.FUNCTION):
        needed = {layout.opcodes[row.opcode] for row in rows} - self.mapped_opcodes
        if needed:
            spans = tuple((DESCRIPTORS - 32 * n, DESCRIPTORS - 32 * n + 32) for n in needed)
            map_ranges(self.machine, self.image, spans, UC_PROT_READ, reuse_pages=True)
            self.mapped_opcodes.update(needed)
        block, descriptor, head = self.reserve(0xD0), self.reserve(0x40), self.reserve(NODE_SIZE)
        self.invoke(0x141970, block, owner, label)
        instructions = self.put_code(block, rows, layout, labels, table_label, source_table)
        put_address_tree(self, head, ())
        self.put(descriptor + 0x20, "2Q", head, 0)
        key = self.reserve(8)
        self.put(key, "Q", block)
        slot = self.invoke(0x141110, data.METADATA, key)
        self.put(slot, "Q", descriptor)
        return block, instructions

    def prepare_code_and_tables(self, blocks, tables, translated):
        count = len(blocks) + len(tables)
        order = self.reserve(8 * count)
        self.put(order, f"{count}Q", *blocks, *tables)
        self.put(data.DATA_BLOCKS, "3Q", order, order + 8 * count, order + 8 * count)
        self.put(data.FUNCTION + 0x2B, "B", 1)
        self.put(FRAME + 0x288, "Q", order + 8 * len(blocks))
        self.put(FRAME + 0x298, "Q", data.METADATA)
        self.run_span(CLASSIFY, CLASSIFIED, ((x86.UC_X86_REG_R12, order), (x86.UC_X86_REG_R13, FRAME + 0x2A0)))
        return self.prepare_tables(translated)

    def append_blocks(self, original_base, blocks, descriptors):
        self.put(data.CONTROLLER + 0x90, "Q", original_base)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        symbols = [(self.get(b + 0x70, "Q")[0], b) for b in blocks]
        symbol_map = self.reserve((len(symbols) + 1) * NODE_SIZE)
        put_address_tree(self, symbol_map, symbols)
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        self.put(data.CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, symbol_map, len(symbols))
        options, threshold = self.reserve(0x228), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x220, "Q", threshold)
        self.put(threshold + 0x30, "i", DEFAULT_THRESHOLD)
        output = self.reserve(0x200)
        self.put(WRITER + 0x20, "3Q", output, output, output + 0x200)
        for block in blocks:
            size, start = self.get(descriptors[block] + 0x10, "2Q")
            end, = self.get(WRITER + 0x28, "Q")
            gap = start - (end - output)
            assert 0 <= gap < 8 and (not gap or self.get(descriptors[block], "B3xI") == (1, 8))
            if gap:
                self.run_span(PAD, PADDED, ((x86.UC_X86_REG_R13, end - output), (x86.UC_X86_REG_RCX, descriptors[block])))
                assert self.get(WRITER + 0x28, "Q") == (end + gap,)
                assert bytes(self.machine.mem_read(end, gap)) == NOP_BYTES[gap]
            self.put(FRAME + 0x230, "Q", block)
            self.put(FRAME + 0x3D8, "Q", descriptors[block])
            self.run_span(APPEND, APPENDED, ((x86.UC_X86_REG_R13, start), (x86.UC_X86_REG_R15, 0)))
            assert self.machine.reg_read(x86.UC_X86_REG_R13) == start + size
        end, = self.get(WRITER + 0x28, "Q")
        assert not self.diagnostics
        return bytes(self.machine.mem_read(output, end - output))

    def resolve_switch(self, s, bindings, layout, graph, offsets, expected, translated):
        blocks, descriptors, encoded, tracked, items = self.stage_blocks(s, bindings, layout, graph, offsets, translated, pic=False)
        labels = [self.get(block + 0x70, "Q")[0] for block in blocks]
        positions = [self.get(label + 0x18, "Q")[0] - translated for label in labels]
        assert positions == [*(expected["placed"][o] for o in offsets), expected["prefix"]]
        dispatch = encoded[tracked["JMP64m"]]
        fixup, count, _, code, length = self.get(dispatch, "QIIQQ")
        operand, = self.get(tracked["JMP64m"] + 0x10, "Q")
        expr, = self.get(operand + 3 * 16 + 8, "Q")
        assert (count, length, self.get(fixup, "QQI")) == (1, 7, (expr, 3, 0x84))
        assert bytes(self.machine.mem_read(code, length)) == bytes.fromhex("ff24cd00000000")
        body = self.append_blocks(s.base, blocks, descriptors)
        assert len(body) == expected["prefix"] + 64
        self.local_resolutions = 0
        self.signed_evaluations.clear()
        self.resolve_table_items(None)
        placed = translated + expected["prefix"]
        assert self.signed_evaluations == [(placed, 0)] and not self.locked and not self.offset_diagnostic
        assert bytes(self.machine.mem_read(code, 7)) == bytes.fromhex("ff24cd") + struct.pack("<I", placed)
        output, = self.get(WRITER + 0x20, "Q")
        assert bytes(self.machine.mem_read(output, len(body))) == body
        words = [self.get(self.get(encoded[inst] + 0x10, "Q")[0], "Q")[0] for inst in items]
        targets = [expected["placed"][o] for o in s.case_offsets]
        assert words == [translated + t for t in targets]
        branch, = expected["branches"]
        offset, jump = branch["offset"], expected["jump_at"]
        signed = (4, 1, 1, (s.base - translated) & 0xFFFFFFFF, jump, jump + 3, 0)
        table_rows = [(0, 1, 1, t, at, at, 0) for i, t in enumerate(targets) for at in (expected["prefix"] + i * 8,)]
        rows = self.data_rows(WRITER + 0xF0)
        assert rows == [(3, 1, 1, branch["target"], offset, offset + 1, 1), signed, *table_rows]
        assert not self.data_rows(WRITER + 0xD8) and self.get(RELOCATION_FLAG, "2B") == (0, 0)
        log = [0x158B18] + ([0x11F05C] if translated > s.base else []) + [0x15823B] * len(items)
        assert self.diagnostics == log, tuple(map(hex, self.diagnostics))
        full = bytearray(body)
        full[offset + 1] = self.get(self.get(encoded[tracked["JCC_1"]] + 0x10, "Q")[0] + 1, "B")[0]
        full[jump + 3:jump + 7] = struct.pack("<I", placed)
        assert full[:len(expected["code"])] == expected["code"]
        assert body[offset + 1] == 0 and body[jump + 3:jump + 7] == bytes(4) and body[-64:] == bytes(64)
        return body, rows, words, log


class RelocationVisits:
    """Observe each row read and each completed signed-displacement store."""

    def __init__(self, probe):
        self.kinds, self.signed_writes = [], []
        self.probe = probe
        probe.machine.hook_add(UC_HOOK_CODE, self.visit, begin=0xE1E4D, end=0xE1E4D)
        probe.machine.hook_add(UC_HOOK_CODE, self.write, begin=0xE1E8F, end=0xE1E8F)

    def visit(self, machine, pc, size, unused):
        row = machine.reg_read(x86.UC_X86_REG_R11)
        self.kinds.append(self.probe.get(row + 8, "I")[0])

    def write(self, machine, pc, size, unused):
        self.signed_writes.append(machine.reg_read(x86.UC_X86_REG_EAX))

    def check(self, base_difference, signed_row):
        value = base_difference + signed_row[3]
        fits = -(1 << 31) <= value < (1 << 31)
        assert self.kinds == ([3, 4, 0] if fits else [3, 4])
        assert self.signed_writes == ([value & 0xFFFFFFFF] if fits else [])
        return self.take()

    def take(self):
        record = dict(visited=self.kinds.copy(), dispatch_writes=self.signed_writes.copy())
        self.kinds.clear()
        self.signed_writes.clear()
        return record


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    intel = pefile.PE(str(dll), fast_load=True)
    ranges = observe(dll, intel)
    consumer, more = observe_instruction_ranges(dll, intel, {"select_and_apply_layout_row": (0xE1E4D, 0xE1E93)})
    assert consumer[0xE1E4D].op_str == "r9d, dword ptr [r11 + 8]"
    assert consumer[0xE1E8F].op_str == "dword ptr [r9 + r10], eax"
    ranges.update(more)
    detector, decoder, encoder = CompiledAbsoluteSwitch(intel), DecodedJumpTables(intel), EmissionProbe(intel)
    layout, profiles, writer = SwitchLayout(intel), RecordAttachmentProbe(intel), DispatchWriter(intel)
    normal, static = NormalTableHandoff(intel), StaticEmissionProbe(intel)
    normal_visits, static_visits = RelocationVisits(normal), RelocationVisits(static)
    registers = {name: i for i, name in enumerate(decode_aliases(intel)[0])}
    cases, totals = [], Counter()
    with TemporaryDirectory() as directory:
        for base in (0x400000, 0x60000000):
            pe, source, facts = build(Path(directory), base)
            original = (Path(directory) / "select.pe").read_bytes()
            s = decode_switch(detector, decoder, encoder, layout.opcodes, registers, pe, source, facts)
            runner = SourceExecution(s, pe)
            options = pe.OPTIONAL_HEADER
            rva, raw = options.SizeOfImage, pe.get_overlay_data_start_offset()
            for name, weights in workloads():
                visits, arcs = runner.measure(weights)
                selected = layout.apply(s, visits, arcs, attach(profiles, s, arcs), 1.0)
                bindings, graph, offsets = repair(layout, detector, s)
                assert tuple(selected["order"]) == offsets
                for difference in (rva, 0, -rva):
                    translated = base + difference
                    measured = emit(encoder, layout.opcodes, s, graph, offsets, translated)
                    body, rows, words, log = writer.resolve_switch(s, bindings, layout, graph, offsets, measured, translated)
                    reference = bytearray(body)
                    assert not apply_runtime_relocations(reference, rows, (), base, translated)
                    assert normal.apply(rows, (), base, translated, exception=0, body=body) == (False, reference)
                    normal_result = normal_visits.check(difference, rows[1])
                    image = static.write_image(original, body, rva, raw, options.FileAlignment, options.SectionAlignment,
                                               False, fixups=(rows, ()), exception_words=(), exception_ranges=())
                    assert image["status"] == "fixups_rejected"
                    static_result = static_visits.check(rva, rows[1])
                    assert normal_result["dispatch_writes"] == ([] if difference > 0 else [0])
                    assert static_result["dispatch_writes"] == ([] if difference > 0 else [rva - difference])
                    cases.append(dict(source_sha256=facts["sha256"], workload=name, source_offsets=offsets, image_base=base,
                                      compiler_layout_base=translated, code_and_placeholders=body.hex(), guard=measured["branches"][0],
                                      dispatch_at=measured["jump_at"], descriptor_table_address=translated + measured["prefix"],
                                      descriptor_case_addresses=words, relocations=rows, diagnostics=log,
                                      normal=normal_result, static=static_result, static_section=image))
                    totals.update(layouts=1, fixups=len(rows), case_slots=len(words), rejected_normal=1, rejected_static=1,
                                  normal_stopped_at_dispatch=normal_result["visited"][-1] == 4,
                                  normal_stopped_at_first_slot=normal_result["visited"][-1] == 0,
                                  static_stopped_at_dispatch=static_result["visited"][-1] == 4,
                                  static_stopped_at_first_slot=static_result["visited"][-1] == 0)
    assert (totals["layouts"], totals["normal_stopped_at_dispatch"], totals["normal_stopped_at_first_slot"]) == (72, 24, 48)
    return dict(sha256=REFERENCE_SHA256, ranges=ranges,
                fixtures=["two locally compiled eight-case PE inputs, measured traffic and original block ordering and branch repair",
                          "repaired x86 instructions, symbols and annotation payloads transferred between private compiler contexts",
                          "shared case labels, native relative-instruction set, encoder, block placement, padding, append and resolution",
                          "initialized relocation state, serialized operation, returning diagnostic sink and local assembler callback",
                          "normal and static output-driver spans on private buffers, with equal and lower compile bases as controls"],
                totals=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
