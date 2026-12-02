"""Run a compiled PIC switch's guard, table-address load and eight table slots through one native writer queue."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.jump_tables import RelativeJumpTable, stage_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_absolute_dispatch_writer import DispatchWriter
from .audit_intel_compiled_pic_output import bind_switch, build_pic, execute
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_jump_validation import TABLE
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_pic_output import decode_pic, hardware_returns, place, repair_pic
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach, workloads
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_package_profile_records import RecordAttachmentProbe


RANGES = {
    "inspect_rip_relative_symbol": (0x151C18, 0x151C69),
    "look_up_named_source_data": (0x151FC9, 0x1520C3),
    "recognize_lea_opcodes": (0x307ED0, 0x307EED),
    "resolve_local_distance": (0x158755, 0x15887F),
    "queue_local_relative_word": (0x1589D2, 0x158A38),
}


class PicDispatchWriter(DispatchWriter):
    code_ranges = {**DispatchWriter.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.lea_checks = []
        self.machine.hook_add(UC_HOOK_CODE, self.check_opcode, begin=0x151FE9, end=0x151FE9)
        self.machine.hook_add(UC_HOOK_CODE, self.check_result, begin=0x151FEE, end=0x151FEE)
        self.machine.hook_add(UC_HOOK_CODE, self.lookup_by_name, begin=0x152058, end=0x152058)

    def check_opcode(self, machine, pc, size, unused):
        self.lea_checks.append(machine.reg_read(x86.UC_X86_REG_ECX))

    def check_result(self, machine, pc, size, unused):
        self.lea_checks.append(machine.reg_read(x86.UC_X86_REG_AL))

    def lookup_by_name(self, machine, pc, size, unused):
        self.lea_checks.append("name lookup")

    def resolve_pic(self, switch, bindings, layout, graph, order, moved, branch, translated):
        self.lea_checks.clear()
        self.local_resolutions = 0
        blocks, descriptors, encoded, tracked, items = self.stage_blocks(
            switch, bindings, layout, graph, order, translated, pic=True)
        assert self.lea_checks == [layout.opcodes["LEA64r"], 1]
        table_label, = self.get(blocks[-1] + 0x70, "Q")
        prefix = self.get(table_label + 0x18, "Q")[0] - translated
        assert prefix == ((len(moved["code"]) + 7) & -8)
        body = self.append_blocks(switch, blocks, descriptors)
        written = self.get(WRITER + 0x20, "Q")[0]
        guard = encoded[tracked["JCC_1"]]
        address = encoded[tracked["LEA64r"]]
        fixup, count, _, code, length = self.get(address, "QIIQQ")
        field, kind = self.get(fixup + 8, "QI")
        lea = moved["lea"]
        assert (field - translated, kind, count, length) == (lea + 3, 0x80, 1, 7)
        self.resolve_table_items(None)
        rows = tuple(self.data_rows(WRITER + 0xF0))
        assert not self.diagnostics and not self.data_rows(WRITER + 0xD8)
        assert bytes(self.machine.mem_read(written, len(body))) == body
        guard_data, = self.get(guard + 0x10, "Q")
        guard_at = branch["offset"]
        final_code = bytearray(body[:len(moved["code"])])
        final_code[guard_at:guard_at + 2] = self.machine.mem_read(guard_data, 2)
        final_code[lea:lea + 7] = self.machine.mem_read(code, 7)
        assert struct.unpack_from("<i", final_code, lea + 3)[0] == prefix - (lea + 7)
        assert final_code[:lea] == moved["code"][:lea] and final_code[lea + 7:] == moved["code"][lea + 7:]
        words = tuple(self.get(self.get(encoded[i] + 0x10, "Q")[0], "i")[0] for i in items)
        assert words == tuple(offset - prefix for offset in moved["case_offsets"])
        assert [r[0] for r in rows] == [3, 1] + [6] * 8
        assert rows[0] == (3, 1, 1, branch["target"], guard_at, guard_at + 1, 1)
        assert rows[1] == (1, 1, 1, prefix, lea, lea + 3, 4)
        assert body[guard_at + 1] == 0 and body[lea + 3:lea + 7] == bytes(4) and body[prefix:] == bytes(32)
        expected = bytes(final_code) + body[len(final_code):prefix] + struct.pack("<8i", *words)
        return body, rows, expected


def verify_outputs(normal, static, pe, original, moved, branch, body, rows, expected, bits):
    options = pe.OPTIONAL_HEADER
    rva = options.SizeOfImage
    raw_code = bytearray(moved["code"])
    table = (len(raw_code) + 7) & -8
    guard, lea = branch["offset"], moved["lea"]
    raw_code[guard + 1] = 0
    code_rows = ((3, 1, 1, branch["target"], guard, guard + 1, 1), (1, 1, 1, table, lea, lea + 3, 4))
    staged = stage_jump_tables(raw_code, (RelativeJumpTable(TABLE, moved["case_offsets"]),), instruction_relocations=code_rows)
    assert (staged.table_offsets, staged.data, staged.relocations) == (((TABLE, table),), body, rows)
    placements = (options.ImageBase, 0x400000, 0x7FF600000000)
    for base in placements:
        portable = bytearray(staged.data)
        assert apply_runtime_relocations(portable, staged.relocations, (), base, base + rva)
        assert portable == expected
        assert normal.apply(rows, (), base, base + rva, body=body, exception=0) == (True, expected)

    written = static.write_image(original, body, rva, pe.get_overlay_data_start_offset(), options.FileAlignment,
                                 options.SectionAlignment, False, fixups=(rows, ()), exception_words=(), exception_ranges=())
    assert written["status"] == "appended"
    cell, = static.get(FRAME - 0x10, "Q")
    address, length = static.get(cell, "QI")
    output = bytes(static.machine.mem_read(address, length))
    emitted = pefile.PE(data=output, fast_load=True)
    section = emitted.sections[-1]
    assert section.Name.rstrip(b"\0") == b".static" and section.VirtualAddress == rva
    actual = emitted.get_data(rva, len(expected))
    assert actual == expected
    result = dict(added_rva=rva, table_offset=table)
    calls = {hex(base): execute(emitted, moved, result, base, True, bits) for base in placements}
    return actual, written["file_sha256"], calls


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    code, spans = observe_instruction_ranges(dll, image, RANGES)
    for pc, mnemonic, operands in (
        (0x151C5B, "call", "0x2ffc00"), (0x151FE9, "call", "0x307ed0"), (0x151FF0, "jne", "0x151500"),
        (0x152058, "call", "0x32ed20"), (0x307EEA, "mov", "al, 1"),
        (0x15875D, "mov", "dword ptr [rcx + rdx], eax"), (0x158A2E, "mov", "edx, 1"),
    ):
        assert (code[pc].mnemonic, code[pc].op_str) == (mnemonic, operands)
    previous_path = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-pic-output.json"
    previous = json.loads(previous_path.read_bytes())
    assert previous["sha256"] == REFERENCE_SHA256
    hashes = {(v["source_sha256"], p["workload"]): p["static_sha256"] for v in previous["variants"] for p in v["profiles"]}
    intel, binder = DecodedJumpTables(image), DecodedJumpLabels(image)
    layout, reader, writer = SwitchLayout(image), RecordAttachmentProbe(image), PicDispatchWriter(image)
    normal, static = NormalTableHandoff(image), StaticEmissionProbe(image)
    results, host_inputs, totals = [], [], Counter()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for bits, scheduled in ((32, True), (32, False), (64, True)):
            pe, original, source, ranges = build_pic(directory, bits, scheduled)
            source_sha = hashlib.sha256(original).hexdigest()
            size = ranges["choose"]["end_rva"] - ranges["choose"]["start_rva"]
            bound = bind_switch(intel, binder, pe, source, size)
            switch = decode_pic(intel, pe, source, bound)
            machine, profiles, outputs = SourceExecution(switch, pe), [], []
            for name, weights in workloads():
                visits, arcs = machine.measure(weights)
                selected = layout.apply(switch, visits, arcs, attach(reader, switch, arcs), 1.0)
                graph, order = repair_pic(layout, binder, switch, bound)
                assert tuple(selected["order"]) == order
                moved, _, branch = place(intel, graph, order, bound)
                translated = switch.base + pe.OPTIONAL_HEADER.SizeOfImage
                body, rows, expected = writer.resolve_pic(switch, bound["labels"], layout, graph, order, moved, branch, translated)
                actual, sha, calls = verify_outputs(normal, static, pe, original, moved, branch, body, rows, expected, bits)
                assert hashes.pop((source_sha, name)) == sha
                outputs.append(actual)
                profiles.append(dict(workload=name, source_order=order, guard=branch, lea_offset=moved["lea"],
                                     table_offset=rows[1][3], relocations=rows, staged=body.hex(), emitted=actual.hex(),
                                     static_sha256=sha, executions_by_base=calls))
                totals.update(layouts=1, source_calls=sum(weights), relative_code_rows=2, table_rows=8,
                              normal_writes=len(calls), static_writes=1, matching_checkpoint_525_images=1,
                              translated_calls=sum(calls.values()))
            results.append(dict(source_sha256=source_sha, index_bits=bits, scheduler_enabled=scheduled, profiles=profiles))
            host_inputs.append((bits, switch.body, struct.pack("<8i", *bound["source_words"]), outputs))
        totals["x64_host_return_pairs"] = hardware_returns(directory, host_inputs)
    assert not hashes and totals["layouts"] == 36
    return dict(sha256=REFERENCE_SHA256, ranges=spans, totals=totals,
                fixtures=["three compiled x86-64 arithmetic switches with 32-bit or 64-bit indices and two scheduling settings",
                          "measured traffic and default layout, symbolic guard and table LEA, shared case labels",
                          "Intel compiler and output-driver spans in private contexts with local assembler callback",
                          "PE section execution at three load addresses and x86-64 Linux host calls using the Microsoft ABI"],
                variants=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
