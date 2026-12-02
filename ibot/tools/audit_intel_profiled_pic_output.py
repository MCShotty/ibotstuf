"""Execute the compiled PIC switch after Intel's profile-selected layouts reach the static writer."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_compiled_pic_output import bind_switch, build_pic, execute, write_translation
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_annotations import TAGS
from .audit_intel_icp_jump_validation import FUNCTION, TABLE
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profiled_switch_layout import SourceExecution, Switch, SwitchLayout, attach, decode_blocks, machine_row, workloads
from .audit_intel_profiled_switch_output import copy_table_for_layout, repair_bound_body
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION
from .audit_package_profile_records import RecordAttachmentProbe


def decode_pic(intel, pe, source, bound, *, start_rva=None):
    base = pe.OPTIONAL_HEADER.ImageBase
    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint if start_rva is None else start_rva
    guard, = (r for r in source.values() if r.mnemonic == "ja")
    dispatch = guard.address + guard.size - entry
    cases, default = bound["case_offsets"], bound["fallback"]
    heads = tuple(sorted({0, dispatch, default, *cases}))
    fetches = dict(zip(bound["fetch_offsets"], bound["fetch_names"], strict=True))
    registers = {name.upper(): value for name, value in intel.registers.items()}

    def to_row(insn):
        name = fetches.get(insn.address - base - entry)
        if name is not None and name != "MOV32rr":
            opcode, operands = intel.ir(insn)
            assert opcode == intel.opcodes[name]
            return Row(name, insn.address, operands)
        row = machine_row(insn, registers, ())
        if insn.opcode == 145 and insn.operands[0][2] == 64:
            return row._replace(opcode="CMP64ri8")
        return row

    blocks, sizes = decode_blocks(intel, intel.encoder, intel.opcodes, base, entry, bound["code"],
                                  source, heads, default, to_row)
    return Switch(base, entry, bound["code"], TABLE - base, cases, guard.address - entry,
                  dispatch, bound["fetch_offsets"][-1], default, heads, blocks, sizes)


def repair_pic(layout, binder, switch, bound):
    labels = bound["labels"]
    blocks, table = copy_table_for_layout(layout, binder, switch, labels, switch.case_offsets)
    assert layout.get(table + 0x80, "B") == (1,)
    # Carry the native annotation values between the independent compiler contexts.
    section_ref = layout.reserve(0x20)
    layout.put(section_ref, "B7xQQ", 2, 0, layout.table_symbol)
    instructions = []
    for row in layout.read_block_code(blocks[switch.dispatch]):
        offset = row.location - switch.base - switch.entry
        if offset in bound["marked"]:
            owner, address = bound["marked"][offset]
            name, _, original_offset, operands = owner.instruction(address)
            assert name == row.opcode and original_offset == offset
            end = operands.index((MARKER, 0))
            plain = list(row.operands)
            if name == "LEA64r":
                assert end == 6 and operands[4][0] == SYMBOL
                plain[4] = (SYMBOL, section_ref)
            assert all(a == b or (a[0] == b[0] == SYMBOL) for a, b in zip(plain, operands[:end], strict=True))
            annotations = [(MARKER, 0)]
            for kind, value in operands[end + 1:]:
                assert kind == IMMEDIATE
                tag, payload = value >> 56, value & ((1 << 56) - 1)
                if tag == 3:
                    assert payload == TABLE
                else:
                    assert tag in TAGS.values()
                    copied = layout.reserve(16)
                    layout.machine.mem_write(copied, bytes(owner.machine.mem_read(payload, 16)))
                    value = (tag << 56) | copied
                annotations.append((kind, value))
            row = row._replace(operands=(*plain, *annotations))
        instructions.append(row)
    layout.write_block_code(blocks[switch.dispatch], instructions, 0)
    _, graph, order = repair_bound_body(layout, binder, switch, labels, blocks, table)
    return graph, order


def place(intel, graph, order, bound):
    encoder = intel.encoder

    def encode(row):
        operands = row.operands
        if (MARKER, 0) in operands:
            operands = operands[:operands.index((MARKER, 0))]
        encoder.set_instruction(intel.opcodes[row.opcode], tuple(
            (kind, EXPRESSION if kind == SYMBOL else value) for kind, value in operands))
        return encoder.encode()

    starts, size = [], 0
    for _, rows, _, _ in graph:
        starts.append(size)
        size += sum(len(encode(row)[0]) for row in rows)
    code, guard, lea = bytearray(), None, None
    for start, (_, rows, _, _) in zip(starts, graph, strict=True):
        assert len(code) == start
        for row in rows:
            data, fix = encode(row)
            if fix is not None:
                if row.opcode == "LEA64r":
                    assert lea is None and row.operands[4] == (SYMBOL, ("source", 0))
                    lea = len(code)
                else:
                    assert row.opcode == "JCC_1" and guard is None
                    target, condition = (value for _, value in row.operands)
                    data = encoder.apply_fixup(starts[target] - len(code) + fix.addend - fix.offset)
                    assert len(data) == 2 and data[0] == 0x70 + condition
                    assert len(code) + len(data) + int.from_bytes(data[1:], "little", signed=True) == starts[target]
                    guard = dict(condition=condition, offset=len(code), target=starts[target])
            code.extend(data)
    assert lea is not None and guard is not None and len(code) == size
    placed = dict(zip(order, starts, strict=True))
    moved = dict(bound, code=bytes(code), lea=lea, case_offsets=tuple(placed[off] for off in bound["case_offsets"]),
                 fallback=placed[bound["fallback"]])
    return moved, placed, guard


def hardware_returns(directory, variants, *, case_actions=None):
    """Call the source bytes and the emitted section bytes with the Microsoft x64 ABI."""
    asm = [".text"]

    def function(name, code, source_table=None):
        asm.extend((".balign 16", f".globl {name}", f".type {name},@function", f"{name}:",
                    "movq %rdi,%rcx", "movl %esi,%edx", "subq $40,%rsp", f"call .Lbody_{name}",
                    "addq $40,%rsp", "ret", f".Lbody_{name}:", ".byte " + ",".join(map(str, code))))
        if source_table is not None:
            asm.extend((f".org .Lbody_{name}+{TABLE - FUNCTION}", ".byte " + ",".join(map(str, source_table))))

    for i, (_, code, raw_table, outputs) in enumerate(variants):
        function(f"original_{i}", code, raw_table)
        for j, emitted in enumerate(outputs):
            function(f"placed_{i}_{j}", emitted)
    asm.append('.section .note.GNU-stack,"",@progbits')
    (directory / "switches.S").write_text("\n".join(asm) + "\n")
    subprocess.run(["gcc", "-shared", "-fPIC", "-nostdlib", "-Wl,--build-id=none", "-o", "switches.so", "switches.S"],
                   cwd=directory, check=True)
    native = ctypes.CDLL(str(directory / "switches.so"))

    def exported(name):
        entry = getattr(native, name)
        entry.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        entry.restype = ctypes.c_uint32
        return entry

    pairs = 0
    for i, (bits, _, table, outputs) in enumerate(variants):
        case_count = len(table) // 4
        actions = range(case_count) if case_actions is None or case_actions[i] is None else case_actions[i]
        assert len(actions) == case_count
        original = exported(f"original_{i}")
        for j in range(len(outputs)):
            placed = exported(f"placed_{i}_{j}")
            for index in (*range(10), 0xFFFFFFFF, 0x100000000, 0x100000005, 0xFFFFFFFF00000007, 0xFFFFFFFFFFFFFFFF):
                effective = index & ((1 << bits) - 1)
                for value in (0, 1, 0x1234567, 0x80000000, 0xFFFFFFFF):
                    expected = (value + 11, value * 7, value ^ 0x81, value >> 5,
                                value - 13, value | 0x410, value * value, ~value)
                    action = actions[effective] if effective < case_count else None
                    answer = expected[action] & 0xFFFFFFFF if action is not None else 0
                    assert original(index, value) == placed(index, value) == answer
                    pairs += 1
    return pairs


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    intel, binder = DecodedJumpTables(image), DecodedJumpLabels(image)
    layout, reader = SwitchLayout(image), RecordAttachmentProbe(image)
    tables, normal, static = NativePicTableLowerer(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    alignment = BlockAlignmentProbe(image)
    variants, hardware_inputs = [], []
    with TemporaryDirectory() as temp:
        for bits, scheduled in ((32, True), (32, False), (64, True)):
            pe, original, source, ranges = build_pic(Path(temp), bits, scheduled)
            size = ranges["choose"]["end_rva"] - ranges["choose"]["start_rva"]
            bound = bind_switch(intel, binder, pe, source, size)
            switch = decode_pic(intel, pe, source, bound)
            machine, profiles, outputs = SourceExecution(switch, pe), [], []
            for name, weights in workloads():
                visits, arcs = machine.measure(weights)
                selected = layout.apply(switch, visits, arcs, attach(reader, switch, arcs), 1.0)
                graph, order = repair_pic(layout, binder, switch, bound)
                assert tuple(selected["order"]) == order
                moved, placed, guard = place(intel, graph, order, bound)
                hot_default = order[1] == switch.default
                assert guard["condition"] == (6 if hot_default else 7)
                assert guard["target"] == placed[switch.dispatch if hot_default else switch.default]
                if name.startswith("case_"):
                    hot_case = int(name.removeprefix("case_"))
                    assert order[1:3] == (switch.dispatch, switch.case_offsets[hot_case])
                if name in ("default", "only_default"):
                    assert hot_default
                emitted, result = write_translation(intel, tables, normal, static, alignment, pe, original, moved)
                outputs.append(emitted.get_data(result["added_rva"], result["normal_relocated_bytes"]))
                calls = sum(execute(emitted, moved, result, base, True, bits) for base in (switch.base, 0x400000))
                profiles.append(dict(workload=name, source_calls=sum(weights), source_order=order, placed_cases=moved["case_offsets"],
                                     placed_default=moved["fallback"], guard=guard, code_bytes=len(moved["code"]),
                                     table_offset=result["table_offset"], padding=result["padding"], table_words=result["emitted_words"],
                                     static_sha256=result["static_sha256"], normal_bytes=result["normal_relocated_bytes"],
                                     translated_calls=calls))
            variants.append(dict(index_bits=bits, scheduler_enabled=scheduled, source_sha256=hashlib.sha256(original).hexdigest(),
                                 source_cases=switch.case_offsets, reachable_instructions=sum(map(len, switch.blocks.values())),
                                 unique_orders=len({p["source_order"] for p in profiles}), profiles=profiles))
            hardware_inputs.append((bits, switch.body, struct.pack("<8i", *bound["source_words"]), outputs))
        host_pairs = hardware_returns(Path(temp), hardware_inputs)
    return dict(sha256=REFERENCE_SHA256, profiles=sum(len(v["profiles"]) for v in variants),
                measured_calls=sum(p["source_calls"] for v in variants for p in v["profiles"]),
                translated_calls=sum(p["translated_calls"] for v in variants for p in v["profiles"]),
                x64_host_return_pairs=host_pairs, variants=variants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
