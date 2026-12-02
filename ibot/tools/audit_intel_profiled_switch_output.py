"""Carry default switch placements through Intel branch repair and absolute-table output."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.branch_repair import repair_conditional
from ibot.reference.control_flow import Edge, EdgeKind
from .audit_intel_absolute_table_output import resolve_absolute_table
from .audit_intel_compiled_absolute_switch import CompiledAbsoluteSwitch, WALK_SP, build
from .audit_intel_compiled_switch_output import bound_cases
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import INIT_RELOCATION_STATE, RELOCATION_FLAG
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_annotations import TAGS
from .audit_intel_icp_jump_registry import LOOKUP
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_inline_late_cfg import FIX_BRANCHES, REPAIR
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach, decode_switch, workloads
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_package_profile_records import RecordAttachmentProbe


def tree(probe, entries):
    header = probe.reserve((len(entries) + 1) * NODE_SIZE)
    put_address_tree(probe, header, entries)
    return header


def copy_table_for_layout(p, detector, s, labels, offsets):
    owned = p.pointer_vector(p.caller + 0x3E0)
    blocks = dict(zip(s.heads, owned, strict=True))
    table_va = s.base + s.table
    original = detector.invoke(LOOKUP, BC, table_va)
    raw, end, _ = detector.get(original + 0xA0, "3Q")
    assert end - raw == 8 * len(labels)
    addresses = detector.get(raw, f"{len(labels)}Q")
    assert addresses == tuple(s.base + s.entry + offset for offset in offsets)
    # Rebind the source and local symbols between the independent native compiler contexts.
    targets = tuple(p.get(blocks[h] + 0x70, "Q")[0] for h in offsets)
    table = p.reserve(0x110)
    p.put(table + 0x30, "Q", table_va)
    p.put(table + 0x58, "qIB", *detector.get(original + 0x58, "qIB"))
    p.put(table + 0x70, "QQB", *detector.get(original + 0x70, "QQB"))
    for member, values in ((0x88, targets), (0xA0, addresses)):
        data = p.reserve(8 * len(values))
        p.put(data, f"{len(values)}Q", *values)
        p.put(table + member, "3Q", data, data + 8 * len(values), data + 8 * len(values))
    p.put(table + 0xB8, "2Q", tree(p, [(0, p.table_symbol)]), 1)
    p.put(table + 0xE8, "QIIQ", table + 0xF8, 1, 1, p.caller)
    for field in (p.caller + 0x3A8, p.context + 0xE8):
        p.put(field, "2Q", tree(p, [(table_va, table)]), 1)
    return blocks, table


def bind_for_repair(p, detector, s):
    table_va = s.base + s.table
    labels, offsets = bound_cases(detector, table_va, s.jump, s.case_offsets)
    blocks, table = copy_table_for_layout(p, detector, s, labels, offsets)
    transfer = detector.instruction(WALK_SP + 0x40)[3]
    assert transfer[5] == (MARKER, 0) and len(transfer) == 9
    annotations = [transfer[5]]
    for kind, value in transfer[6:]:
        assert kind == IMMEDIATE
        tag, payload = value >> 56, value & ((1 << 56) - 1)
        if tag == 3:
            assert payload == table_va
        else:
            assert tag in (TAGS[b"JumpTableAddress"], TAGS[b"JTIndexReg"]) and detector.allocations[payload] == 16
            local = p.reserve(16)
            p.machine.mem_write(local, bytes(detector.machine.mem_read(payload, 16)))
            value = (tag << 56) | local
        annotations.append((kind, value))
    slot = blocks[s.dispatch]
    rows = p.read_block_code(slot)
    jump = rows[-1]
    assert jump.opcode == "JMP64m" and jump.operands[:3] == transfer[:3] and jump.operands[4] == transfer[4]
    p.write_block_code(slot, (*rows[:-1], jump._replace(operands=(*jump.operands, *annotations))), 0)
    return labels, blocks, table


def repair(p, detector, s):
    return repair_bound_body(p, detector, s, *bind_for_repair(p, detector, s))


def repair_bound_body(p, detector, s, labels, blocks, table):
    p.put(p.caller + 0xF8, "B", *detector.get(detector.owner + 0xF8, "B"))
    target = p.reserve(0x40)
    p.put(target + 0x20, "I", 0x26)
    p.put(p.context + 0x380, "Q", target)
    ordered = p.pointer_vector(p.caller + 0x410)
    before = {b: p.read_block_code(b) for b in ordered}
    before_edges = {b: set(p.pointer_vector(b + 0x28)) for b in ordered}
    for block in ordered:
        p.put(block + 0xC1, "B", 1)
        p.put(block + 0x90, "2I", 1, 0)
    result = p.reserve(8)
    returned = p.call(FIX_BRANCHES, ((x86.UC_X86_REG_RDX, result), (x86.UC_X86_REG_R8, p.context)), count=120_000)
    assert returned == result and p.get(result, "Q") == (0,) and p.workers == [REPAIR]
    assert p.pointer_vector(p.caller + 0x410) == ordered
    assert {b: set(p.pointer_vector(b + 0x28)) for b in ordered} == before_edges
    assert all(p.read_block_code(b) == rows for b, rows in before.items() if b != blocks[0])
    data, end, _ = p.get(table + 0x88, "3Q")
    assert p.get(data, f"{(end - data) // 8}Q") == tuple(p.get(blocks[t] + 0x70, "Q")[0] for t in s.case_offsets)
    graph = p.describe_graph(ordered, ())
    offsets = tuple(p.get(b + 0x80, "I")[0] for b in ordered)
    return labels, graph, offsets


def encode_row(encoder, opcodes, row, table_va):
    operands = row.operands
    if row.opcode == "JMP64m":
        assert operands[3] == (SYMBOL, ("source", 0)) and operands[5] == (MARKER, 0)
        operands = (*operands[:3], (IMMEDIATE, table_va), operands[4])
    else:
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in operands)
    encoder.set_instruction(opcodes[row.opcode], operands)
    return encoder.encode()


def emit(encoder, opcodes, s, graph, source_offsets, base):
    # Measure the repair result before assigning the adjacent, eight-byte-aligned table.
    starts, length = [], 0
    for _, rows, _, _ in graph:
        starts.append(length)
        length += sum(len(encode_row(encoder, opcodes, r, s.base + s.table)[0]) for r in rows)
    prefix = (length + 7) & -8
    table_va = base + prefix
    machine, branches, jump_at = bytearray(), [], None
    for i, (_, rows, _, _) in enumerate(graph):
        assert len(machine) == starts[i]
        for row in rows:
            pc = base + len(machine)
            code, fix = encode_row(encoder, opcodes, row, table_va)
            if fix is not None:
                assert row.opcode in ("JCC_1", "JMP_1", "JMP_4")
                target, = (v for k, v in row.operands if k == SYMBOL)
                dest = base + starts[target]
                code = encoder.apply_fixup(dest + fix.addend - pc - fix.offset)
                insn, = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, pc)
                assert int(insn.op_str, 16) == dest
                branches.append(dict(offset=pc - base, mnemonic=insn.mnemonic, target=dest - base))
            if row.opcode == "JMP64m":
                assert jump_at is None and code == b"\xff\x24\xcd" + struct.pack("<I", table_va)
                jump_at = pc - base
            machine.extend(code)
    assert len(machine) == length and jump_at is not None
    placed = dict(zip(source_offsets, starts, strict=True))
    return dict(prefix=prefix, code=bytes(machine), placed=placed, branches=branches, jump_at=jump_at)


def execute_descriptors(s, base, emitted, words):
    code = emitted["code"]
    prefix = emitted["prefix"]
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, 4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(base, code.ljust(prefix, b"\0") + struct.pack("<8Q", *words))
    sp, done = 0x7400808, 0x7402000
    vm.mem_map(sp & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(sp, struct.pack("<Q", done))
    targets, reads = [], []
    ends = {emitted["placed"][t] for t in (*s.case_offsets, s.default)}

    def visit(machine, pc, size, data):
        if pc - base in ends:
            targets.append(pc)

    vm.hook_add(UC_HOOK_CODE, visit, begin=base, end=base + len(code) - 1)
    vm.hook_add(UC_HOOK_MEM_READ, lambda machine, access, a, n, val, data: reads.append((a, n)),
                begin=base + prefix, end=base + prefix + 63)
    for i in (*range(10), 0xFFFFFFFF):
        for value in (0, 1, 0x1234567, 0x80000000, 0xFFFFFFFF):
            targets.clear()
            reads.clear()
            for reg, val in ((x86.UC_X86_REG_RSP, sp), (x86.UC_X86_REG_ECX, i), (x86.UC_X86_REG_EDX, value)):
                vm.reg_write(reg, val)
            vm.emu_start(base, done, count=32)
            values = (value + 11, value * 7, value ^ 0x81, value >> 5, value - 13, value | 0x410, value * value, ~value)
            expected = values[i] & 0xFFFFFFFF if i < 8 else 0
            assert vm.reg_read(x86.UC_X86_REG_RIP) == done and vm.reg_read(x86.UC_X86_REG_EAX) == expected
            assert targets == [base + emitted["placed"][s.case_offsets[i] if i < 8 else s.default]]
            assert reads == ([(base + prefix + 8 * i, 8)] if i < 8 else [])
    return 55


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    detector, native = CompiledAbsoluteSwitch(image), DecodedJumpTables(image)
    encoder, layout, reader = EmissionProbe(image), SwitchLayout(image), RecordAttachmentProbe(image)
    registers = {r: i for i, r in enumerate(decode_aliases(image)[0])}
    writer, normal, static = NativePicTableLowerer(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    cases = []
    with TemporaryDirectory() as temp:
        for image_base in (0x400000, 0x60000000):
            pe, source, facts = build(Path(temp), image_base)
            original = (Path(temp) / "select.pe").read_bytes()
            s = decode_switch(detector, native, encoder, layout.opcodes, registers, pe, source, facts)
            machine = SourceExecution(s, pe)
            options = pe.OPTIONAL_HEADER
            rva, raw = options.SizeOfImage, pe.get_overlay_data_start_offset()
            base = image_base + rva
            for name, weights in workloads():
                visits, arcs = machine.measure(weights)
                selected = layout.apply(s, visits, arcs, attach(reader, s, arcs), 1.0)
                labels, graph, offsets = repair(layout, detector, s)
                assert tuple(selected["order"]) == offsets
                emitted = emit(encoder, layout.opcodes, s, graph, offsets, base)
                slots = tuple(emitted["placed"][t] for t in s.case_offsets)
                length, prefix = len(emitted["code"]), emitted["prefix"]
                assert len(set(slots)) == 8 and (length, prefix) == (65, 72)
                next_block = offsets[1]
                assert next_block in (s.default, s.dispatch)
                mnemonic, target = ("jbe", s.dispatch) if next_block == s.default else ("ja", s.default)
                assert emitted["branches"] == [dict(offset=s.guard, mnemonic=mnemonic, target=emitted["placed"][target])]
                guard = s.blocks[0][-1]
                branch = repair_conditional(
                    guard.operands[1][1], Edge(s.default, EdgeKind.TAKEN, arcs[0, s.default], 0),
                    Edge(s.dispatch, EdgeKind.FALLTHROUGH, arcs[0, s.dispatch], 0),
                    source=0, next_block=next_block, fragments=dict.fromkeys(offsets, 0),
                )
                _, repaired_rows, repaired_edges, _ = graph[0]
                assert branch.jump_target is None and repaired_rows[-1].operands == (
                    (SYMBOL, offsets.index(branch.taken.target)), (IMMEDIATE, branch.condition))
                assert repaired_edges == tuple((offsets.index(edge.target), edge.samples, edge.misses)
                                               for edge in (branch.taken, branch.fallthrough))
                leading = emitted["code"].ljust(prefix, b"\0")
                writer.invoke(INIT_RELOCATION_STATE)
                assert writer.get(RELOCATION_FLAG, "2B") == (0, 0)
                body, words, rows = resolve_absolute_table(writer, labels, slots, prefix, 0x100, None, True, base,
                                                           table_address=image_base + s.table, leading_bytes=leading)
                assert words == tuple(base + off for off in slots) and body == leading + bytes(64)
                assert rows == tuple((0, 1, 1, off, site, site, 0) for i, off in enumerate(slots)
                                     for site in (prefix + 8 * i,))
                assert normal.apply(rows, (), image_base, base, body=body, exception=0) == (False, body)
                status = static.write_image(original, body, rva, raw, options.FileAlignment, options.SectionAlignment,
                                            False, fixups=(rows, ()), exception_words=(), exception_ranges=())
                assert status["status"] == "fixups_rejected"
                cell, = static.get(FRAME - 0x10, "Q")
                start, size = static.get(cell, "QI")
                rejected = pefile.PE(data=bytes(static.machine.mem_read(start, size)), fast_load=True)
                assert rejected.sections[-1].VirtualAddress == rva and rejected.get_data(rva, len(body)) == bytes(len(body))
                runs = execute_descriptors(s, base, emitted, words)
                cases.append(dict(base=image_base, source_sha256=facts["sha256"], workload=name, installed_source_offsets=offsets,
                                  code_bytes=length, table_offset=prefix, code=emitted["code"].hex(),
                                  direct_branches=emitted["branches"], dispatch_offset=emitted["jump_at"],
                                  case_offsets=slots, placed_descriptors=words, relocations=rows,
                                  normal_reached_thunk=False, static_status=status["status"], descriptor_control_calls=runs))
    return dict(sha256=REFERENCE_SHA256, repaired_layouts=len(cases), case_slots=sum(len(c["case_offsets"]) for c in cases),
                descriptor_control_calls=sum(c["descriptor_control_calls"] for c in cases), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
