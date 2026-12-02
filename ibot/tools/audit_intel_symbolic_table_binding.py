"""Bind multiple table-address loads after the original compiler places their separate symbols."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.jump_tables import JumpTableSymbol, RelativeCodeFixup, RelativeJumpTable, stage_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations
from . import audit_intel_function_data as data
from .audit_intel_branch_fixup import FRAGMENT
from .audit_intel_compiled_pic_output import build_pic
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_jump_validation import TABLE
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_load_relocation import LITERAL, NAME, TAG
from .audit_intel_pic_table_lowering import TableRecord
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_symbolic_pic_writer import PicDispatchWriter


DESTINATIONS = ("rax", "rcx", "rdx", "r8")
LOAD_PREFIXES = tuple(bytes.fromhex(p) for p in ("488d05", "488d0d", "488d15", "4c8d05"))
PLACEMENTS = (0x400000, 0x140000000, 0x7FF600000000)


def resolve(writer, intel, records, references, original, translated):
    p = writer
    p.put(data.CONTROLLER + 0x218, "Q", data.SECTION)
    lowered, leading = p.lower_tables(records, 0, len(records), 0, layout_base=translated)
    assert leading is None
    p.put(data.CONTROLLER + 0x218, "Q", FRAGMENT)
    p.put(FRAGMENT + 0x10, "Q", 0)
    p.seed_name(True, name=NAME, tag=TAG, literal=LITERAL)
    p.lea_checks.clear()
    p.local_resolutions = 0
    tables, cases, items = {}, {}, []
    for record, (block, slots) in zip(sorted(records), lowered, strict=True):
        table_label, = p.get(block + 0x70, "Q")
        tables[record.address] = block, table_label
        for target, inst in zip(record.offsets, slots, strict=True):
            operands, = p.get(inst + 0x10, "Q")
            expr, = p.get(operands + 8, "Q")
            symbol, = p.get(expr + 0x10, "Q")
            assert cases.setdefault(target, symbol) == symbol
            items.append(inst)
    code_labels = [cases[7 * i] if 7 * i in cases else p.reserve(0x30) for i in range(len(references))]
    for label in (*code_labels, *(label for _, label in tables.values())):
        has_name = p.get(label + 8, "I")[0] & 1
        p.put(label, "QI12xQ", FRAGMENT, has_name, 0)

    blocks, loads = [], []
    for i, address in enumerate(references):
        operands = (intel.register(DESTINATIONS[i]), intel.register("rip"), (IMMEDIATE, 1), intel.register(None),
                    (SYMBOL, ("source", 0)), intel.register(None))
        rows = [Row("LEA64r", original + 0x1000 + 7 * i, operands)]
        if i == len(references) - 1:
            rows.append(Row("RET64", rows[0].location + 7))
        block, mapped = p.add_code_block(rows, intel, code_labels, code_labels[i], tables[address][1], address)
        blocks.append(block)
        first, = p.get(block, "Q")
        assert mapped[first] == rows[0]
        loads.append(first)
    data_blocks = [block for block, _ in tables.values()]
    descriptors, encoded = p.prepare_code_and_tables(blocks, data_blocks, translated)
    assert p.lea_checks == [intel.opcodes["LEA64r"], 1] * len(loads)
    assert p.pointers(data.CONTROLLER + 0x300) == (*loads, *items)
    assert [p.get(label + 0x18, "Q")[0] - translated for label in code_labels] == list(range(0, len(loads) * 7, 7))
    offsets = {addr: p.get(label + 0x18, "Q")[0] - translated for addr, (_, label) in tables.items()}
    body = p.append_blocks(original, [*blocks, *data_blocks], descriptors)
    p.resolve_table_items(None)
    assert not p.diagnostics and not p.data_rows(WRITER + 0xD8)
    for i, (load, target) in enumerate(zip(loads, references, strict=True)):
        pos, size = p.get(encoded[load] + 0x10, "2Q")
        assert size == 7 and p.get(pos + 3, "i") == (offsets[target] - 7 * (i + 1),)
    return body, tuple(p.data_rows(WRITER + 0xF0)), offsets


def execute(code, load_at, expected):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(load_at, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_write(load_at, code)
    stack, done = 0x7400808, 0x7402000
    machine.mem_map(stack & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    machine.mem_write(stack, struct.pack("<Q", done))
    machine.reg_write(x86.UC_X86_REG_RSP, stack)
    machine.emu_start(load_at, done, count=len(expected) + 1)
    assert machine.reg_read(x86.UC_X86_REG_RIP) == done and machine.reg_read(x86.UC_X86_REG_RSP) == stack + 8
    for register, offset in zip(DESTINATIONS[:len(expected)], expected, strict=True):
        assert machine.reg_read(getattr(x86, "UC_X86_REG_" + register.upper())) == load_at + offset


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    intel, writer = DecodedJumpTables(image), PicDispatchWriter(image)
    normal, static = NormalTableHandoff(image), StaticEmissionProbe(image)
    addresses = (TABLE, TABLE + 0x80)
    reference_orders = ((0, 1), (1, 0), (1, 0, 1), (1, 1, 0, 1))
    shapes = (((), ()), ((), (1, 0, 1)), ((1,), (0, 1)), ((1, 0), ()), ((0, 1, 0), (1, 0)))
    results, totals = [], Counter()
    with TemporaryDirectory() as temp:
        pe, source, _, _ = build_pic(Path(temp), 32, True)
    options = pe.OPTIONAL_HEADER
    rva, base = options.SizeOfImage, options.ImageBase
    for order, shape, reverse in product(reference_orders, shapes, (False, True)):
        refs = tuple(addresses[n] for n in order)
        tables = [RelativeJumpTable(a, tuple(7 * i for i in slots)) for a, slots in zip(addresses, shape, strict=True)]
        if reverse:
            tables.reverse()
        records = [TableRecord(t.source_address, t.target_offsets, t.target_offsets, 0, True) for t in tables]
        body, rows, offsets = resolve(writer, intel, records, refs, base, base + rva)
        code = b"".join(prefix + b"\xff" * 4 for prefix in LOAD_PREFIXES[:len(refs)]) + b"\xc3"
        fixups = (RelativeCodeFixup(7 * i, 3, 4, JumpTableSymbol(a)) for i, a in enumerate(refs))
        portable = stage_jump_tables(code, tables, instruction_relocations=fixups)
        assert (portable.data, portable.relocations, portable.table_offsets) == (body, rows, tuple(offsets.items()))
        output = bytearray(body)
        assert apply_runtime_relocations(output, portable.relocations, (), base, base + rva)
        expected = [offsets[a] for a in refs]
        for i, off in enumerate(expected):
            assert struct.unpack_from("<i", output, 7 * i + 3) == (off - 7 * (i + 1),)
        for table in tables:
            at = offsets[table.source_address]
            for i, target in enumerate(table.target_offsets):
                assert struct.unpack_from("<i", output, at + i * 4) == (target - at,)
        result = static.write_image(source, body, rva, pe.get_overlay_data_start_offset(), options.FileAlignment,
                                    options.SectionAlignment, False, fixups=(rows, ()), exception_words=(), exception_ranges=())
        assert result["status"] == "appended"
        cell, = static.get(FRAME - 0x10, "Q")
        addr, size = static.get(cell, "QI")
        emitted = pefile.PE(data=bytes(static.machine.mem_read(addr, size)), fast_load=True).get_data(rva, len(body))
        assert emitted == output
        for load in PLACEMENTS:
            assert normal.apply(rows, (), load, load + rva, body=body, exception=0) == (True, emitted)
            execute(emitted, load + rva, expected)
        totals.update(layouts=1, code_references=len(refs), case_slots=len(rows) - len(refs),
                      loads_at_runtime=len(refs) * len(PLACEMENTS), static_files=1, normal_outputs=len(PLACEMENTS),
                      coincident_table_starts=len(set(offsets.values())) == 1)
        results.append(dict(table_order=[t.source_address for t in tables], references=refs,
                            tables=[t.target_offsets for t in tables], table_offsets=list(offsets.items()), rows=rows,
                            staged=body.hex(), emitted=emitted.hex(), static_sha256=result["file_sha256"]))
    return dict(sha256=REFERENCE_SHA256, fixtures=["two bound table records, separate symbols and local case labels",
                "constructed x86-64 address loads with repeated, forward and reverse references",
                "original classifier, encoder, placement, fixup queue and normal and static output-driver spans"],
                load_bases=PLACEMENTS, totals=totals, cases=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
