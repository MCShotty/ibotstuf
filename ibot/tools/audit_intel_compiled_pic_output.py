"""Follow a compiler-generated table-relative switch through Intel's two output drivers."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.jump_tables import RelativeJumpTable, stage_relative_jump_tables
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, BlockAlignmentProbe
from .audit_intel_compiled_absolute_switch import CFLAGS, SOURCE
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import INIT_RELOCATION_STATE, RELOCATION_FLAG, WRITER
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_jump_validation import FUNCTION, TABLE
from .audit_intel_icp_pic_classification import INSTRUCTIONS
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_table_emission import PIC_FIXUP
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION


def build_pic(directory, index_bits, scheduled, *, source_text=SOURCE, table_slots=8):
    source = source_text if index_bits == 32 else source_text.replace("unsigned index", "unsigned long long index")
    (directory / "choose.c").write_text(source)
    flags = [f for f in CFLAGS if f != "-fno-pie"] + ["-fPIC"]
    if not scheduled:
        flags.append("-fno-schedule-insns2")
    subprocess.run(["gcc", *flags, "-c", "choose.c", "-o", "choose.o"], cwd=directory, check=True)
    base = 0x140000000
    subprocess.run(["ld", "-m", "i386pep", "--no-insert-timestamp", "--build-id=none", "--image-base", hex(base),
                    f"--section-start=.text={FUNCTION:#x}", f"--section-start=.rodata={TABLE:#x}",
                    "--subsystem", "console", "-e", "choose", "-o", "choose.pe", "choose.o"], cwd=directory, check=True)
    name = subprocess.check_output(["nm", "-S", "--defined-only", "choose.o"], cwd=directory, text=True)
    symbol, = (line.split() for line in name.splitlines() if line.endswith(" T choose"))
    path = directory / "choose.pe"
    data = path.read_bytes()
    pe = pefile.PE(data=data)
    entry, size = pe.OPTIONAL_HEADER.AddressOfEntryPoint, int(symbol[1], 16)
    assert pe.OPTIONAL_HEADER.ImageBase == base and base + entry == FUNCTION
    section = pe.get_section_by_rva(TABLE - base)
    assert (section.Name.rstrip(b"\0"), section.Misc_VirtualSize, section.VirtualAddress + base) == (b".rodata", 4 * table_slots, TABLE)
    rows, ranges = observe_instruction_ranges(path, pe, {"choose": (entry, entry + size)})
    return pe, data, rows, ranges


def bind_switch(intel, binder, pe, source, size, *, start_rva=None):
    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint if start_rva is None else start_rva
    code = pe.get_data(entry, size)
    intel.decoder.load(code)
    guard, = (r for r in source.values() if r.mnemonic == "ja")
    jump, = (r for r in source.values() if r.mnemonic == "jmp")
    boundaries, locations, records, names = [], [], [], []
    for rva, row in source.items():
        offset = rva - entry
        status, decoded = intel.decoder.decode(offset, size - offset, FUNCTION, include_memory=True)
        assert status == 0 and (decoded.address, decoded.size) == (FUNCTION + offset, row.size)
        boundaries.append(offset)
        if guard.address < rva <= jump.address:
            if row.mnemonic == "mov":
                assert decoded.opcode == 499 and all(op[0] == 2 for op in decoded.operands)
                record = (intel.opcodes["MOV32rr"], tuple(map(intel.from_register, decoded.operands)))
            else:
                record = intel.ir(decoded)
            assert intel.encode(*record) == row.bytes
            records.append(record)
            locations.append(offset)
            names.append(intel.encoder.opcode_name(record[0]))
    kind, fields = intel.classifier.classify(records[:-1], transfer=records[-1], locations=locations)
    assert kind == 3
    lea, add, load = ((fields[i] - INSTRUCTIONS) // 32 for i in (0, 5, 6))
    assert [names[i] for i in (lea, load, add, -1)] == ["LEA64r", "MOVSX64rm32", "ADD64rr", "JMP64r"]
    assert fields[1:5] == (intel.register("rip")[1], 0, records[lea][1][4][1], 0)
    lea_pc = locations[lea]
    table = FUNCTION + lea_pc + source[entry + lea_pc].size + fields[3]
    assert table == TABLE
    index = records[load][1][3][1]
    intel.classifier.mark_pic(kind, fields, index=index, lea_register=records[lea][1][0][1],
                              table_displacement=0, self_defined=False, start_address=table)
    table_rva = table - pe.OPTIONAL_HEADER.ImageBase
    slot_count = source[entry].operands[1].imm + 1
    assert source[entry].mnemonic == "cmp" and pe.get_section_by_rva(table_rva).Misc_VirtualSize == 4 * slot_count
    raw = pe.get_data(table_rva, 4 * slot_count)
    signed = struct.unpack(f"<{slot_count}i", raw)
    accepted, addresses, fragment = intel.scanner.scan(signed, pic=True, disassembled=boundaries, section_prefix=0)
    assert accepted and fragment == 0 and addresses == tuple(table + word for word in signed)
    registered, _, registered_index, bias, site, instructions = binder.register_decoded(
        intel.classifier, fields, raw, boundaries, table, accepted)
    assert registered_index == index and bias == 0 and site == locations[-1]
    entries, queued = binder.populate(registered, True)
    slot_offsets = tuple(a - FUNCTION for a in entries)
    assert entries == addresses and queued == tuple(sorted(set(slot_offsets)))
    symbols, _, _, edge_vector = binder.setup_labels(entries)
    binder.put(JUMP_TABLES, "B", 0)
    binder.machine.emu_start(0x208F57, 0x208F5E, count=1)
    assert binder.get(JUMP_TABLES, "B") == (1,)
    binder.notifications, binder.lookups = [], []
    binder.bind()
    assert binder.get(JUMP_TABLES, "B") == (2,) and binder.notifications == [2] and binder.lookups == list(entries)
    first, end, _ = binder.get(registered + 0x88, "3Q")
    assert end - first == 8 * slot_count
    labels = binder.get(first, f"{slot_count}Q")
    assert labels == tuple(symbols[offset] for offset in slot_offsets)
    edge_data, count = binder.get(edge_vector, "QI")
    taken_pairs = tuple(binder.get(edge_data + 8 * i, "2I") for i in range(count))
    assert count == slot_count and taken_pairs == tuple((site, off) for off in slot_offsets)
    bound_lea = binder.instruction(instructions[0])
    assert bound_lea[0] == names[lea] and bound_lea[3][4][0] == SYMBOL
    assert bound_lea[3][:4] == records[lea][1][:4] and bound_lea[3][5] == records[lea][1][5]
    marked = {lea_pc: (binder, instructions[0]), locations[load]: (binder, instructions[1]),
              locations[add]: (intel.classifier, fields[5]), site: (binder, instructions[2])}
    return dict(code=code, labels=labels, case_offsets=slot_offsets, taken_pairs=taken_pairs, fallback=guard.operands[0].imm - entry,
                lea=lea_pc, lea_row=(intel.opcodes[bound_lea[0]], bound_lea[3][:6]), lea_size=source[entry + lea_pc].size,
                fetch_names=names, fetch_offsets=locations, source_words=signed, marked=marked)


def write_translation(intel, tables, normal, static, alignment, pe, original, switch):
    options = pe.OPTIONAL_HEADER
    section_rva = options.SizeOfImage
    base = options.ImageBase + section_rva
    code, lea = bytearray(switch["code"]), switch["lea"]
    prefix, gap, effective = alignment.place(len(code), 0, 4 * len(switch["labels"]), 8, optional=False, shortened=False)
    padding = alignment.pad(len(code), threshold=DEFAULT_THRESHOLD, reserved=8)
    assert effective == 8 and prefix == len(code) + gap and len(padding) == gap
    opcode, operands = switch["lea_row"]
    encoder = intel.encoder
    encoder.set_instruction(opcode, (*operands[:4], (SYMBOL, EXPRESSION), operands[5]))
    _, fix = encoder.encode()
    assert fix is not None and base + prefix - (base + lea) <= 0x7FFFFFFF
    repaired = encoder.apply_fixup(prefix - lea + fix.addend - fix.offset)
    assert len(repaired) == switch["lea_size"]
    code[lea:lea + len(repaired)] = repaired
    leading = bytes(code) + padding
    assert leading[:lea] == switch["code"][:lea] and leading[lea + len(repaired):len(code)] == switch["code"][lea + len(repaired):]
    tables.invoke(INIT_RELOCATION_STATE)
    assert tables.get(RELOCATION_FLAG, "2B") == (0, 0)
    block, instructions, head = tables.lower_table(switch["labels"], switch["case_offsets"], 0, prefix, 1, 0,
                                                   layout_base=base, leading_bytes=leading)
    staged, fields = tables.resolve_table_block(block, instructions, prefix, 0x100, 4, PIC_FIXUP,
                                                leading_block=head, leading_bytes=leading, layout_base=base, relocation_flag=None)
    words = tuple(tables.get(field, "i")[0] for field in fields)
    assert words == tuple(off - prefix for off in switch["case_offsets"])
    rows = tuple(tables.data_rows(WRITER + 0xF0))
    assert [r[0] for r in rows] == [6] * len(words) and not tables.diagnostics and not tables.data_rows(WRITER + 0xD8)
    portable = stage_relative_jump_tables(bytes(code), (RelativeJumpTable(TABLE, switch["case_offsets"]),))
    assert (portable.table_offsets, portable.data, portable.relocations) == (((TABLE, prefix),), staged, rows)
    expected = leading + struct.pack(f"<{len(words)}i", *words)
    assert staged == leading + bytes(4 * len(words))
    ok, runtime = normal.apply(rows, (), options.ImageBase, base, body=staged, exception=0)
    assert ok and runtime == expected
    raw_end = pe.get_overlay_data_start_offset()
    status = static.write_image(original, staged, section_rva, len(original) if raw_end is None else raw_end, options.FileAlignment,
                                options.SectionAlignment, False, fixups=(rows, ()), exception_words=(), exception_ranges=())
    assert status["status"] == "appended"
    cell, = static.get(FRAME - 0x10, "Q")
    start, length = static.get(cell, "QI")
    output = bytes(static.machine.mem_read(start, length))
    emitted = pefile.PE(data=output, fast_load=True)
    section = emitted.sections[-1]
    assert section.Name.rstrip(b"\0") == b".static" and section.VirtualAddress == section_rva
    assert emitted.get_data(section_rva, len(expected)) == expected
    return emitted, dict(added_rva=section_rva, table_offset=prefix, padding=padding.hex(), repaired_lea=repaired.hex(), emitted_words=words,
                         relocations=rows, static_sha256=status["file_sha256"], normal_relocated_bytes=len(runtime))


def execute(pe, switch, result, load_base, translated, index_bits):
    original = pe.OPTIONAL_HEADER.ImageBase
    rva = result["added_rva"] if translated else FUNCTION - original
    entry = load_base + rva
    table = entry + result["table_offset"] if translated else load_base + TABLE - original
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    for section in pe.sections:
        name = section.Name.rstrip(b"\0")
        if name in (b".text", b".rodata", b".static"):
            address = load_base + section.VirtualAddress
            size = (max(section.Misc_VirtualSize, section.SizeOfRawData) + 4095) & -4096
            vm.mem_map(address, size, UC_PROT_READ | (UC_PROT_EXEC if name != b".rodata" else 0))
            vm.mem_write(address, section.get_data())
    stack, done = 0x7400808, 0x7402000
    vm.mem_map(stack & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(stack, struct.pack("<Q", done))
    visits, reads = [], []
    for off in (*switch["case_offsets"], switch["fallback"]):
        vm.hook_add(UC_HOOK_CODE, lambda m, pc, sz, user: visits.append(pc), begin=entry + off, end=entry + off)
    for address in (load_base + TABLE - original, load_base + result["added_rva"] + result["table_offset"]):
        vm.hook_add(UC_HOOK_MEM_READ, lambda m, access, pc, sz, v, user: reads.append((pc, sz)),
                    begin=address, end=address + 31)
    runs = 0
    for index in (*range(10), 0xFFFFFFFF, 0x100000000, 0x100000005, 0xFFFFFFFF00000007, 0xFFFFFFFFFFFFFFFF):
        effective = index & ((1 << index_bits) - 1)
        for value in (0, 1, 0x1234567, 0x80000000, 0xFFFFFFFF):
            visits.clear()
            reads.clear()
            for reg, val in ((x86.UC_X86_REG_RCX, index), (x86.UC_X86_REG_EDX, value), (x86.UC_X86_REG_RSP, stack)):
                vm.reg_write(reg, val)
            vm.emu_start(entry, done, count=40)
            results = (value + 11, value * 7, value ^ 0x81, value >> 5, value - 13, value | 0x410, value * value, ~value)
            expected, target = (results[effective], switch["case_offsets"][effective]) if effective < 8 else (0, switch["fallback"])
            assert (vm.reg_read(x86.UC_X86_REG_RIP), vm.reg_read(x86.UC_X86_REG_RSP)) == (done, stack + 8)
            assert vm.reg_read(x86.UC_X86_REG_EAX) == expected & 0xFFFFFFFF and visits == [entry + target]
            assert reads == ([(table + effective * 4, 4)] if effective < 8 else [])
            runs += 1
    return runs


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    intel, binder = DecodedJumpTables(image), DecodedJumpLabels(image)
    tables, normal, static = NativePicTableLowerer(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    alignment = BlockAlignmentProbe(image)
    results = []
    with TemporaryDirectory() as temp:
        for bits, scheduled in ((32, True), (32, False), (64, True)):
            pe, original, source, ranges = build_pic(Path(temp), bits, scheduled)
            size = ranges["choose"]["end_rva"] - ranges["choose"]["start_rva"]
            switch = bind_switch(intel, binder, pe, source, size)
            emitted, result = write_translation(intel, tables, normal, static, alignment, pe, original, switch)
            runs = [dict(load_base=base, translated=moved, calls=execute(emitted, switch, result, base, moved, bits))
                    for base in (pe.OPTIONAL_HEADER.ImageBase, 0x400000) for moved in (False, True)]
            results.append(dict(index_bits=bits, scheduler_enabled=scheduled, source_sha256=hashlib.sha256(original).hexdigest(),
                                ranges=ranges, source_table=TABLE, source_words=switch["source_words"], cases=switch["case_offsets"],
                                fetch_opcodes=switch["fetch_names"], fetch_offsets=switch["fetch_offsets"], emitted=result, runs=runs))
    return dict(sha256=REFERENCE_SHA256, input_placement="Linked .text and .rodata at the two reader fixture addresses",
                output_placement="Compiled body order with the bound table eight-byte aligned in the new PE section",
                input_calls=sum(r["calls"] for c in results for r in c["runs"] if not r["translated"]),
                translated_calls=sum(r["calls"] for c in results for r in c["runs"] if r["translated"]), cases=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
