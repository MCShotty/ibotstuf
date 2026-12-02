"""Carry the naturally registered switch into Intel's writer and both output drivers."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile

from .audit_intel_absolute_table_output import resolve_absolute_table
from .audit_intel_compiled_absolute_switch import CompiledAbsoluteSwitch, build, decode_jump, execute_source
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import INIT_RELOCATION_STATE, RELOCATION_FLAG
from .audit_intel_icp_jump_registry import LOOKUP
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_static_image_emission import StaticEmissionProbe


def coff_symbol(data, image, name):
    start, count = image.FILE_HEADER.PointerToSymbolTable, image.FILE_HEADER.NumberOfSymbols
    assert start == image.get_overlay_data_start_offset()
    strings = start + count * 18
    assert strings + struct.unpack_from('<I', data, strings)[0] == len(data)
    found = []
    index = 0
    while index < count:
        offset = start + index * 18
        inline, value, section, _, kind, aux = struct.unpack_from('<8sIhHBB', data, offset)
        if inline.rstrip(b'\0') == name:
            assert kind == 2 and section > 0
            found.append((index, image.sections[section - 1].VirtualAddress + value))
        index += 1 + aux
    assert index == count
    (result,) = found
    return result


def bound_cases(probe, table_va, source, entries):
    table = probe.invoke(LOOKUP, BC, table_va)
    assert table and probe.get(table + 0x30, 'Q') == (table_va,)
    assert probe.get(table + 0x58, 'q') == (0,) and probe.get(table + 0x80, 'B') == (0,)
    assert probe.get(probe.owner + 0xF8, '2B') == (1, 0)
    begin, end, capacity = probe.get(table + 0x88, '3Q')
    assert end == begin + len(entries) * 8 <= capacity
    labels = probe.get(begin, f'{len(entries)}Q')
    assert len(set(labels)) == len(entries)
    data, count, capacity = probe.get(probe.owner + 0x2C0, 'Q2I')
    assert count == len(labels) <= capacity
    edges = tuple(probe.get(data + 8 * i, '2I') for i in range(count))
    assert edges == tuple((source, offset) for offset in entries)
    return labels, tuple(destination for _, destination in edges)


def apply_to_source(static, original, image, facts, body, rows, symbol_index):
    options = image.OPTIONAL_HEADER
    raw = image.get_overlay_data_start_offset()
    rva = options.SizeOfImage
    result = static.write_image(original, body, rva, raw, options.FileAlignment, options.SectionAlignment, False,
                                fixups=(rows, ()), exception_words=(), exception_ranges=())
    accepted = not rows
    assert result['status'] == ('appended' if accepted else 'fixups_rejected')
    cells, = static.get(FRAME - 0x10, 'Q')
    pointer, size = static.get(cells, 'QI')
    output = bytes(static.machine.mem_read(pointer, size))
    assert hashlib.sha256(output).hexdigest() == result['file_sha256']
    emitted = pefile.PE(data=output, fast_load=True)
    for section in image.sections:
        assert emitted.get_data(section.VirtualAddress, section.SizeOfRawData) == image.get_data(section.VirtualAddress, section.SizeOfRawData)
    added = emitted.sections[-1]
    assert added.Name.rstrip(b'\0') == b'.static' and added.VirtualAddress == rva
    assert emitted.get_data(rva, len(body)) == (body if accepted else bytes(len(body)))
    original_calls = execute_source(emitted, facts)
    copied_calls = execute_source(emitted, facts, entry_rva=rva) if accepted else 0

    symbol_pointer = emitted.FILE_HEADER.PointerToSymbolTable
    moved = raw + added.SizeOfRawData
    overlay = original[raw:]
    assert symbol_pointer == raw and emitted.FILE_HEADER.NumberOfSymbols == image.FILE_HEADER.NumberOfSymbols
    assert output[moved:moved + len(overlay)] == overlay
    symbol_slot = 18 * symbol_index
    assert output[moved + symbol_slot:moved + symbol_slot + 8] == b'choose\0\0'
    assert output[symbol_pointer + symbol_slot:symbol_pointer + symbol_slot + 8] != b'choose\0\0'
    return dict(**result, original_entry_calls=original_calls, copied_entry_calls=copied_calls,
                coff_symbol_table_pointer=symbol_pointer, actual_coff_table_offset=moved,
                coff_symbol_count=image.FILE_HEADER.NumberOfSymbols, choose_symbol_index=symbol_index)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f'Unexpected Intel reference SHA-256 {digest}')
    original = pefile.PE(str(dll), fast_load=True)
    detector, decoder = CompiledAbsoluteSwitch(original), DecodedJumpTables(original)
    writer = NativePicTableLowerer(original)
    normal, static = NormalTableHandoff(original), StaticEmissionProbe(original)
    results = []
    with TemporaryDirectory() as temp:
        for base in (0x400000, 0x60000000):
            image, source, facts = build(Path(temp), base)
            pe = (Path(temp) / 'select.pe').read_bytes()
            symbol_index, entry = coff_symbol(pe, image, b'choose')
            assert entry == image.OPTIONAL_HEADER.AddressOfEntryPoint
            text = image.get_section_by_rva(entry)
            assert entry == text.VirtualAddress
            prefix = image.get_data(entry, text.Misc_VirtualSize)
            assert len(prefix) % 8 == 0
            layout = base + image.OPTIONAL_HEADER.SizeOfImage
            raw = decode_jump(decoder, source, facts)
            for lookup in (False, True):
                registered = detector.check(image, source, facts, raw, 'constructor default', lookup)
                table_va = base + facts['table_rva']
                targets = tuple(address - (base + entry) for address in registered['populated'])
                labels, offsets = bound_cases(detector, table_va, facts['jump_rva'] - entry, targets)
                writer.put(RELOCATION_FLAG, '2B', 0xA5, 0x5A)
                writer.invoke(INIT_RELOCATION_STATE)
                assert writer.get(RELOCATION_FLAG, '2B') == (0, 0)
                body, staged, rows = resolve_absolute_table(writer, labels, offsets, len(prefix), 0x100, None, True, layout,
                                                           table_address=table_va, leading_bytes=prefix)
                assert staged == tuple(layout + offset for offset in offsets)
                assert rows == tuple((0, 1, 1, offset, site, site, 0) for i, offset in enumerate(offsets)
                                     for site in (len(prefix) + i * 8,))
                assert body == prefix + bytes(8 * len(labels)) and writer.diagnostics == [0x15823B] * len(labels)
                assert writer.get(RELOCATION_FLAG, '2B') == (0, 0)
                for queue_name, queue in (('native absolute rows', rows), ('empty queue control', ())):
                    ok, buffer = normal.apply(queue, (), base, layout, body=body, exception=0)
                    assert ok == (not queue) and buffer == body
                    output = apply_to_source(static, pe, image, facts, body, queue, symbol_index)
                    results.append(dict(source_sha256=facts['sha256'], source_base=base, relocation_lookup=lookup,
                                        queue=queue_name, table_address=table_va, source_text_bytes=len(prefix),
                                        layout_address=layout, placed_descriptor_words=staged, native_rows=rows,
                                        submitted_row_count=len(queue), normal_reached_thunk_call=ok, static_output=output))
    return dict(sha256=digest, results=results, fixtures=[
        'two independently GCC-linked PE files with the real source text, switch, relocation directory and COFF overlay',
        'numeric transfer discovered and populated by Intel, then original bound label identities copied to private writer storage',
        'supplied placement preserves compiled function offsets and puts the original text before the eight emitted table slots',
        'actual relocation initializer and output drivers, with a separate empty-queue control for the same staged bytes',
        'the copied instruction in the accepted control retains the compiled operand and dispatches through the original PE table',
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
