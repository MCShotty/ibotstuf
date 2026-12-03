"""Compare native RIP discovery, symbol binding and emitted data fixups on the retained functions."""

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
from capstone import x86
import pefile
from unicorn import UC_PROT_READ

from ibot.reference.decoded_call_promotion import SYMBOL
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.llvm_x86_decode import SourceInstruction, decode_source
from ibot.reference.rip_relative import rip_displacement_field, rip_displacement_operand
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.x86_shortening import IMMEDIATE
from . import audit_intel_packaged_table_references as native
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_x86_emission import EXPRESSION, INST, EmissionProbe
from .audit_intel_x86_shortening import OPCODE_COUNT
from .llvm19_mc import build_encoder


@dataclass(frozen=True)
class DataReference:
    source: SourceInstruction
    extent: tuple[int, int]
    target: int
    operand: int
    field: int
    group: str

    def with_displacement(self, kind, value):
        inst = self.source.instruction
        operands = list(inst.operands)
        operands[self.operand] = (kind, value)
        return inst._replace(operands=tuple(operands))


def source_references(image, tool, md, probe, opcodes):
    base = image.OPTIONAL_HEADER.ImageBase
    prior = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    probe.setup()
    probe.put(probe.owner + 0xF8, 'B', 1)
    probe.put(native.BC + 0x3E8, 'Q', native.BUILDER)
    counts, found = Counter(), []

    def check(row, asm, extent, group):
        assert (asm.address, asm.size) == (row.address, row.size)
        inst = row.instruction
        operand = rip_displacement_operand(inst.operands)
        memory = [o.mem for o in asm.operands if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP]
        assert bool(memory) == (operand is not None)
        if operand is None:
            result = probe.process(row, (opcodes[inst.opcode], inst.operands), False)
            assert result == inst.operands
            return
        target, = (row.address - base + row.size + m.disp for m in memory)
        assert inst.operands[operand] == (IMMEDIATE, asm.disp)
        field = rip_displacement_field(asm.bytes)
        # Capstone 5.0.6 reports size 2 on some 0x66-prefixed SIMD operands.
        # The decoded displacement and the four actual source bytes agree.
        assert asm.disp_offset == field and int.from_bytes(asm.bytes[field:field + 4], 'little', signed=True) == asm.disp
        assert row.encoded == bytes(asm.bytes)
        found.append(DataReference(row, extent, target, operand, asm.disp_offset, group))

    for meta in prior['source'].values():
        start, end = meta['begin_rva'], meta['end_rva']
        raw = image.get_data(start, end - start)
        assert len(raw) == meta['source_bytes'] and hashlib.sha256(raw).hexdigest() == meta['sha256']
        rows = decode_source(tool, raw, base + start)
        assert len(rows) == meta['instructions']
        for row, asm in zip(rows, md.disasm(raw, base + start), strict=True):
            check(row, asm, (start, end), 'retained')
        counts['functions'] += 1
        counts['instructions'] += len(rows)
        counts['source_bytes'] += len(raw)
    counts['references'] = len(found)
    counts['non_references'] = counts['instructions'] - len(found)
    assert (counts['functions'], counts['instructions'], counts['references']) == (9, 1997, 26)

    # Two other instructions from the same PE carry one or four bytes after disp32.
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXCEPTION']])
    for pc, after in ((0x1478, 1), (0x8505, 4)):
        extent, = ((s.struct.BeginAddress, s.struct.EndAddress) for s in image.DIRECTORY_ENTRY_EXCEPTION
                   if s.struct.BeginAddress <= pc < s.struct.EndAddress)
        asm, = md.disasm(image.get_data(pc, 15), base + pc, count=1)
        assert asm.size - asm.disp_offset - 4 == after
        row, = decode_source(tool, asm.bytes, base + pc)
        check(row, asm, extent, 'packaged immediate control')

    # Construct vector controls targeting a known data address, outside the retained workload.
    for i, encoding in enumerate(('c5 f8 10 05 00000000', 'c4 e2 79 18 05 00000000',
                                  '62 f1 7c 48 10 05 00000000', '66 0f 3a 14 05 00000000 03')):
        pc = 0x400000 + 0x20 * i
        raw = bytearray.fromhex(encoding)
        asm, = md.disasm(raw, base + pc)
        disp = found[0].target - pc - asm.size
        raw[asm.disp_offset:asm.disp_offset + 4] = disp.to_bytes(4, 'little', signed=True)
        row, = decode_source(tool, raw, base + pc)
        asm, = md.disasm(raw, base + pc)
        check(row, asm, (pc, pc + len(raw)), 'constructed encoding control')
    return counts, found


def native_bindings(image, probe, opcodes, refs):
    base = image.OPTIONAL_HEADER.ImageBase
    sections = {}
    for ref in refs:
        section = image.get_section_by_rva(ref.target)
        start, size = section.VirtualAddress, section.Misc_VirtualSize
        if start not in sections:
            # Keep the section's entire virtual extent available, including zero-filled data.
            storage = 0x12000000 + start
            probe.machine.mem_map(storage, (size + 0xfff) & ~0xfff, UC_PROT_READ)
            probe.machine.mem_write(storage, section.get_data()[:size])
            sections[start] = storage
        record = (opcodes[ref.source.instruction.opcode], ref.source.instruction.operands)
        for loaded in (base, native.SECOND_BASE):
            row = replace(ref.source, address=ref.source.address - base + loaded)
            for section_symbol in (False, True):
                probe.setup(b'\0', data_name=b'region_data', section_prefix=0)
                probe.put(native.SECTION + 0x38, '2Q', sections[start], size)
                delta = probe.prepare_reference(loaded, start, size, ref.target, 1, ref.extent, section_symbol)
                result = probe.process(row, record, True)
                operand = ref.operand
                assert (probe.effective, probe.resolution) == (loaded + ref.target, (native.DATA_SYMBOL, delta))
                assert probe.expression_offset(result[operand]) == delta == (ref.target - start if section_symbol else 0)
                assert result[:operand] + result[operand + 1:] == record[1][:operand] + record[1][operand + 1:]
                assert not probe.reads and not probe.classifications


def emitted_fields(image, tool, md, opcodes, refs):
    base = image.OPTIONAL_HEADER.ImageBase
    zero = encode_fixed_rows((r.with_displacement(IMMEDIATE, 0) for r in refs), tool)
    source_rvas = {r.target: r.target for r in refs}
    rows = tuple(r.with_displacement(SYMBOL, r.target) for r in refs)
    fn = DecodedFunction(0, (DecodedBlock(0, rows, 1),), (0,), 1)
    writer = emit_guarded_call_image({1: fn}, (1,), {}, lambda row: zero[encoding_key(row)],
                                     source_rvas=source_rvas, original_address_tag=None)
    backend = EmissionProbe(image)
    witnesses, placements = [], []
    for ix, translated in enumerate((0x700000, 0x3000000)):
        code = bytearray(writer.image.code)
        assert apply_runtime_relocations(code, (), writer.original_relocations, base, base + translated)
        at = 0
        for i, (ref, relocation) in enumerate(zip(refs, writer.original_relocations, strict=True)):
            row = ref.source
            inst = ref.with_displacement(SYMBOL, EXPRESSION)
            backend.set_instruction(opcodes[inst.opcode], inst.operands)
            backend.put(INST + 4, 'I', inst.flags)
            raw, fixup = backend.encode()
            assert fixup and raw == zero[encoding_key(ref.with_displacement(IMMEDIATE, 0))]
            assert fixup.offset == ref.field and raw[fixup.offset:fixup.offset + 4] == bytes(4)
            assert backend.fixup_type(fixup.kind)[1] == 4
            assert -fixup.addend == len(raw) - ref.field
            assert relocation == (1, 0, 1, ref.target, at, at + fixup.offset, -fixup.addend)
            pc = translated + at
            disp = ref.target - pc - fixup.offset + fixup.addend
            final = backend.apply_fixup(disp)
            assert final == code[at:at + len(raw)]
            asm, = md.disasm(final, base + pc)
            assert asm.disp == disp and asm.address + asm.size + asm.disp == base + ref.target
            assert (disp > 0) == (ix == 0)
            if ix == 0:
                section = image.get_section_by_rva(ref.target)
                witnesses.append(dict(group=ref.group, function_rva=ref.extent[0], source_rva=row.address - base,
                                      source_hex=row.encoded.hex(), opcode=inst.opcode, target_rva=ref.target,
                                      section=section.Name.rstrip(b'\0').decode(), section_addend=ref.target - section.VirtualAddress,
                                      operand=ref.operand, field=ref.field, fixup_kind=fixup.kind,
                                      pc_bias=-fixup.addend, replay_offset=at, final_hex=[]))
            witnesses[i]['final_hex'].append(final.hex())
            at += len(raw)
        assert at == len(code)
        placements.append(dict(translated_rva=translated, size=at, sha256=hashlib.sha256(code).hexdigest()))
    return witnesses, placements


def compare(image, tool):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    probe = native.PackagedReferenceProbe(image)
    opcodes = {probe.opcode_name(i): i for i in range(OPCODE_COUNT)}
    counts, refs = source_references(image, tool, md, probe, opcodes)
    native_bindings(image, probe, opcodes, refs)
    sites, placements = emitted_fields(image, tool, md, opcodes, refs)
    return dict(sha256=REFERENCE_SHA256, retained_scan=counts,
                binding_bases=[image.OPTIONAL_HEADER.ImageBase, native.SECOND_BASE],
                symbol_spans=['one byte starting at the target', 'the containing PE section'],
                placements=placements, sites=sites,
                scope=['Retained source extents from the profile admission replay plus two other packaged instructions',
                       'Four constructed vector controls exercise additional x86 encoding maps',
                       'Original predicate, effective address, data-symbol resolver, MC expression, encoder and backend fixup',
                       'Known data symbols supplied at both granularities, with the original default relocation flag',
                       'Instruction sequence placed at two test addresses independently of final module alignment'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    with TemporaryDirectory() as tmp:
        result = compare(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
