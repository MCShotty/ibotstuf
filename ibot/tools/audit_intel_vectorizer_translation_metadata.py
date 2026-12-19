"""Carry the vectorized caller's native fixups into finished translation metadata."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.translation_metadata import read_translation_relocations
from ibot.reference.x86_relaxation import x86_nop_padding
from .audit_intel_function_data_emission import IMAGE_BASE, LAYOUT_BASE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_translation_metadata import RANGES, TranslationMetadataProbe
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_relocated_calls import LAYOUTS, emit_rows, row_symbol
from .audit_intel_vectorizer_writer_layout import check_layout, prepare_blocks
from .audit_intel_vectorizer_writer_symbols import ORIGINAL_BASE, VectorizerWriterSymbolProbe, symbolic_inputs
from .audit_intel_x86_emission import EmissionProbe


class VectorizerTranslationMetadataProbe(VectorizerWriterSymbolProbe, TranslationMetadataProbe):
    code_ranges = {**VectorizerWriterSymbolProbe.code_ranges, **TranslationMetadataProbe.code_ranges}


def original_rows(probe):
    caller = probe.pointer_vector(probe.function + 0x3E0)
    excluded = ("PHI", "JMP_1", "JCC_1")
    caller_rows = tuple(tuple(row for row in probe.read_block_code(block) if row.opcode not in excluded)
                        for block in caller)
    source, = probe.pointer_vector(probe.helper + 0x3E0)
    final, = probe.pointer_vector(probe.final_helper + 0x3E0)
    helpers = probe.read_block_code(source), probe.read_block_code(final)
    source_symbol, final_symbol = (probe.calls(caller_rows[i][:3]) for i in (2, -1))
    source_literal, = {row_symbol(probe, row) for row in helpers[0] if row.opcode == "VMOVSSrm"}
    assert {row_symbol(probe, row) for row in helpers[1] if row.opcode == "VBROADCASTSSYrm"} == {source_literal}
    assert final_symbol == probe.registered_symbol(probe.final_helper)[0]
    return caller_rows, helpers, (source_symbol, final_symbol, source_literal)


def place_caller(parts, layout):
    caller = bytearray()
    for block, (part, start) in enumerate(zip(parts, layout["offsets"], strict=True)):
        assert part["address"] == start
        caller.extend(x86_nop_padding(start - len(caller), 2, 0))
        caller.extend(bytes.fromhex(part["code"]))
        for branch in layout["fixups"]:
            if branch["block"] == block:
                assert len(caller) == branch["address"]
                caller.extend(bytes.fromhex(branch["bytes"]))
    assert len(caller) == layout["size"]
    return bytes(caller)


def check_records(decoder, regions, data):
    actual = read_translation_relocations(data)
    assert actual.earlier_tables == (None, None) and not actual.remaining and not actual.words
    coordinates = {
        instruction.address: instruction
        for start, code in regions
        for instruction in decoder.disasm(code, start + LAYOUT_BASE)
    }
    for mapped, base, rows in ((1, IMAGE_BASE, actual.layout), (0, ORIGINAL_BASE, actual.trampolines)):
        for kind, category, relative, target, site, field, width in rows:
            assert (category, relative) == (mapped, 1) and kind == (3 if width == 1 else 1)
            instruction = coordinates[site + IMAGE_BASE]
            offset = field - site
            assert offset + width == instruction.size
            displacement = int.from_bytes(instruction.bytes[offset:], "little", signed=True)
            assert instruction.address + instruction.size + displacement == target + base
    return len(actual.layout), len(actual.trampolines)


def check_buffers(probe, encoder, writer, decoder, blocks, taken_exit, *, region_hashes=False):
    names = ("source_helper", "final_helper", "literal")
    witnesses = []
    caller_rows, helpers, symbols = original_rows(probe)
    for alignment, (direction, placements) in product((0, 64), LAYOUTS.items()):
        layout = check_layout(writer, decoder, blocks, taken_exit, alignment, True)
        addresses = dict(zip(names, placements[2:], strict=True))
        targets = {symbol: (name, addresses[name]) for name, symbol in zip(names, symbols, strict=True)}
        fragments = (*caller_rows, *helpers)
        starts = (*layout["offsets"], placements[2], placements[3])
        parts = [emit_rows(probe, encoder, decoder, rows, address, targets)
                 for rows, address in zip(fragments, starts, strict=True)]
        inputs = tuple(item for part, rows in zip(parts, fragments, strict=True)
                       for item in symbolic_inputs(decoder, part, rows))
        layout_rows, old_rows = writer.apply_symbols(probe.opcodes, inputs, addresses, "mixed")
        assert (len(layout_rows), len(old_rows)) == (len(layout["fixups"]) + 6, 32)
        rows = tuple(layout_rows), tuple(old_rows), ()
        data = writer.serialize(rows, (), (None, None), 16)
        caller = place_caller(parts[:len(blocks)], layout)
        helper_regions = tuple((part["address"], bytes.fromhex(part["code"])) for part in parts[-2:])
        regions = ((0, caller), *helper_regions)
        new_count, old_count = check_records(decoder, regions, data)
        witnesses.append(dict(taken_exit=taken_exit, alignment=alignment, literal_placement=direction,
                              caller_bytes=len(caller), helper_bytes=[len(code) for _, code in helper_regions],
                              new_image_rows=new_count, original_image_rows=old_count,
                              metadata_bytes=len(data), metadata_sha256=hashlib.sha256(data).hexdigest()))
        if region_hashes:
            witnesses[-1]["code_sha256"] = [hashlib.sha256(code).hexdigest() for _, code in regions]
    return witnesses


def compare(probe, encoder, writer):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = []
    for taken_exit in (False, True):
        blocks = prepare_blocks(probe, encoder, taken_exit)
        witnesses.extend(check_buffers(probe, encoder, writer, decoder, blocks, taken_exit))
    return dict(buffers=len(witnesses), relocations=sum(row["new_image_rows"] + row["original_image_rows"]
                                                       for row in witnesses), witnesses=witnesses)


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
    _, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    result = dict(sha256=digest, ranges=ranges,
                  **compare(VectorizerDriverReturnProbe(image), EmissionProbe(image),
                            VectorizerTranslationMetadataProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
