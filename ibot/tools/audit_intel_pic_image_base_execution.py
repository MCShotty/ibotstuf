"""Execute relocated PIC switches whose LEA uses the original image base."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_jump_fetches import NativeFetchReplay
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_selection import DecodedJumpSelection
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_index_execution import TABLE_RVA, TEXT_RVA, PicIndexExecution, execute
from .audit_intel_pic_load_relocation import TAG, PicLoadWriter
from .audit_intel_pic_table_emission import LAYOUT_BASE, ORIGINAL_BASE
from .audit_intel_promotion_guard_execution import STATIC_RVA


class ImageBasePicExecution(PicIndexExecution):
    def __init__(self, image):
        super().__init__(image)
        self.load_writer = PicLoadWriter(image)
        self.disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembly.detail = True

    def original_pattern(self, text, table, fallback, targets):
        displacement = fallback[1][3][4]
        assert fallback[1][0] == "MOVSX64rm32" and displacement[0] == SYMBOL
        assert any(kind == IMMEDIATE and value >> 56 == TAG for kind, value in fallback[1][3])
        base, load = (tuple(self.disassembly.disasm(text[row[2]:row[2] + 15], TEXT_RVA + row[2], count=1))[0]
                      for row in fallback[:2])
        operand = base.operands[1].mem
        assert base.mnemonic == "lea" and operand.base == capstone.x86.X86_REG_RIP
        assert base.address + base.size + operand.disp == 0
        assert load.mnemonic in ("mov", "movsxd") and load.operands[1].mem.disp == TABLE_RVA
        assert struct.unpack_from(f"<{len(targets)}i", table) == tuple(TEXT_RVA + case for case in targets)
        return load.mnemonic

    def replay(self, builder, built, fallback, original, index, targets, selected):
        text, table = original
        source_load = self.original_pattern(text, table, fallback, targets)
        guards = tuple(rows for _, rows in built[:-1])
        chosen = tuple((row, targets[row.indices[0]]) for row in selected)
        hits = {row.indices[0] for row in selected}
        register = getattr(x86, f"UC_X86_REG_{self.registers[index]}")
        for translated_rva in (STATIC_RVA, STATIC_RVA + 0x5000):
            image, fallback_offset, table_offset, destinations, load = self.write(
                builder, guards, fallback, text, chosen, targets, translated_rva=translated_rva, image_base_anchor=True,
            )
            operands, code, field, from_start = load
            load_offset = fallback_offset + from_start
            assert image.code[load_offset:load_offset + len(code)] == code
            _, load_fixups, diagnostics = self.load_writer.resolve(operands, code, field, load_offset, table_offset, 0, True, True)
            assert not diagnostics and load_fixups == ((4, 1, 1, table_offset, load_offset, load_offset + field.offset, 0),)
            entries = tuple((LAYOUT_BASE + destinations[case], ORIGINAL_BASE) for case in targets)
            staged, _, table_fixups = self.table_writer.emit_pic(entries, table_offset, 0x100)
            assert staged[table_offset:] == image.code[table_offset:]
            assert all(row[0] == 5 for row in table_fixups)
            assert len(image.original_fixups) == 1 and image.original_fixups[0][:4] == (1, 0, 1, 0)
            fixups = (*image.fixups, *load_fixups, *table_fixups)
            for base in BASES:
                translated = base + translated_rva
                accepted, output = self.runtime.apply(fixups, image.original_fixups, base, translated, body=image.code)
                expected = bytearray(image.code)
                assert apply_runtime_relocations(expected, fixups, image.original_fixups, base, translated)
                assert accepted and output == expected
                lea, indexed_load, *_ = self.disassembly.disasm(output[fallback_offset:table_offset], translated + fallback_offset)
                assert lea.mnemonic == "lea" and lea.address + lea.size + lea.operands[1].mem.disp == base
                assert indexed_load.mnemonic == "movsxd" and indexed_load.operands[1].mem.disp == translated_rva + table_offset
                assert struct.unpack_from(f"<{len(targets)}i", output, table_offset) == tuple(
                    translated_rva + destinations[case] for case in targets
                )
                for i, case in enumerate(targets):
                    baseline, _ = execute(base, TEXT_RVA, text, register, i, data=table)
                    result, used_fallback = execute(base, translated_rva, output, register, i, fallback=fallback_offset)
                    assert result == baseline == struct.unpack_from("<I", text, case + 1)[0]
                    assert used_fallback == (i not in hits)
                    self.totals.update(execution_pairs=1, direct_cases=not used_fallback, fallback_cases=used_fallback)
                self.digest.update(output)
            self.totals.update(translations=1, table_entries=len(entries), guard_branches=len(image.fixups),
                               load_fixups=len(load_fixups), original_image_references=len(image.original_fixups),
                               widened_source_loads=source_load == "mov")
            snapshot = dict(source_load=source_load, selected=sorted(hits), targets=targets, translated_rva=translated_rva,
                            table_offset=table_offset, load_fixups=load_fixups, table_fixups=table_fixups,
                            original_base_fixups=image.original_fixups)
            self.witnesses.setdefault(f"{source_load}_{translated_rva}_{len(targets)}_{len(hits)}", snapshot)


def compare(image):
    execution = ImageBasePicExecution(image)
    fetches = NativeFetchReplay(image, on_fallback=execution.replay)
    selection = DecodedJumpSelection(image, on_selection=fetches.replay)
    labels = DecodedJumpLabels(image, on_binding=selection.replay)
    discovery = DecodedJumpTables(image, on_discovery=labels.replay)
    for registers, swapped, wide, self_defined, prefix, targets in product(
        REGISTER_SETS[:2], (False, True), (False, True), (False, True), (0, 9), TARGET_PATTERNS,
    ):
        discovery.replay(registers, swapped, wide, self_defined, TABLE_RVA, prefix, targets)
    assert execution.totals["translations"] == 2 * selection.totals["by_index_accepts"]
    assert all(execution.totals[name] for name in ("direct_cases", "fallback_cases", "widened_source_loads"))
    return dict(totals=dict(execution.totals), witnesses=execution.witnesses, result_sha256=execution.digest.hexdigest())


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
    result = dict(sha256=digest, components=["pic-index-execution.json", "pic-load-relocation.json", "pic-table-emission.json"],
                  fixtures=["original-image-based LEA, signed or zero-extending input loads, and native selected index guards",
                            "source base and translated table locations supplied to native writers",
                            "two original bases and two translated text offsets with private execution"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
