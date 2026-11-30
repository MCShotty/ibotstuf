"""Execute Intel's optional target-address PIC guards with native RIP-relative fixups."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.promotion import select_jump_table_register
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_jump_fetches import DecodedFetchProbe
from .audit_intel_decoded_jump_guards import DecodedJumpGuards
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_selection import DecodedJumpSelection
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_jump_registers import JumpRegisterProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_index_execution import TEXT_RVA, PicIndexExecution, execute, resolve_image_base_load
from .audit_intel_pic_load_relocation import PicLoadWriter
from .audit_intel_promotion_guard_execution import STATIC_RVA


class PicTargetExecution(PicIndexExecution):
    guards_class = DecodedJumpGuards

    def __init__(self, image):
        super().__init__(image)
        self.builders, self.fetch = self.guards_class(image), DecodedFetchProbe(image)
        self.load_writer = PicLoadWriter(image)
        self.register_probe = JumpRegisterProbe(image)
        self.disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembly.detail = True

    def check_addresses(self, output, address, fallback, table, destinations, chosen, *, original_base=None):
        lea, load, add, *guards = self.disassembly.disasm(output[:fallback], address)
        assert tuple(inst.mnemonic for inst in (lea, load, add)) == ("lea", "movsxd", "add")
        anchor = address + table if original_base is None else original_base
        assert self.lea_target(lea) == anchor
        assert load.operands[1].mem.disp == address + table - anchor
        assert len(guards) == 3 * len(chosen)
        for ordinal, (_, case) in enumerate(chosen):
            lea, compare, branch = guards[3 * ordinal:3 * ordinal + 3]
            assert (lea.mnemonic, compare.mnemonic, branch.mnemonic) == ("lea", "cmp", "je")
            assert compare.operands[0].reg == lea.operands[0].reg
            assert self.lea_target(lea) == branch.operands[0].imm == address + destinations[case]
        jump, = self.disassembly.disasm(output[fallback:min(destinations.values())], address + fallback)
        assert jump.mnemonic == "jmp" and jump.operands[0].type == capstone.x86.X86_OP_REG

    @staticmethod
    def lea_target(instruction):
        operand = instruction.operands[1].mem
        assert operand.base == capstone.x86.X86_REG_RIP and not operand.index
        return instruction.address + instruction.size + operand.disp

    def replay(self, transfer, index, count, targets, _ranked, selected, by_target, instructions, original, *,
               translated_rva=STATIC_RVA):
        if not by_target:
            return
        text, table = original
        before, moved, retained = self.fetch.rewrite(instructions, jump_table=True, by_target=True,
                                                     aggressive=True, always=True, live=None)
        assert before == retained == instructions and not moved
        assert tuple(row[0] for row in retained) == ("LEA64r", "MOVSX64rm32", "ADD64rr", "JMP64r")
        original_base_anchor = retained[1][3][4][0] == SYMBOL
        if original_base_anchor:
            source_offset = retained[1][2]
            source_load = next(self.disassembly.disasm(text[source_offset:], TEXT_RVA + source_offset, count=1))
            assert source_load.mnemonic in ("mov", "movsxd")
        chosen = tuple((row, targets[row.indices[0]]) for row in selected)
        hits = {slot for row, _ in chosen for slot in row.indices}
        repeated = {slot for row, _ in chosen if len(row.indices) > 1 for slot in row.indices}
        register = getattr(x86, f"UC_X86_REG_{self.registers[index]}")
        jump = retained[-1][3][0][1]
        allocator = self.register_probe
        for live in ((), (index,)):
            scratch, target_mode = allocator.choose(index, (jump,), live, True)
            assert (scratch, target_mode) == select_jump_table_register(index, (jump,), live, allocator.candidates, by_target=True)
            assert target_mode and self.registers[scratch] in ("RAX", "RCX", "RDX", "R8", "R9", "R10", "R11")
            built = self.builders.build_target_guards(transfer, index, selected, True, scratch=scratch)
            guards = tuple(rows for _, rows in built[:-1])
            guards = ((*retained[:-1], *guards[0]), *guards[1:])
            fallback = built[-1][1]
            assert fallback[0][:3] == retained[-1][:3] and fallback[0][3][0] == retained[-1][3][0]
            image, fallback_offset, table_offset, destinations, load = self.write(
                self.builders.target_builder, guards, fallback, text, chosen, targets, translated_rva=translated_rva,
                address_guard_location=transfer[2], image_base_anchor=original_base_anchor,
            )
            staged, values, table_fixups = self.emit_table(table_offset, targets, destinations, image.code,
                                                          image_base_anchor=original_base_anchor)
            assert staged[table_offset:] == image.code[table_offset:]
            assert len(image.fixups) == 2 * len(guards) + int(not original_base_anchor)
            if original_base_anchor:
                load_fixups = resolve_image_base_load(self.load_writer, image, load, table_offset)
                original_fixup, = image.original_fixups
                assert original_fixup[:4] == (1, 0, 1, 0)
                values = tuple(translated_rva + destinations[case] for case in targets)
                self.totals.update(load_fixups=len(load_fixups), original_base_fixups=1,
                                   widened_source_loads=source_load.mnemonic == "mov")
            else:
                assert values == tuple(destinations[case] - table_offset for case in targets)
                assert not image.original_fixups
                load_fixups = ()
            fixups = (*image.fixups, *load_fixups, *table_fixups)
            for base in BASES:
                translated = base + translated_rva
                accepted, output = self.runtime.apply(fixups, image.original_fixups, base, translated, body=image.code)
                expected = bytearray(image.code)
                assert apply_runtime_relocations(expected, fixups, image.original_fixups, base, translated)
                assert accepted and output == expected
                assert struct.unpack_from(f"<{len(targets)}i", output, table_offset) == values
                self.check_addresses(output, translated, fallback_offset, table_offset, destinations, chosen,
                                     original_base=base if original_base_anchor else None)
                for slot, case in enumerate(targets):
                    baseline, _ = execute(base, TEXT_RVA, text, register, slot, data=table)
                    result, used_fallback = execute(base, translated_rva, output, register, slot, fallback=fallback_offset)
                    assert result == baseline == struct.unpack_from("<I", text, case + 1)[0]
                    assert used_fallback == (slot not in hits)
                    self.totals.update(execution_pairs=1, guard_hits=not used_fallback, fallback_cases=used_fallback,
                                       repeated_destination_hits=slot in repeated)
                self.digest.update(output)
            self.totals.update(translations=1, guards=len(guards), retained_fetches=len(retained) - 1,
                               table_entries=len(targets), scratch_reuses_index=scratch == index)
            snapshot = dict(source_jump=transfer[2], block_count=count, scratch=self.registers[scratch],
                            index_live=bool(live), index=self.registers[index], selected=[row.indices for row in selected],
                            targets=targets, table=table_offset, fallback=fallback_offset, fixups=fixups)
            self.witnesses.setdefault(f"{self.registers[scratch]}_{bool(live)}_{len(targets)}_{len(guards)}_{bool(repeated)}", snapshot)


def compare(image):
    execution = PicTargetExecution(image)
    execution.register_probe.check_option_gates()
    selection = DecodedJumpSelection(image, on_selection=execution.replay)
    labels = DecodedJumpLabels(image, on_binding=selection.replay)
    discovery = DecodedJumpTables(image, on_discovery=labels.replay)
    for registers, swapped, self_defined, prefix, targets in product(
        REGISTER_SETS[:2], (False, True), (False, True), (0, 9), TARGET_PATTERNS,
    ):
        discovery.replay(registers, swapped, True, self_defined, 0, prefix, targets)
    assert execution.totals["translations"] == 2 * selection.totals["by_target_accepts"]
    assert all(execution.totals[name] for name in ("guard_hits", "fallback_cases", "repeated_destination_hits", "scratch_reuses_index"))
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
    result = dict(sha256=digest, components=["decoded-jump-guards.json", "icp-jump-registers.json", "pic-index-execution.json"],
                  fixtures=["optional target mode, signed zero-displacement loads and private original and translated execution",
                            "live or dead index supplied to native scratch allocation and original destination labels supplied to native writers",
                            "RIP-relative guard materialization and both original image bases"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
