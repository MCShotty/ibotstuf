"""Emit and execute Intel's original indirect-call promotion and inlining output."""

import argparse
from itertools import product
import hashlib
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_call_promotion import MODULE_RVA, call_operands
from .audit_intel_default_guard_execution import DefaultGuardExecution
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_promoted_call_inlining import compare as compare_inlining
from .audit_intel_promotion_guard_execution import STATIC_RVA, TARGETS, execute, source_program


class InlineGuardExecution(DefaultGuardExecution):
    def paths(self, output, binary, base, preferred, relative):
        instructions = tuple(self.disassembly.disasm(output, base + STATIC_RVA))
        assert sum(inst.size for inst in instructions) == len(output)
        fallback, = (inst for inst in instructions if inst.mnemonic == "call")
        assert bytes(fallback.bytes) == binary
        calls = {fallback.address - base: "fallback"}
        addresses = []
        inline_sites = {}
        for inst in instructions:
            if inst.mnemonic == "lea":
                mem = inst.operands[1].mem
                assert relative and mem.base == capstone.x86.X86_REG_RIP and not mem.index
                addresses.append(inst.address + inst.size + mem.disp)
            elif inst.mnemonic == "movabs":
                assert not relative
                addresses.append(inst.operands[1].imm)
            elif inst.mnemonic == "mov" and inst.operands[0].reg == capstone.x86.X86_REG_ECX:
                mark = inst.operands[1].imm
                inline_sites[inst.address - base] = tuple(TARGETS.values())[mark - 1]
        assert sorted(addresses) == sorted(base + rva for rva in preferred)
        assert sorted(inline_sites.values()) == sorted(preferred)
        return calls, inline_sites

    def replay(self, decoded, inliner, source_symbols, relative, top_down):
        opcode, operands = call_operands(decoded, self.registers)
        self.encoder.set_instruction(opcode, operands)
        binary, fixup = self.encoder.encode()
        assert fixup is None
        source, _ = source_program(binary, decoded)

        storage = inliner.pointer_vector(inliner.functions[0] + 0x410)
        blocks = tuple((inliner.get(block + 0x70, "Q")[0],
                        tuple((self.opcodes[row.opcode], row.location, row.operands)
                              for row in inliner.read_block_code(block))) for block in storage)
        layout = self.write_blocks(inliner, blocks, source_symbols)
        assert not self.writer.locked
        preferred = set(source_symbols.values())
        assert len(layout.fixups) == 2 * len(preferred)
        assert sorted((row[0], row[3]) for row in layout.original_fixups) == sorted((int(relative), target) for target in preferred)
        for base in BASES:
            translated = base + STATIC_RVA
            accepted, output = self.relocator.apply(layout.fixups, layout.original_fixups, base, translated, body=layout.code)
            expected = bytearray(layout.code)
            assert apply_runtime_relocations(expected, layout.fixups, layout.original_fixups, base, translated)
            assert accepted and output == expected
            calls, inline_sites = self.paths(output, binary, base, preferred, relative)
            for mark, target in enumerate(TARGETS.values(), 1):
                before, native = execute(base, source, b"", decoded, target, {decoded.address - BASES[0]: "indirect"})
                after, actual = execute(base, source, output, decoded, target, calls, inline_sites=inline_sites)
                assert native == "indirect" and actual == ("inline" if target in preferred else "fallback")
                assert before == after and after[2:4] == (mark, 0)
                self.totals.update(execution_pairs=1, inline_paths=actual == "inline", fallback_paths=actual == "fallback")
            self.digest.update(output)
        self.totals.update(translations=1, originally_absolute=not relative, originally_relative=relative,
                           original_fixups=len(layout.original_fixups), local_fixups=len(layout.fixups))
        key = f"{binary.hex()}_{len(preferred)}_{relative}_{top_down}"
        self.witnesses.setdefault(key, dict(original_rva=MODULE_RVA, translated_rva=STATIC_RVA, relative=relative, top_down=top_down,
                                           calls=calls, inline_sites=inline_sites, original_fixups=layout.original_fixups,
                                           local_fixups=layout.fixups, translated_bytes=layout.code.hex()))


def compare(image):
    execution = InlineGuardExecution(image)
    comparison = compare_inlining(image, on_inlined=execution.replay)
    assert execution.totals["translations"] == comparison["totals"]["passes"]
    assert execution.totals["inline_paths"] == len(BASES) * comparison["totals"]["clones"]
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
    result = dict(sha256=digest, components=["promoted-call-inlining.json", "default-guard-execution.json",
                                             "promotion-guard-execution.json"],
                  fixtures=["post-inliner blocks passed to the original encoder and writer",
                            "private loaded source and translated sections at two bases",
                            "three synthetic leaf functions with observable outputs"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
