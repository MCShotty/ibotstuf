"""Check native numeric-target promotion when a sampled address stays or moves."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_call_promotion import MODULE_RVA, call_operands, compare as compare_selection
from .audit_intel_decoded_promotion_guards import GuardReplay
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_promotion_guard_execution import INPUT_FORMS, STATIC_RVA, TARGETS, ExecutionProbe, execute, source_program
from .audit_intel_runtime_relocations import RuntimeRelocationProbe


EXTERNAL_FUNCTION = bytes.fromhex("b90400000031d2c3")


class NumericGuardExecution(ExecutionProbe):
    def __init__(self, image):
        super().__init__(image)
        self.relocator = RuntimeRelocationProbe(image)

    def call_sites(self, output, layout, repair, binary):
        function = BASES[0] + MODULE_RVA
        order = (0, *repair.inserted_blocks)
        hit, fallback = (layout.positions[function, order.index(index)] for index in (1, 2))
        instructions = tuple(self.disassembly.disasm(output, STATIC_RVA))
        calls = tuple(inst for inst in instructions if inst.mnemonic == "call")
        assert len(calls) == 2
        assert all(inst.address in (STATIC_RVA + hit, STATIC_RVA + fallback) for inst in calls)
        promoted, = (inst for inst in calls if inst.address == STATIC_RVA + hit)
        indirect, = (inst for inst in calls if inst.address == STATIC_RVA + fallback)
        assert promoted.op_str in ("r10", "r11") and bytes(indirect.bytes) == binary
        return {promoted.address: "promoted", indirect.address: "fallback"}

    def replay(self, decoded, builder, built, rewritten, repair, admitted, relative):
        if relative or any(row.symbol for row in admitted):
            return
        candidate, = admitted
        assert candidate.address % 0x1000 == 0
        opcode, operands = call_operands(decoded, self.registers)
        self.encoder.set_instruction(opcode, operands)
        binary, fixup = self.encoder.encode()
        assert fixup is None
        source, _ = source_program(binary, decoded)
        layout = self.write(builder, built, rewritten, repair)
        assert not layout.original_fixups and len(layout.fixups) == 2
        cases = ("sampled_address", "moved_address", "other_function")
        for base in BASES:
            accepted, output = self.relocator.apply(layout.fixups, (), base, base + STATIC_RVA, body=layout.code)
            expected = bytearray(layout.code)
            assert apply_runtime_relocations(expected, layout.fixups, (), base, base + STATIC_RVA)
            assert accepted and output == expected
            move, = (inst for inst in self.disassembly.disasm(output, STATIC_RVA) if inst.mnemonic == "movabs")
            assert move.operands[1].imm == candidate.address
            calls = self.call_sites(output, layout, repair, binary)
            sampled = candidate.address - base
            moved = sampled + 0x20000
            local = TARGETS[FIRST_SYMBOL]
            for name, target, value in zip(cases, (sampled, moved, local), (4, 4, 1), strict=True):
                extra = ((target, EXTERNAL_FUNCTION),) if target != local else ()
                before, native = execute(base, source, b"", decoded, target, {decoded.address - BASES[0]: "indirect"},
                                         extra_sections=extra)
                after, promoted = execute(base, source, output, decoded, target, calls, extra_sections=extra)
                assert native == "indirect" and promoted == ("promoted" if name == "sampled_address" else "fallback")
                assert before == after and after[2:4] == (value, 0)
                self.totals.update(execution_pairs=1, promoted_calls=promoted == "promoted", fallbacks=promoted == "fallback")
                self.totals[name] += 1
            self.digest.update(output)
        self.totals.update(translations=1, local_fixups=len(layout.fixups))
        self.witnesses.setdefault(binary.hex(), dict(source=decoded, sampled_address=candidate.address,
                                                    call_sites=calls, branch_fixups=layout.fixups))


def compare(image):
    execution = NumericGuardExecution(image)
    guards = GuardReplay(image, on_rewrite=execution.replay)
    compare_selection(image, forms=INPUT_FORMS, on_selection=guards.replay)
    assert execution.totals["promoted_calls"] and execution.totals["fallbacks"]
    return dict(totals=dict(execution.totals), result_sha256=execution.digest.hexdigest(), witnesses=execution.witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, components=["default-guard-execution.json", "decoded-promotion-guards.json"],
                  fixtures=["native numeric candidates and default absolute guard encoding",
                            "private loaded source and translated sections",
                            "the sampled function mapped at either its captured address or a new address"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
