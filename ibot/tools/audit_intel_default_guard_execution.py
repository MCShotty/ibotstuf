"""Execute the default Intel guard after applying its native relocation records."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_call_promotion import call_operands, compare as compare_selection
from .audit_intel_decoded_promotion_guards import GuardReplay
from .audit_intel_guard_absolute_relocation import MOV64RI, OriginalAddressAnnotationReader
from .audit_intel_guard_address_annotation import GuardAnnotationProbe
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_promotion_guard_execution import INPUT_FORMS, STATIC_RVA, TARGETS, ExecutionProbe, source_program
from .audit_intel_runtime_relocations import RuntimeRelocationProbe


class AbsoluteGuardModuleWriter(OriginalAddressAnnotationReader, ModuleRelocationWriter):
    def __init__(self, image, call_opcode, *, extra_opcodes=()):
        super().__init__(image, call_opcode, extra_opcodes=(*extra_opcodes, MOV64RI))
        self.install_address_annotation_reader(image)

    def stage_fixups(self, layout, records, transfers, original_targets, original_base, relative_operands):
        self.locked = False
        self.seed_name(True)
        return super().stage_fixups(layout, records, transfers, original_targets, original_base, relative_operands)


class DefaultGuardExecution(ExecutionProbe):
    writer_class = AbsoluteGuardModuleWriter

    def __init__(self, image):
        super().__init__(image)
        self.relocator = RuntimeRelocationProbe(image)

    def replay(self, decoded, builder, built, rewritten, repair, admitted, relative):
        if relative or any(not row.symbol for row in admitted):
            return
        opcode, operands = call_operands(decoded, self.registers)
        self.encoder.set_instruction(opcode, operands)
        binary, fixup = self.encoder.encode()
        assert fixup is None
        source, _ = source_program(binary, decoded)
        layout = self.write(builder, built, rewritten, repair)
        assert not self.writer.locked
        counts = {kind: sum(row[0] == kind for row in layout.original_fixups) for kind in (0, 1)}
        assert counts == {0: len(admitted), 1: len(admitted)}
        preferred = {TARGETS[row.symbol] for row in admitted}
        for base in BASES:
            translated = base + STATIC_RVA
            accepted, output = self.relocator.apply(layout.fixups, layout.original_fixups, base, translated, body=layout.code)
            expected = bytearray(layout.code)
            assert apply_runtime_relocations(expected, layout.fixups, layout.original_fixups, base, translated)
            assert accepted and output == expected
            absolute_addresses = {inst.operands[1].imm for inst in self.disassembly.disasm(output, translated)
                                  if inst.mnemonic == "movabs"}
            assert absolute_addresses == {base + rva for rva in preferred}
            calls = self.verify_at_base(base, source, decoded, output, preferred)
            self.digest.update(output)
        self.totals.update(translations=1, absolute_fixups=counts[0], original_calls=counts[1], local_fixups=len(layout.fixups))
        self.witnesses.setdefault(f"{binary.hex()}_{len(admitted)}", dict(source=decoded, call_sites=calls,
                                                                       layout_fixups=layout.fixups, original_fixups=layout.original_fixups,
                                                                       source_targets=sorted(preferred)))


def compare(image):
    replay = DefaultGuardExecution(image)
    probe = GuardReplay(image, on_rewrite=replay.replay, builder=GuardAnnotationProbe(image))
    compare_selection(image, forms=INPUT_FORMS, on_selection=probe.replay)
    assert replay.totals["direct_paths"] and replay.totals["fallback_paths"]
    return dict(totals=dict(replay.totals), witnesses=replay.witnesses, result_sha256=replay.digest.hexdigest())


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
    result = dict(sha256=digest, components=["guard-address-annotation.json", "guard-absolute-relocation.json",
                                             "promotion-guard-execution.json"],
                  fixtures=["default absolute symbolic guards and synthetic source function definitions",
                            "native annotations copied into writer context",
                            "runtime relocation on private buffers with two address layouts"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
