"""Follow native absolute guard address annotations into runtime relocation records."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_branch_fixup import ASSEMBLER, BIND, BOUND, FRAGMENT, BranchFixupProbe
from .audit_intel_branch_layout import BUILDER
from .audit_intel_decoded_call_promotion import FORMS, compare as compare_selection
from .audit_intel_function_data import BINARY_CONTEXT, CONTROLLER
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, LAYOUT_BASE, RESOLVE, RESOLVED, SECOND_SYMBOL_MAP, WRITER
from .audit_intel_guard_address_annotation import GuardAnnotationProbe, NAME, TAG, WRITER_NAME_PTR
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HASH_NAME, HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FIRST, FIRST_SYMBOL, FRAME, SECOND, SECOND_SYMBOL
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "find_typed_annotation_by_name": (0x1424F0, 0x142594),
    "select_unmarked_absolute_fixup_path": (0x158A38, 0x158A6C),
    "report_unrecognized_absolute_fixup": (0x158CA6, 0x158D47),
}
TARGETS = {FIRST_SYMBOL: FIRST - BASES[0], SECOND_SYMBOL: SECOND - BASES[0]}
MOV64RI = 0x9EE


class OriginalAddressAnnotationReader:
    def install_address_annotation_reader(self, image):
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((WRITER_NAME_PTR, WRITER_NAME_PTR + len(NAME) + 1),), UC_PROT_READ,
                   reuse_pages=True)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198
        self.locked = False

    def seed_name(self, registered, *, name=NAME, tag=TAG, literal=WRITER_NAME_PTR):
        table, entry, query = self.reserve(104), self.reserve(0x10 + len(name) + 1), self.reserve(16)
        self.put(BUILDER + 0x70, "Q4I", table, 8, int(registered), 0, 16)
        self.put(table + 64, "Q", 2)
        if registered:
            self.put(query, "2Q", literal, len(name))
            digest = self.invoke(HASH_NAME, query) & 0xFFFFFFFF
            slot = digest & 7
            self.put(entry, "QI", len(name), tag)
            self.machine.mem_write(entry + 16, name + b"\0")
            self.put(table + slot * 8, "Q", entry)
            self.put(table + 72 + slot * 4, "I", digest)


class AbsoluteGuardWriter(OriginalAddressAnnotationReader, BranchFixupProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_address_annotation_reader(image)

    def resolve(self, opcode, operands, code, fixup, source, target, annotated, enabled, registered, *,
                original_base=BASES[0], layout_base=LAYOUT_BASE):
        self.cursor, self.allocations, self.locked = HEAP, {}, False
        self.diagnostics, self.local_resolutions = [], 0
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x2B0, "2Q", layout_base, layout_base)
        self.put(CONTROLLER + 0x90, "Q", original_base)
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP, 0)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        self.seed_name(registered)
        self.put(BINARY_CONTEXT + 0x3E8, "Q", BUILDER)
        prime = operands[:prime_operand_count(operands)]
        if annotated:
            assert operands[2] == (MARKER, 0) and operands[3][0] == IMMEDIATE and operands[3][1] >> 56 == TAG
            owner = self.reserve(0x10)
            self.put(owner, "QB", 0x1753EC8, enabled)
            prime += ((MARKER, 0), (IMMEDIATE, (TAG << 56) | owner))
        symbol = self.reserve(0x28)
        inst, descriptor = self.prepare_relative_instruction(opcode, symbol, code, fixup.offset, fixup.kind, fixup.addend,
                                                             instruction_operands=prime)
        self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, original_base + target)
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        put_address_tree(self, SECOND_SYMBOL_MAP, ())
        index = self.reserve(2 * NODE_SIZE)
        put_address_tree(self, index, ((inst, descriptor),))
        self.put(CONTROLLER + 0x358, "2Q", index, 1)
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        queue = self.reserve(8)
        self.put(queue, "Q", inst)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8, queue + 8)
        self.run_span(BIND, BOUND, ((UC_X86_REG_R12, descriptor), (UC_X86_REG_R13, source)))
        self.run_span(RESOLVE, RESOLVED, ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert not self.locked and not self.data_rows(WRITER + 0xF0)
        output, length = self.get(descriptor + 0x10, "2Q")
        assert length == len(code)
        return bytes(self.machine.mem_read(output, length)), tuple(self.data_rows(WRITER + 0xD8)), len(self.diagnostics)


class RelocationReplay:
    def __init__(self, image):
        self.encoder, self.writer, self.relocator = EmissionProbe(image), AbsoluteGuardWriter(image), RuntimeRelocationProbe(image)
        assert self.encoder.opcode_name(MOV64RI) == "MOV64ri"
        self.disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembly.detail = True
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def replay(self, decoded, operands, candidate):
        self.encoder.set_instruction(MOV64RI, (operands[0], (SYMBOL, EXPRESSION)))
        code, fixup = self.encoder.encode()
        assert (fixup.kind, fixup.offset, fixup.addend, len(code)) == (4, 2, 0, 10)
        source = decoded.address - FUNCTION_ADDRESS
        target = TARGETS[candidate.symbol]
        expected_field = struct.pack("<Q", BASES[0] + target)
        field = source + fixup.offset
        expected = code[:fixup.offset] + expected_field
        for annotated, enabled, registered in ((True, True, True), (True, False, True), (False, False, True), (True, True, False)):
            span, rows, diagnostics = self.writer.resolve(MOV64RI, operands, code, fixup, source, target,
                                                         annotated, enabled, registered)
            assert span == expected
            accepted = annotated and registered
            assert rows == (((0, 0, 1, target, source, field, 0),) if accepted else ())
            assert diagnostics == int(not accepted)
            self.totals.update(writer_runs=1, address_records=len(rows), diagnostics=diagnostics)
            self.digest.update(repr((operands, rows, diagnostics)).encode("ascii") + span)
            if accepted:
                initial = b"\x90" * source + code + b"\xc3"
                for original, translated in product(BASES, repeat=2):
                    applied, output = self.relocator.apply((), rows, original, translated, body=initial)
                    relocated = initial[:field] + struct.pack("<Q", original + target) + initial[field + 8:]
                    assert applied and output == relocated
                    move, = self.disassembly.disasm(output[source:source + len(code)], translated + source)
                    assert move.mnemonic == "movabs" and move.operands[1].imm == original + target
                    self.totals["runtime_address_writes"] += 1
                    self.digest.update(output)
            key = f"{annotated}_{enabled}_{registered}"
            self.witnesses.setdefault(key, dict(annotated=annotated, value=enabled, registered=registered,
                                                rows=rows, diagnosed=bool(diagnostics), instruction=span.hex()))


def compare(image):
    replay = RelocationReplay(image)
    builder = GuardAnnotationProbe(image, on_annotation=replay.replay)
    compare_selection(image, forms=FORMS, on_selection=builder.replay)
    assert replay.totals["writer_runs"] == 4 * builder.totals["original_address_annotations"]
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
    _, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    result = dict(sha256=digest, ranges=ranges, components=["guard-address-annotation.json", "runtime-relocations.json"],
                  fixtures=["copied native guard operands, target symbol and annotation owner",
                            "native symbol fixup writer followed by private-buffer relocation"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
