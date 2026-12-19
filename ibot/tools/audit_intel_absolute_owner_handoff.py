"""Follow an absolute-switch owner through native validation, binding, and output."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_absolute_table_mode import AbsoluteTableModeProbe
from .audit_intel_decoded_jump_labels import BOUND
from .audit_intel_external_reference_validation import CALLER, FINISH_WARNING, OPTIONS, WARNING, ExternalReferenceChecks
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import INIT_RELOCATION_STATE
from .audit_intel_function_table_walk import FUNCTION_OFFSETS, TABLES, FunctionTableWalk
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, FUNCTION, TABLE
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_mixed_table_output import PLACEMENT
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_table_lowering import TableRecord
from .audit_intel_static_image_emission import StaticEmissionProbe, pe_fixture
from .audit_intel_x86_shortening import map_ranges


ACCEPT_FUNCTION, SKIP_FUNCTION = 0x166270, CALLER[1]
RANGES = {
    "validate_bind_then_choose_function": CALLER,
    "finish_table_binding_and_clear_pending_pairs": (BOUND, 0x2A4944),
    "swap_pending_table_references": (0x2968A0, 0x296A42),
}
TARGETS = (0x60, 0x40, 0x60, 0x50)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x166198, hex(ACCEPT_FUNCTION)), (0x2A477E, "0x2968a0"), (0x2A4921, "0x3bab10"),
        (0x296A24, "dword ptr [r15], r14d"),
    ):
        assert instructions[site].op_str == operands, hex(site)
    return ranges


class AbsoluteOwnerProbe(ExternalReferenceChecks, AbsoluteTableModeProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_external_reference_checks(image)
        map_ranges(self.machine, image, (*RANGES.values(), (ACCEPT_FUNCTION, ACCEPT_FUNCTION + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def validate_owner(self, data, boundaries, operands, source, relocations, reference, preserve):
        table = self.register_table(data, boundaries, operands, source, relocations)
        entries, queued = self.populate(table, True)
        assert entries == tuple(FUNCTION + offset for offset in TARGETS)
        assert queued == tuple(sorted(set(TARGETS)))
        addresses = entries if reference is None else (*entries, FUNCTION + reference)
        symbols, stream, buffer, edge_vector = self.setup_labels(addresses)
        self.seed_reference_map(self.owner, () if reference is None else ((reference, 1),), symbols)
        self.seed_instruction_tree(self.owner, boundaries)
        self.seed_context_symbol_set()
        self.put(self.owner + 0x2D0, "Q2I", self.owner + 0x2E0, 0, 0)
        for (_, flag, *_), value in zip(OPTIONS, (0, preserve, 0), strict=True):
            self.put(flag, "B", value)
        self.notifications, self.lookups, self.warning = [], [], None
        ignored = relocations and reference is not None and reference not in boundaries
        stop = SKIP_FUNCTION if ignored else ACCEPT_FUNCTION
        self.machine.reg_write(x86.UC_X86_REG_RSP, ENTRY_SP - 8)
        self.machine.reg_write(x86.UC_X86_REG_R13, self.owner - 0x28)
        self.machine.emu_start(CALLER[0], stop, count=80_000)
        if self.warning is not None:
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == WARNING
            self.machine.emu_start(FINISH_WARNING, stop, count=80_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == stop
        assert self.warning == (reference if reference is not None and reference not in boundaries else None)
        eligible = reference is None or (reference in boundaries and relocations)
        live, ignored_byte = self.get(self.owner + 0xF8, "2B")
        assert (live, ignored_byte) == (eligible, ignored)
        assert self.get(self.owner + 0x2B, "B") == (0 if ignored and not preserve else 1,)
        assert self.get(self.owner + 0x3C0, "I") == (0,)
        assert self.get(stream + 0x20, "Q") == (buffer,) and not self.notifications
        assert self.lookups == list(entries)
        start, end, _ = self.get(table + 0x88, "3Q")
        labels = self.get(start, f"{len(entries)}Q")
        assert end == start + 8 * len(entries) and labels == tuple(symbols[offset] for offset in TARGETS)
        edge_data, count, _ = self.get(edge_vector, "Q2I")
        assert count == len(entries)
        edges = tuple(self.get(edge_data + 8 * index, "2I") for index in range(count))
        assert edges == tuple((source, offset) for offset in TARGETS)
        bias, = self.get(table + 0x58, "q")
        pic, = self.get(table + 0x80, "B")
        assert (bias, pic) == (0, 0)
        record = TableRecord(TABLE, labels, tuple(offset for _, offset in edges), bias, bool(pic))
        return record, bool(live), bool(ignored_byte)


def compare(image):
    owner, writer, normal, static = AbsoluteOwnerProbe(image), FunctionTableWalk(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for registers, source in product((("rax", "rcx"), ("r9", "r8")), (0, 9)):
        data, boundaries, operands = owner.program(*registers, source, TARGETS)
        for relocations, reference, preserve in product((False, True), (None, 0x40, 0x41), (False, True)):
            table, eligible, ignored = owner.validate_owner(data, boundaries, operands, source, relocations, reference, preserve)
            ignored_owners = FUNCTION_OFFSETS[1:2] if ignored else ()
            _, output, lowered, leading = writer.walk((TABLES[:1], (table,), TABLES[1:2]), ignored_owners, 8, (), prefix=8)
            records = tuple(record for record, _, _ in lowered)
            blocks = tuple((block, items) for _, block, items in lowered)
            writer.invoke(INIT_RELOCATION_STATE)
            body, rows, _ = writer.emit_lowered(records, blocks, leading, 8, 0x100, None, block_vector=CONTROLLER + 0x228)
            assert sum(row[0] == 0 for row in rows) == (0 if ignored else len(TARGETS))
            for original in BASES:
                translated = original + PLACEMENT
                expected = bytearray(body)
                assert apply_runtime_relocations(expected, rows, (), original, translated) == ignored
                accepted, relocated = normal.apply(rows, (), original, translated, body=body)
                assert accepted == ignored and relocated == expected
                totals.update(normal_outputs=1, accepted_normal_outputs=accepted)
                digest.update(relocated)
            image_data, rva, raw = pe_fixture(1, 0x1000, 0x200, b"absolute-owner-overlay")
            static_output = static.write_image(image_data, body, rva, raw, 0x200, 0x1000, False, fixups=(rows, ()))
            assert static_output["status"] == ("appended" if ignored else "fixups_rejected")
            totals.update(owners=1, bound_destinations=len(TARGETS), ignored_owners=ignored, ineligible_owners=not eligible,
                          emitted_absolute_tables=not ignored, emitted_with_ineligible_owner=not ignored and not eligible,
                          accepted_static_outputs=ignored)
            witness = dict(relocations=relocations, external_reference=reference, use_old_text=preserve, eligible=eligible,
                           ignored=ignored, ordered_tables=output, relocation_kinds=tuple(row[0] for row in rows))
            digest.update(repr(witness).encode("ascii"))
            digest.update(bytes.fromhex(static_output["file_sha256"]))
            witnesses.setdefault(f"{relocations}_{reference}_{preserve}", witness)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["absolute-table-mode.json", "external-reference-validation.json", "function-table-handoff.json"],
                  fixtures=["native decoded and populated absolute table with supplied external references",
                            "native validation, complete table binding, and ignored-function guard in one emulation",
                            "bound labels and observed owner state carried to a private writer with two PIC controls"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
