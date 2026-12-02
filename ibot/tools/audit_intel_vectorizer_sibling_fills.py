"""Trace automatic selection and emission for three constant array fills."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_caller_opcodes import ADMITTED, NO_FALLBACK, REQUEST
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_selected_outputs import PLACEMENTS, encode_placements
from .audit_intel_vectorizer_sibling_selection import SiblingSelectionProbe
from .audit_intel_x86_emission import EmissionProbe


FILLS = {"byte": ("MOV8mr", 8, "R11B"), "integer": ("MOV32mr", 32, "R11D"), "float": ("VMOVSSmr", 32, "XMM0")}
INTEGER_VALUE = 0x315C7A9F
STORE_SITE = 0x1A0


class SiblingFillProbe(SiblingSelectionProbe):
    roles = {2: "signature", 4: "fill"}
    packed_body = ("PHI", "ADD32ri", "ADD64ri32", "CMP32rr", "JCC_1")

    def __init__(self, image):
        super().__init__(image)
        for pc in (ADMITTED, REQUEST, NO_FALLBACK):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_store, begin=pc, end=pc)

    def sibling_operations(self):
        opcode, width, register = FILLS[self.operation]
        # The fourth Windows argument points to the exit values and the separate destination pointer.
        target = self.encode(Address("R9", displacement=24), False, 64, 0x18C, {})
        target = target._replace(operands=((REGISTER, self.register_ids["R8"]), *target.operands[1:]))
        if self.operation == "float":
            seed = self.encode(Address("R9", displacement=16), False, 32, 0x190, {})
            seed = seed._replace(opcode="VMOVSSrm", operands=((REGISTER, self.register_ids["XMM0"]), *seed.operands[1:]))
        else:
            seed = Row("MOV32ri", 0x190, ((REGISTER, self.register_ids["R11D"]), (IMMEDIATE, INTEGER_VALUE)))
        store = self.encode(Address("R8", "RAX", width // 8), True, width, STORE_SITE, {})
        store = store._replace(opcode=opcode, operands=(*store.operands[:-1], (REGISTER, self.register_ids[register])))
        return (target, seed), (store,)

    def observe_store(self, machine, pc, size, data):
        recipe = machine.reg_read(x86.UC_X86_REG_R13)
        node, = self.get(recipe + 0xA8, "Q")
        instruction, = self.get(node + 0x38, "Q")
        opcode, _, location = self.get(instruction, "IIQ")
        if location != STORE_SITE:
            return
        assert self.opcode_name(opcode) == FILLS[self.operation][0]
        if pc == ADMITTED:
            self.store_decisions.append(("member", bool(machine.reg_read(x86.UC_X86_REG_AL))))
        elif pc == NO_FALLBACK:
            self.store_decisions.append(("no_fallback", True))
        else:
            raise AssertionError("Unexpected packed opcode lookup for the store")


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = SiblingFillProbe(image)
    initialize_terminal_trap(probe, image)
    writer, encoder = BranchFixupProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    totals, cases = Counter(), []
    for operation, signature_exit, fill_exit in product(FILLS, (False, True), (False, True)):
        previous_source = None
        for order in ("signature_first", "load_first"):
            probe.operation, probe.store_decisions = operation, []
            probe.build(order, signature_exit, fill_exit)
            source = encode_placements(probe, encoder, writer, decoder, fill_exit, ("forward",))["forward"]
            assert previous_source is None or source == previous_source
            previous_source = source
            row = probe.inspect(order, signature_exit, fill_exit)
            packed = bool(row["lowered_heads"])
            assert probe.store_decisions == ([("member", False), ("no_fallback", True)] if packed else [])
            if packed:
                packed_block = probe.pointer_vector(probe.function + 0x410)[-1]
                placeholder = probe.read_block_code(packed_block)[0]
                assert placeholder == Row("PHI", 0) and probe.opcodes[placeholder.opcode] == 0
                encoder.set_instruction(0, ())
                assert encoder.encode() == (b"", None)
            after = encode_placements(probe, encoder, writer, decoder, fill_exit, PLACEMENTS)
            assert (source == after["forward"]) == (not packed)
            assert source["helper"] == after["forward"]["helper"]
            row.update(operation=operation, scan_order="signature_first" if packed else "fill_first",
                       store_opcode=FILLS[operation][0], store_decisions=dict(probe.store_decisions),
                       source=source, returned=after["backward"], same_placement_identical=source == after["forward"])
            row["fill_taken_exit"] = row.pop("load_taken_exit")
            del row["mode"]
            cases.append(row)
            totals.update(modules=1, automatically_selected_heads=len(row["automatically_selected"]),
                          successful_workers=int(packed), stores_with_zero_encoded_bytes=int(packed))
    return dict(sha256=REFERENCE_SHA256, integer_fill_value=INTEGER_VALUE, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
