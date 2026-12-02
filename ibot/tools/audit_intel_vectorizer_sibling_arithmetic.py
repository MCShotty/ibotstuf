"""Follow scalar addition and truncating conversion through automatic selection and x86 emission."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.vector_opcodes import admits_packed_opcode, lookup_packed_opcode
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_selected_outputs import PLACEMENTS, encode_placements
from .audit_intel_vectorizer_sibling_selection import CASES, PACKED_BODY, SiblingSelectionProbe
from .audit_intel_x86_emission import EmissionProbe


OPERATIONS = {
    "double": ("VADDSSrr_Int", ("XMM1", "XMM0", "XMM0"), "VADDPSYrr", ("YMM1", "YMM0", "YMM0", "MXCSR")),
    "convert": ("VCVTTSS2SIrr_Int", ("R11D", "XMM0"), "VCVTPS2DQYrr", ("ZMM0", "YMM0", "MXCSR")),
}


class SiblingArithmeticProbe(SiblingSelectionProbe):
    roles = {2: "signature", 4: "arithmetic"}

    @property
    def packed_body(self):
        source = OPERATIONS[self.operation][0]
        mapped = lookup_packed_opcode(source, 32, 256)
        assert admits_packed_opcode(source) and mapped == OPERATIONS[self.operation][2]
        return (PACKED_BODY[0], mapped, *PACKED_BODY[1:])

    def sibling_operations(self):
        setup, loads = super().sibling_operations()
        opcode, registers, _, _ = OPERATIONS[self.operation]
        return setup, (*loads, self.row(opcode, 0x1A4, *registers))

    def live_sibling_store(self):
        if self.operation == "convert":
            return self.store("R11D", 32, 16, 0x1C4)
        return self.store("XMM1", 32, 16, 0x1C4)._replace(opcode="VMOVSSmr")


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = SiblingArithmeticProbe(image)
    initialize_terminal_trap(probe, image)
    writer, encoder = BranchFixupProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, totals = [], Counter()
    for op, signature_exit, arithmetic_exit in product(OPERATIONS, (False, True), (False, True)):
        probe.operation = op
        original = None
        for mode in CASES:
            probe.build(mode, signature_exit, arithmetic_exit)
            source = encode_placements(probe, encoder, writer, decoder, arithmetic_exit, ("forward",))["forward"]
            if mode == "signature_first":
                original = source
            elif mode == "load_first":
                assert source == original
            row = probe.inspect(mode, signature_exit, arithmetic_exit)
            packed = bool(row["lowered_heads"])
            if packed:
                block = probe.pointer_vector(probe.function + 0x410)[-1]
                operator = probe.read_block_code(block)[1]
                assert all(kind == REGISTER for kind, _ in operator.operands)
                registers = tuple(probe.names[value] for _, value in operator.operands)
                assert (operator.opcode, registers) == OPERATIONS[op][2:]
                row["packed_registers_before_encoding"] = registers
            after = encode_placements(probe, encoder, writer, decoder, arithmetic_exit, PLACEMENTS)
            assert (source == after["forward"]) == (not packed)
            assert source["helper"] == after["forward"]["helper"]
            name = {"signature_first": "signature_first", "load_first": "arithmetic_first", "live_last_load": "live_result"}[mode]
            row["mode"], row["arithmetic_taken_exit"] = name, row.pop("load_taken_exit")
            row.update(operation=op, source=source, returned=after["backward"], same_placement_identical=source == after["forward"])
            cases.append(row)
            totals.update(modules=1, automatically_selected_heads=len(row["automatically_selected"]), packed_loops=int(packed),
                          scalar_modules=int(not packed))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
