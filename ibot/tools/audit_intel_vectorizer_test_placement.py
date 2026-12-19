"""Compare native admission of index loops tested before and after the update."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R10, UC_X86_REG_R14

from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_loop_filter import GATES, VectorizerLoopFilterProbe
from .audit_intel_vectorizer_lowering_plan import VectorizerLoweringPlanProbe
from .audit_intel_vectorizer_native_count_lowering import VectorizerNativeCountProbe


REJECT_USE = 0x341D5A
RANGES = {
    "require_indexed_memory_for_other_phi_uses": (0x341B78, 0x341B9C),
    "test_the_exit_comparison_for_the_selected_update": (0x342160, 0x342174),
    "start_lowering_a_surviving_loop": (0x347D7D, 0x347D87),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x341B81, "cmp", "byte ptr [r10 + 0x84], 0"),
        (0x341B89, "je", hex(REJECT_USE)),
        (0x341B8F, "cmp", "qword ptr [r10 + 0xe0], r14"),
        (0x342167, "call", "0x825db0"),
        (0x347D7D, "call", "0x346770"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=[
        "the header-tested packed-load input and a paired latch-tested loop",
        "original instruction lift, natural-loop discovery, and four admission gates",
        "supplied candidate list with one loop per fixture",
    ])


class VectorizerTestPlacementProbe(VectorizerNativeCountProbe, VectorizerLoopFilterProbe):
    def __init__(self, image):
        super().__init__(image)
        self.rejected_uses = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_rejected_use, begin=REJECT_USE, end=REJECT_USE)

    def record_rejected_use(self, uc, address, size, data):
        consumer, counter = (uc.reg_read(reg) for reg in (UC_X86_REG_R10, UC_X86_REG_R14))
        memory, = self.get(consumer + 0x84, "B")
        self.rejected_uses.append((consumer, counter, memory))

    def check_placement(self, header_test, bound, taken_exit, has_return):
        self.machine.ctl_flush_tb()
        self.seed_arithmetic_defaults()
        self.bound = bound
        self.load = "VMOVSSrm"
        prefix = (self.row("MOV64rr", 0x104, "RBX", "RCX"), self.row("MOV64rr", 0x108, bound, "RDX"))
        exit_code = (Row("RET64", 0x220),) if has_return else ()
        condition = 4 if taken_exit else 5
        if header_test:
            module, _, _, loop, lifted = self.prepare_plan_loop(
                "header_bound", condition, taken_exit, 2, 1, "linear", entry_rows=prefix, exit_rows=exit_code,
            )
        else:
            module, _, _, loop, lifted = VectorizerLoweringPlanProbe.prepare_plan_loop(
                self, "invariant_register", condition, taken_exit, 2, 1, "linear",
                entry_rows=prefix, bound_register=bound, exit_rows=exit_code,
            )
        function, = self.get(lifted + 0x190, "Q")
        blocks = self.pointer_vector(function + 0x3E0)
        native_blocks = self.read_tree(self.get(lifted, "Q")[0])
        head_nodes = self.read_vector(native_blocks[blocks[1]] + 0x10)
        latch_nodes = self.read_vector(native_blocks[blocks[2]] + 0x10)
        rax = self.register_ids["RAX"]
        counter, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, "I") == (rax,))
        assert counter in head_nodes
        self.compares.clear()
        self.rejected_uses.clear()
        remaining = self.run_filter(function, module, (blocks[1],))
        assert remaining == (() if header_test else (blocks[1],))
        gate_names = tuple(GATES.values())[:2 if header_test else len(GATES)]
        assert self.gates == [(loop, gate) for gate in gate_names]
        if header_test:
            assert self.rejected_uses == [(head_nodes[-2], counter, 0)] and not self.compares and not self.phis
        else:
            update, compare, _ = latch_nodes
            assert self.get(update + 0x110, "I") == (rax,)
            assert not self.rejected_uses and self.compares == [(compare, update)]
            flags = self.register_ids["EFLAGS"]
            assert self.phis == [("leaves", flags), ("uses", flags)]
        return dict(test_block="header" if header_test else "latch", bound_register=bound, taken_exit=taken_exit,
                    explicit_return=has_return, admitted=bool(remaining), gates=gate_names,
                    rejected_phi_compare=bool(self.rejected_uses), verified_update_compare=bool(self.compares),
                    extra_phi_registers=tuple(self.names[reg] for stage, reg in self.phis if stage == "leaves"))


def compare(probe):
    witnesses = [probe.check_placement(*args) for args in product((True, False), ("R10", "R8"), (True, False), (True, False))]
    totals = Counter(cases=len(witnesses))
    for row in witnesses:
        totals.update(admitted=row["admitted"], rejected_phi_compares=row["rejected_phi_compare"],
                      verified_update_compares=row["verified_update_compare"])
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerTestPlacementProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
