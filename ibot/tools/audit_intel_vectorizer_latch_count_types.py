"""Trace the two native integer-emitter calls for a latch-tested register bound."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_vectorizer_lowering_plan import VectorizerLoweringPlanProbe
from .audit_intel_vectorizer_lowering_scaffold import MATERIALIZE
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_vectorizer_test_placement import VectorizerTestPlacementProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import MASK64


ADD_IMMEDIATE, TYPE_RESOLVED, COUNT_ADD_RETURN = 0x3A5A00, 0x3A5A3E, 0x115E891
RANGES = {
    "choose_explicit_or_inferred_integer_type": (0x3A5A1C, 0x3A5A55),
    "finish_physical_integer_type_lookup": (0x3A114D, 0x3A117D),
    "pass_source_target_and_optional_type": (0x115E85C, COUNT_ADD_RETURN),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x115E871, "mov", "qword ptr [rsp + 0x28], rcx"), (0x115E88E, "call", "r10"),
        (0x3A5A38, "call", "qword ptr [rax + 0x568]"), (TYPE_RESOLVED, "mov", "rbx, rax"),
        (0x3A5A50, "call", "0x4c1090"), (0x3A1157, "jae", "0x3a1174"), (0x3A1179, "xor", "eax, eax"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=[
        "the admitted latch-tested loop with scev-addops-inline-threshold set to zero",
        "unmodified lowering stopped after the virtual source type lookup",
        "paired control supplying the original i64 type to the immediate builder for the virtual source",
        "stop after native scaffold construction in the typed control",
    ])


class VectorizerLatchCountProbe(VectorizerTestPlacementProbe):
    def __init__(self, image):
        super().__init__(image)
        self.builder_calls = []
        self.lookup_pending = False
        self.supply_type = False
        self.machine.hook_add(UC_HOOK_CODE, self.record_builder, begin=ADD_IMMEDIATE, end=ADD_IMMEDIATE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_type, begin=TYPE_RESOLVED, end=TYPE_RESOLVED)

    def prepare_plan_loop(self, operand, condition, taken_exit, size, step, shape, *, entry_rows=(), exit_rows=()):
        result = VectorizerLoweringPlanProbe.prepare_plan_loop(
            self, operand, condition, taken_exit, size, step, shape, entry_rows=entry_rows, bound_register=self.bound,
            exit_rows=exit_rows,
        )
        self.integer_type = result[1] + 0x860
        return result

    def record_builder(self, uc, address, size, data):
        stack = uc.reg_read(UC_X86_REG_RSP)
        if self.get(stack, "Q") != (COUNT_ADD_RETURN,):
            return
        source = uc.reg_read(UC_X86_REG_R9) & 0xFFFF
        immediate, type_pointer, _, destination = self.get(stack + 0x28, "q3Q")
        assert type_pointer == 0 and destination >= REGISTER_COUNT and not self.lookup_pending
        explicit = self.supply_type and source >= REGISTER_COUNT
        self.builder_calls.append(dict(source=source, destination=destination, immediate=immediate,
                                       fixture_type_bits=64 if explicit else None))
        if explicit:
            self.put(stack + 0x30, "Q", self.integer_type)
        self.lookup_pending = not explicit

    def record_type(self, uc, address, size, data):
        if not self.lookup_pending:
            return
        result = uc.reg_read(UC_X86_REG_RAX)
        call = self.builder_calls[-1]
        assert result == (self.integer_type if call["source"] < REGISTER_COUNT else 0)
        call["inferred_type_bits"] = 64 if result else None
        self.lookup_pending = False
        if not result:
            uc.emu_stop()

    def run_latch_scaffold(self, bound, taken_exit, supply_type):
        self.bound = bound
        self.load = "VMOVSSrm"
        self.seed_arithmetic_defaults(ADDOPS_INLINE_THRESHOLD)
        self.builder_calls.clear()
        self.supply_type = supply_type
        self.counts.clear()
        self.derived.clear()
        self.predicates.clear()
        self.differences = []
        self.machine.ctl_flush_tb()
        return self.run_scaffold(
            "invariant_register", 4 if taken_exit else 5, taken_exit, 2, 1,
            entry_rows=(self.row("MOV64rr", 0x108, bound, "RDX"),),
        )

    def finish_latch_scaffold(self):
        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE
        self.continue_materialization = True
        self.native_requests = []
        self.machine.ctl_flush_tb()
        self.machine.emu_start(MATERIALIZE, SCAFFOLD_RETURN, count=1_000_000)
        self.continue_materialization = False
        assert self.machine.reg_read(UC_X86_REG_RIP) == SCAFFOLD_RETURN and not self.locked

    def check_latch_count(self, bound, taken_exit, supply_type):
        assert self.check_placement(False, bound, taken_exit, False)["admitted"]
        function, _, original, _ = self.run_latch_scaffold(bound, taken_exit, supply_type)
        backedges = "add", (MASK64, ("register", bound))
        assert self.counts == self.derived == [backedges] and self.predicates == [33]
        assert len(self.builder_calls) == 2 and not self.lookup_pending
        first, second = self.builder_calls
        temporary = first["destination"]
        trip = second["destination"]
        assert first == dict(source=self.register_ids[bound], destination=temporary, immediate=-1,
                             fixture_type_bits=None, inferred_type_bits=64)
        expected = dict(source=temporary, destination=trip, immediate=1, fixture_type_bits=64 if supply_type else None)
        if not supply_type:
            expected["inferred_type_bits"] = None
        assert second == expected and trip == temporary + 4
        witness = dict(bound_register=bound, taken_exit=taken_exit, supplied_type=supply_type,
                       backedge_count=backedges, immediate_builder_calls=self.builder_calls.copy())
        if not supply_type:
            assert self.machine.reg_read(UC_X86_REG_RIP) == TYPE_RESOLVED and self.materialization is None
            return witness

        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE
        value, setup = self.materialization
        assert self.get(value + 0x114, "I") == (trip,)
        self.finish_latch_scaffold()
        blocks = self.pointer_vector(function + 0x3E0)
        assert blocks[:4] == original and len(blocks) == 8 and blocks[6] == setup
        cached, = self.get(self.recipe + 0x28, "Q")
        assert cached and self.native_requests == [0, cached]
        rounded, = self.get(cached + 0x114, "I")
        assert rounded == trip + 12
        graph = self.describe_graph(blocks, ())
        count = (REGISTER, trip)
        guard = Row("CMP64ri32", 0, (count, (IMMEDIATE, 8)))
        assert graph[0][1][-2] == guard
        assert graph[6][1][:11] == self.rounding_rows(trip, 8, trip + 4)
        assert graph[4][1][-2] == Row("CMP64rr", 0, (count, (REGISTER, rounded)))
        assert graph[7][1][0].opcode == "VMOVDQUYrm"
        return dict(witness, guard=guard, trip_count_register=trip, rounded_count_register=rounded)


def compare(probe):
    witnesses = [probe.check_latch_count(*args) for args in product(("R10", "R8"), (False, True), (False, True))]
    totals = Counter(cases=len(witnesses))
    for row in witnesses:
        totals.update(ints_emitted=len(row["immediate_builder_calls"]) if row["supplied_type"] else 1,
                      unresolved_virtual_types=not row["supplied_type"], typed_scaffolds=row["supplied_type"])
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLatchCountProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
