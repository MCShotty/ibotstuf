"""Replay the forward vectorizer's filter, lowering call, and plan invalidation."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_driver_context import VectorizerDriverContextProbe
from .audit_intel_vectorizer_entry_values import VectorizerEntryValueProbe
from .audit_intel_vectorizer_latch_count_types import TYPE_RESOLVED
from .audit_intel_vectorizer_loop_filter import EMPTY, FILTER, GATES
from .audit_intel_vectorizer_preheader_saves import VectorizerPreheaderSaveProbe
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_x86_shortening import MASK64


CALL_LOWERING, LOWERED, INVALIDATE_PLAN, ADVANCE = 0x347D7D, 0x347D82, 0x8375A0, 0x347DE7
CONSTANT_INT = 0x489810
CONTEXT_STACK, CONTEXT_STACK_SIZE = 0x7800000, 0x10000
PLAN_DESTRUCTOR = (0x1D9EE48, 0x83B130)
RANGES = {
    "construct_lowering_backend_and_plan_cache": (0x347BF2, 0x347CE4),
    "lower_selected_loop_and_invalidate_plan": (0x347D6B, 0x347D90),
    "lift_immediate_to_original_i64_constant": (0x826A04, 0x826A26),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x347C1F, 0x4EDA00), (CALL_LOWERING, 0x346770),
                         (0x347D8B, INVALIDATE_PLAN), (0x826A21, CONSTANT_INT)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    slot, target = PLAN_DESTRUCTOR
    assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, plan_destructor=PLAN_DESTRUCTOR, fixtures=[
        "supplied selection of one decoded latch loop with a separate entry predecessor",
        "native driver compiler context, main value, primitive types, and constants",
        "actual caller constructs the backend and invokes filter, lowering, and plan cleanup",
        "addition flattening disabled for the two-immediate count-builder controls",
        "the typed control supplies the original i64 type at the second immediate builder call",
    ])


class VectorizerDriverLoweringProbe(VectorizerPreheaderSaveProbe, VectorizerDriverContextProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(CONTEXT_STACK, CONTEXT_STACK_SIZE)
        self.put(PLAN_DESTRUCTOR[0], "Q", PLAN_DESTRUCTOR[1])
        for site, handler in ((CALL_LOWERING, self.record_lowering), (LOWERED, self.record_result),
                              (INVALIDATE_PLAN, self.record_invalidation)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def prepare_register_context(self, count):
        _, context, _ = VectorizerEntryValueProbe.prepare_register_context(self, count)
        module, compiler, self.main = self.setup_native_module(context, CONTEXT_STACK + 0xE008)
        return module, context, compiler

    def seed_constants(self, module, context, compiler_state, immediates):
        registers, = self.get(context + 0x3F0, "Q")
        self.put(registers + 0x10, "I", self.register_ids["RIP"])
        integer = compiler_state + 0x860
        constants = {}
        for number in sorted({0, 1, *immediates}):
            node = self.call(CONSTANT_INT, ((x86.UC_X86_REG_RCX, integer), (x86.UC_X86_REG_RDX, number & MASK64),
                                           (x86.UC_X86_REG_R8, 1)), count=50_000)
            assert self.get(node, "B") == (0x11,) and self.get(node + 8, "Q") == (integer,)
            assert self.get(node + 0x18, "QI") == (number & MASK64, 64)
            constants[number] = node
        return constants, self.get(self.main + 8, "Q")[0]

    def record_lowering(self, uc, address, size, data):
        state, loop, module, mode = (uc.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                                                                 x86.UC_X86_REG_R8, x86.UC_X86_REG_R9))
        assert mode == 0 and (state, loop, module) == self.caller_args
        self.backend, self.plan_cache = self.get(state + 0x20, "2Q")
        assert self.backend != self.setup_backend and self.get(self.backend + 8, "2Q") == (self.main, module + 0x10)
        assert self.get(self.backend + 0x580, "4Q") == (module, self.function_analysis, self.context, self.lifted)
        assert self.get(self.plan_cache, "5Q") == (0, 0, 0, self.backend, module)

    def record_result(self, uc, address, size, data):
        self.results.append(uc.reg_read(x86.UC_X86_REG_RAX) & 255)

    def record_invalidation(self, uc, address, size, data):
        cache = uc.reg_read(x86.UC_X86_REG_RCX)
        assert cache == self.plan_cache
        self.invalidations.append(self.get(cache + 8, "I")[0])

    def stop_at_materialization(self, uc, address, size, data):
        recipe = uc.reg_read(x86.UC_X86_REG_RCX)
        value, cached = self.get(recipe + 0x20, "2Q")
        assert self.get(value, "B") == (0x1D,)
        self.materializations.append((self.get(value + 0x114, "I")[0], bool(cached)))

    def run_selected_loop(self, bound, taken_exit, condition, *, zero_option=None, supply_type=False):
        self.seed_arithmetic_defaults(zero_option)
        self.counts.clear()
        self.derived.clear()
        self.predicates.clear()
        self.builder_calls.clear()
        self.gates.clear()
        self.phis.clear()
        self.moves.clear()
        self.differences = []
        self.preheader_predecessors, self.stack_ops = [], []
        self.results, self.invalidations, self.materializations = [], [], []
        self.backend, self.plan_cache = 0, 0
        self.has_entry = True
        self.bound, self.load, self.supply_type = bound, "VMOVSSrm", supply_type
        prefix = (self.row("MOV64rr", 0x104, "RBX", "RCX"), self.row("MOV64rr", 0x108, bound, "RDX"))
        module, _, self.setup_backend, loop, self.lifted = self.prepare_plan_loop(
            "invariant_register", condition, taken_exit, 2, 1, "linear", entry_rows=prefix,
        )
        function, = self.get(self.lifted + 0x190, "Q")
        self.function_analysis, = self.get(function + 0xB0, "Q")
        blocks = self.prepare_assembler(function)
        source = self.describe_graph(blocks, ())
        self.preheader = blocks[1]
        state, selection = self.reserve(0x40), self.reserve(8)
        self.caller_args = state, loop, module
        self.put(selection, "Q", blocks[2])
        stack = self.stack_pointer - 0x538
        frame = stack + 0x100
        self.machine.mem_write(stack, bytes(0x550))
        self.put(stack + 0x30, "3Q", module, state, self.lifted)
        self.put(stack + 0x60, "Q", function - 0x28)
        self.put(frame - 0x80, "Q", self.context)
        self.put(frame - 0x70, "3Q", selection, selection + 8, selection + 8)
        self.put(frame - 0x40, "Q", function)
        self.put(frame + 0x20, "Q", self.main)
        for register, value in ((x86.UC_X86_REG_RSP, stack), (x86.UC_X86_REG_RBP, frame), (x86.UC_X86_REG_RDI, module)):
            self.machine.reg_write(register, value)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(FILTER, ADVANCE, count=6_000_000)
        assert not self.locked
        if self.machine.reg_read(x86.UC_X86_REG_RIP) == EMPTY:
            assert not self.backend and not self.results
        else:
            assert self.gates == [(loop, gate) for gate in GATES.values()] and self.backend
        return function, blocks, source

    def run_driver(self, bound, taken_exit, mode):
        condition = (7 if taken_exit else 6) if mode == "unknown" else (4 if taken_exit else 5)
        function, blocks, source = self.run_selected_loop(bound, taken_exit, condition, zero_option=ADDOPS_INLINE_THRESHOLD,
                                                          supply_type=mode == "typed")
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == (TYPE_RESOLVED if mode == "untyped" else ADVANCE)
        after = self.pointer_vector(function + 0x3E0)
        plan_count, = self.get(self.plan_cache + 8, "I")
        if mode == "unknown":
            assert self.predicates == [37] and self.counts == [None] and not self.derived
            assert self.results == [0] and plan_count == 1 and not self.invalidations and not self.builder_calls
            assert after == blocks and self.describe_graph(after, ()) == source
        else:
            assert self.predicates == [33] and self.counts == self.derived == [("add", (MASK64, ("register", bound)))]
            assert len(self.builder_calls) == 2 and self.builder_calls[1]["source"] == self.builder_calls[0]["destination"]
            if mode == "untyped":
                assert self.builder_calls[1]["inferred_type_bits"] is None and after == blocks
                assert not self.results and not self.invalidations and plan_count == 1
            else:
                trip = self.builder_calls[1]["destination"]
                assert self.materializations == [(trip, False), (trip, True)]
                assert self.results == [1] and self.invalidations == [1] and plan_count == 0 and len(after) == 10
                self.repair_branches(function)
        return self.describe_graph(after, ()), dict(bound_register=bound, taken_exit=taken_exit, mode=mode,
                    predicates=self.predicates.copy(), return_values=self.results.copy(), backedge_counts=self.counts.copy(),
                    integer_builds=self.builder_calls.copy(), invalidated=self.invalidations.copy(), remaining_plans=plan_count)


def compare(probe):
    oracle = VectorizerPreheaderSaveProbe(probe.image)
    totals, witnesses = Counter(), []
    for bound, taken_exit, mode in product(("R10", "R8"), (False, True), ("unknown", "untyped", "typed")):
        graph, witness = probe.run_driver(bound, taken_exit, mode)
        if mode == "typed":
            expected, _ = oracle.check_saves(bound, taken_exit, True)
            assert graph == expected
        witnesses.append(witness)
        totals.update(cases=1, unknown_counts=mode == "unknown", unresolved_types=mode == "untyped",
                      changed_graphs=mode == "typed", matching_lowered_graphs=mode == "typed")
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverLoweringProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
