"""Replay Intel's symbolic loop counts with the original arithmetic defaults."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_lowering_body import VectorizerLoweringBodyProbe
from .audit_intel_vectorizer_lowering_plan import CHECK
from .audit_intel_x86_shortening import MASK64, map_ranges


HUGE_EXPRESSION, ARITH_DEPTH = 0x2214258, 0x22136F0
ADDOPS_INLINE_THRESHOLD = 0x22144F8
OPTIONS = {
    "scev-mulops-inline-threshold": (0x218BCB, 0x218BFD, 0x2214178, 32),
    "scev-addops-inline-threshold": (0x218CDB, 0x218D0D, ADDOPS_INLINE_THRESHOLD, 500),
    "scalar-evolution-max-scev-compare-depth": (0x218DEB, 0x218E1D, 0x22138B8, 32),
    "scalar-evolution-max-arith-depth": (0x21911B, 0x21914D, ARITH_DEPTH, 32),
    "scalar-evolution-max-add-rec-size": (0x21944B, 0x21947D, 0x2213ED8, 8),
    "scalar-evolution-huge-expr-threshold": (0x21955B, 0x21958D, HUGE_EXPRESSION, 4096),
    "scev-range-iter-threshold": (0x21966B, 0x21969D, 0x2213C38, 32),
}
DIFFERENCE = 0x8342D0
RANGES = {
    **{name: (name_site, store + 10) for name, (name_site, store, _, _) in OPTIONS.items()},
    "skip_expensive_sums_at_depth_or_size_limit": (0x4F3CE2, 0x4F3D29),
    "store_original_value_in_unknown_expression": (0x4F7C1E, 0x4F7C64),
}
CODE = ((0x379000, 0x37A000), (0xAC9000, 0xACA000))
METHODS = {0x1B6E718: 0x832D90, 0x1B6E720: 0x832D30}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    settings = {}
    for name, (name_site, store, rva, default) in OPTIONS.items():
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)) == name.encode("ascii")
        assert rip_target(instructions[store], 0) == rva and instructions[store].operands[1].imm == default
        section = image.get_section_by_rva(rva)
        offset = rva - section.VirtualAddress
        assert section.SizeOfRawData <= offset and offset + 4 <= section.Misc_VirtualSize
        settings[name] = dict(storage=rva, initial_value=default)
    assert rip_target(instructions[0x4F3CE5], 1) == ARITH_DEPTH
    assert rip_target(instructions[0x4F3D01], 1) == HUGE_EXPRESSION
    assert instructions[0x4F7C44].op_str == "qword ptr [rcx + 0x10], rsi"
    for slot, rva in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + rva,)
    return dict(ranges=ranges, options=settings, builder_methods=METHODS, fixtures=[
        "original defaults copied from option initializers into runtime storage",
        "zero-initialized expression-size limit and arithmetic-depth controls",
        "zero-start indexed loops with an independent register bound from a move or load",
    ])


class VectorizerSymbolicCountProbe(VectorizerLoweringBodyProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, rva in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", rva)
        self.load = "MOV64rm"
        self.machine.hook_add(UC_HOOK_CODE, self.record_difference, begin=DIFFERENCE, end=DIFFERENCE)

    def seed_arithmetic_defaults(self, zero_option=None):
        for _, _, rva, default in OPTIONS.values():
            self.put(rva, "I", 0 if rva == zero_option else default)

    def read_count(self, expression, depth=0):
        assert depth < 9
        kind, = self.get(expression + 0x18, "H")
        if kind in (0, 16):
            return super().read_count(expression)
        if kind == 3:
            operand, target = self.get(expression + 0x20, "2Q")
            tag, = self.get(target + 8, "I")
            assert tag & 255 == 0xD
            return "extend", tag >> 8, self.read_count(operand, depth + 1)
        if kind == 15:
            original, = self.get(expression - 8, "Q")
            assert self.get(original, "B") == (0x1D,)
            register, = self.get(original + 0x114, "I")
            return ("register", self.names[register])
        categories = {5: "add", 6: "multiply", 8: "recurrence"}
        assert kind in categories, kind
        terms, count = self.get(expression + 0x20, "2Q")
        assert 1 <= count <= 8
        return categories[kind], tuple(self.read_count(term, depth + 1) for term in self.get(terms, f"{count}Q"))

    def record_difference(self, uc, address, size, data):
        self.differences.append(self.read_count(uc.reg_read(UC_X86_REG_R8)))

    def check_symbolic_count(self, operand, step, size, taken_exit, zero_option=None):
        self.seed_arithmetic_defaults(zero_option)
        entry = (self.row("MOV64rr", 0x108, "RCX", "RDX"),) if operand == "invariant_register" else ()
        self.counts.clear()
        self.derived.clear()
        self.predicates.clear()
        self.differences = []
        module, compiler_state, backend, loop, lifted = self.prepare_plan_loop(
            operand, 4 if taken_exit else 5, taken_exit, size, step, "linear", entry_rows=entry,
        )
        cache, analysis = self.reserve(0x28), self.reserve(0x68)
        self.put(cache + 0x18, "2Q", backend, module)
        state = self.initialize_loop_state(backend, loop, lifted)
        self.put(analysis, "3Q", loop, module, state)
        self.put(analysis + 0x48, "3Q", cache, 0, compiler_state + 0x860)
        admitted = bool(self.call(CHECK, ((UC_X86_REG_RCX, analysis),), count=500_000) & 255)
        assert admitted == (zero_option != HUGE_EXPRESSION) and self.predicates == [33]
        assert len(self.differences) == 1
        bound = ("register", "RCX")
        negated_bound = ("multiply", (MASK64, bound))
        signed_bound = bound if step == 1 else negated_bound
        if step == 1 and zero_option == ARITH_DEPTH:
            signed_bound = "multiply", (MASK64, negated_bound)
        expected = ("add", (MASK64, signed_bound))
        assert self.counts == [expected if admitted else None] and self.derived == ([expected] if admitted else [])
        difference = self.differences[0]
        assert difference[0] == ("recurrence" if admitted else "add")
        if admitted:
            assert difference[1][-1] == (step & MASK64)
        return admitted, dict(operand=operand, step=step, loop_blocks=size, taken_exit=taken_exit, zero_option=zero_option,
                              comparison_difference=difference, backedge_count=self.counts[0], derived=self.derived)


def compare(probe):
    totals, witnesses = Counter(), []
    operands = ("invariant_load", "invariant_register")
    for operand, step, size, taken_exit, zero_option in product(operands, (-1, 1), (1, 2), (False, True), (None, HUGE_EXPRESSION)):
        admitted, witness = probe.check_symbolic_count(operand, step, size, taken_exit, zero_option)
        totals.update(cases=1, symbolic_counts=admitted, unknown_counts=not admitted)
        if size == 1 and not taken_exit:
            witnesses.append(witness)
    admitted, witness = probe.check_symbolic_count("invariant_register", 1, 1, False, ARITH_DEPTH)
    totals.update(cases=1, symbolic_counts=admitted)
    witnesses.append(witness)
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerSymbolicCountProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
