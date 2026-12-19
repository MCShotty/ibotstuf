"""Verify the vectorizer's original lift order for decoded conditional branches."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RDX

from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_callee_liveness import FIND_SYMBOL, RANGES as SYMBOL_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_region_entry import RANGES as BRANCH_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_lift_order import VectorizerLiftOrderProbe, reference
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, VTABLE, map_ranges


CANONICALIZE = 0x3AE330
CANONICAL_CONDITIONS = (0, 0, 2, 2, 4, 4, 7, 7, 8, 8, 10, 10, 12, 12, 15, 15)
RANGES = {
    "choose_worklist_order_for_a_conditional": (0x29958D, 0x29961E),
    "push_second_edge_before_first_for_noncanonical_condition": (0x29979C, 0x2997AE),
    "canonicalize_condition": (CANONICALIZE, 0x3AE37D),
}
SUPPORTED = (
    (0x39A110, 0x39A12B), (0x39A080, 0x39A08B), (0x2DB630, 0x2DB653),
    (0x30E470, 0x30E537), BRANCH_RANGES["read_x86_condition"], BRANCH_RANGES["is_x86_jcc_opcode"],
    SYMBOL_RANGES["read_plain_symbol_reference"], RANGES["canonicalize_condition"],
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x2995A8, "cmp", "dword ptr [r15 + 0x30], 2"), (0x2995CB, "call", "qword ptr [rsi + 0x940]"),
        (0x2995F6, "call", "qword ptr [rsi + 0x948]"), (0x299602, "jne", "0x29979c"),
        (0x2997AA, "mov", "rsi, qword ptr [rax + 8]"), (0x3AE330, "cmp", "edx, 0xf"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fallback_order="vectorizer-lift-order.json", canonical_conditions=CANONICAL_CONDITIONS,
                fixtures=["decoded x86 branch forms with symbolic targets", "ordinary and exception adjacency",
                          "emulated allocation and copy"])


class VectorizerLiftBranchProbe(VectorizerLiftOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, SUPPORTED, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x3AE380, 0x3AE3C0),), UC_PROT_READ, reuse_pages=True)
        self.put(ANALYSIS_VTABLE + 0x20, "Q", 0x2DB630)
        for slot, target in ((0x20, 0x39A080), (0x68, 0x39A110), (0x940, 0x39DE20), (0x948, CANONICALIZE), (0x5D8, FIND_SYMBOL)):
            self.put(VTABLE + slot, "Q", target)
        self.machine.hook_add(UC_HOOK_CODE, self.note_condition, begin=0x2995F6, end=0x2995F6)

    def note_condition(self, uc, address, size, data):
        self.conditions.append(uc.reg_read(UC_X86_REG_RDX))


def compare(probe):
    totals, witnesses = Counter(), []
    for cc, canonical in enumerate(CANONICAL_CONDITIONS):
        assert probe.call(CANONICALIZE, ((UC_X86_REG_RDX, cc),), count=100) == canonical
    assert probe.call(CANONICALIZE, ((UC_X86_REG_RDX, 0x12),), count=100) == 0x12
    for form, cc, swapped, fanout, exceptional, lifted in product(
        ("conditional", "with_jump", "jump_only", "plain"), range(16), (False, True), (1, 2, 3),
        (False, True), (False, True),
    ):
        targets = ((2, 1) if swapped else (1, 2))[:fanout]
        if fanout == 3:
            targets = (*targets, 3)
        edges = (targets, (), (), (), ())
        jump = Row("JMP_1", 0x9004, ((SYMBOL, targets[-1]),))
        conditional = Row("JCC_1", 0x9000, ((SYMBOL, targets[0]), (IMMEDIATE, cc)))
        body = {"conditional": (conditional,), "with_jump": (conditional, jump),
                "jump_only": (jump,), "plain": (Row("NOOP", 0x9000),)}[form]
        n = len(edges)
        order = tuple(range(n))
        exceptions = ((4,) if exceptional else (), (), (), (), ())
        found_condition = form in ("conditional", "with_jump") and fanout == 2
        favor_first = found_condition and CANONICAL_CONDITIONS[cc] != cc
        modeled = (targets[::-1], *edges[1:]) if favor_first else edges
        expected = reference(modeled, order, (), order, exceptions)
        probe.conditions = []
        bodies = (body,) + ((Row("RET64", 0),),) * (n - 1)
        actual = probe.replay_order(edges, order, (), order, exceptions, lifted, bodies)
        assert actual == expected, (form, cc, targets, exceptional, lifted, actual, expected)
        assert probe.conditions == ([cc] if found_condition else []), (form, cc, fanout, probe.conditions)
        totals.update(cases=1, recognized_two_way_conditions=found_condition, first_successor_preferred=favor_first,
                      default_order=not favor_first, lift_prefixes=lifted)
        if cc in (4, 5) and fanout == 2 and exceptional and not swapped and not lifted:
            witnesses.append(dict(form=form, condition=cc, original_successor_order=targets, walked=actual))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftBranchProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
