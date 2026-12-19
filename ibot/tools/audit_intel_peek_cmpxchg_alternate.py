"""Verify Intel's alternate register-and-immediate compare-exchange rewrite."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RAX

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_peek_cmpxchg_candidates import EXPR, compare_exchange, inst
from .audit_intel_peek_cmpxchg_rewrite import PeekCmpxchgRewriteProbe, check_graph
from .audit_intel_x86_shortening import RETURN


STAGES = {
    0x34E3D1: "accumulator", 0x34E3F5: "full_register", 0x34E4FA: "known_value",
    0x34E514: "immediate", 0x34E520: "exit_polarity", 0x34E52E: "rewrite",
}
RANGES = {"dispatch_register_compare_rewrite": (0x34E39D, 0x34E54E),
          "read_register_and_immediate_from_x86_compare": (0x39D590, 0x39D64B)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x34E3BE, "call", "qword ptr [rax + 0x390]"), (0x34E3D1, "cmp", "dx, word ptr [rbx + 0x40]"),
        (0x34E3F5, "cmp", "word ptr [rsp + 0x58], ax"), (0x34E4FA, "cmp", "byte ptr [r9 + 0x10], 0"),
        (0x34E50B, "mov", "ecx, dword ptr [rsp + 0x60]"), (0x34E514, "cmp", "rax, rcx"),
        (0x34E520, "cmp", "byte ptr [rbx + 0xb1], al"), (0x34E52E, "call", "0x34e550"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["native loop plan with a later register-and-immediate comparison",
                                         "accumulator facts derived by Intel's dataflow solver",
                                         "original rewrite, branch repair and temporary labels"])


class PeekCmpxchgAlternateProbe(PeekCmpxchgRewriteProbe):
    def __init__(self, image):
        super().__init__(image)
        for address in STAGES:
            self.machine.hook_add(UC_HOOK_CODE, self.note_stage, begin=address, end=address)

    def note_stage(self, uc, address, size, data):
        self.stages.append(STAGES[address])

    def rewrite_later_compare(self, body, inside_second):
        plan = self.select(body, inside_second)
        assert plan and plan["flags"] == plan["site"] + 1
        self.stages = []
        assert self.invoke_rewrite() == RETURN and not self.locked
        status = self.machine.reg_read(UC_X86_REG_RAX) & 0xFF
        assert status in (0, 1) and len(self.new_labels) == 2 * status
        return tuple(self.stages), self.describe() if status else None


def compare(image):
    probe = PeekCmpxchgAlternateProbe(image)
    ids = probe.register_ids
    zero = inst("XOR32rr", ((REGISTER, ids["EAX"]),) * 3)
    lock = inst("LOCK_PREFIX")
    cases = ("matching_compare", "different_immediate", "opposite_exit", "different_register", "unknown_accumulator")
    witnesses = []
    for width, inside_second, case in product((32, 64), (False, True), cases):
        register = "ECX" if case == "different_register" else "EAX"
        if width == 64:
            register = "R" + register[1:]
        imm = int(case == "different_immediate")
        cmp = inst(f"CMP{width}ri8", ((REGISTER, ids[register]), (IMMEDIATE, imm)))
        source = ids["EDX" if width == 32 else "RDX"]
        exchange = compare_exchange(width, ids["RCX"], 0, 1, (IMMEDIATE, 8), 0, source)
        condition = 4 if inside_second != (case == "opposite_exit") else 5
        branch = inst("JCC_1", ((SYMBOL, EXPR), (IMMEDIATE, condition)))
        prefix = () if case == "unknown_accumulator" else (zero,)
        stages, graph = probe.rewrite_later_compare((*prefix, lock, exchange, cmp, branch), inside_second)
        expected = {"matching_compare": "rewrite", "different_immediate": "immediate", "opposite_exit": "exit_polarity",
                    "different_register": "accumulator", "unknown_accumulator": "known_value"}[case]
        if width == 32 and case != "different_register":
            expected = "full_register"
        stop_index = tuple(STAGES.values()).index(expected)
        assert stages == tuple(STAGES.values())[:stop_index + 1] and (graph is not None) == (expected == "rewrite")
        if graph is not None:
            check_graph(graph, width, inside_second, zero, lock, exchange, (cmp,))
        witnesses.append(dict(width=width, inside_is_second=inside_second, case=case, stages=stages, graph=graph))
    return dict(cases=len(witnesses), cfg_rewrites=sum(row["graph"] is not None for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
