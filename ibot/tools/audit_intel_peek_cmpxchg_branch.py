"""Replay the native checks immediately before PeekCmpxchg edits the CFG."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RDX, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_mispredict_region_entry import RANGES as REGION_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_peek_cmpxchg_candidates import EXPR, compare_exchange, inst
from .audit_intel_peek_cmpxchg_dataflow import ANALYZED, PeekCmpxchgDataflowProbe
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, OPCODE_COUNT, RETURN, VTABLE, map_ranges


REWRITE, REJECT, NEXT = 0x34FB85, 0x34FBAA, 0x34FBCC
METHODS = {0x20: 0x39A080, 0xE0: 0x39A130, 0x548: 0x3A1070, 0x940: 0x39DE20,
           0x938: 0x39D4D0, 0x948: 0x3AE330}
DESCRIPTOR_METHODS = {0x20: 0x2DB630, 0x38: 0x2DB6B0}
RANGES = {
    "check_flag_and_accumulator_definitions": (0x34F468, 0x34F86D),
    "check_condition_and_additional_conditional_branches": (0x34F86D, 0x34F978),
    "assemble_candidate_and_pass_it_to_the_rewrite": (0x34F978, 0x34FB8A),
    "x86_conditional_branch_predicate": (0x39A080, 0x39A08B),
    "descriptor_conditional_branch_predicate": (0x2DB630, 0x2DB653),
    "x86_call_predicate": (0x39A130, 0x39A175),
    "descriptor_call_predicate": (0x2DB6B0, 0x2DB6D0),
    "read_equality_condition": (0x39D4D0, 0x39D4D6),
    "normalize_condition_class": (0x3AE330, 0x3AE37D),
    **{name: REGION_RANGES[name] for name in ("read_x86_condition", "is_x86_jcc_opcode")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, methods in ((VTABLE, METHODS), (ANALYSIS_VTABLE, DESCRIPTOR_METHODS)):
        for offset, entry in methods.items():
            assert struct.unpack("<Q", read_rva(image, table + offset, 8)) == (base + entry,)
    for site, mnemonic, operands in (
        (0x34F564, "call", "qword ptr [rax + 0xe0]"), (0x34F8AB, "call", "r8"),
        (0x34F8CD, "jne", "0x34fbaa"), (0x34F948, "call", "qword ptr [rax + 0x20]"),
        (0x34F952, "jne", "0x34f95f"), (0x34FAF0, "sete", "byte ptr [rbp + 0x131]"),
        (REWRITE, "call", "0x34e350"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["reachable one-block natural loops with native register states",
                                         "decoded lock prefix, compare exchange, flag definitions and terminators",
                                         "cfg successor order and symbolic branch operands"])


class PeekCmpxchgBranchProbe(PeekCmpxchgDataflowProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (0x3AE380, 0x3AE3C0)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, methods in ((VTABLE, METHODS), (ANALYSIS_VTABLE, DESCRIPTOR_METHODS)):
            for offset, entry in methods.items():
                self.put(table + offset, "Q", entry)
        opcodes = ("JCC_1", "JMP_1", "CMP32ri8", "CMP64ri8", "MOV32rr", "MOV64rr")
        self.opcodes.update({name: code for code in range(OPCODE_COUNT) if (name := self.opcode_name(code)) in opcodes})
        for address in (REWRITE, REJECT, NEXT):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_before_rewrite, begin=address, end=address)

    def stop_before_rewrite(self, uc, address, size, data):
        uc.emu_stop()

    def select(self, body, inside_second):
        successors = (2, 1) if inside_second else (1, 2)
        _, complete, _ = self.solve(((1,), successors, ()), (0, 1, 2), ((), body, ()), 1 << 24)
        assert complete
        for index, block in enumerate(self.blocks):
            self.put(block + 0x70, "Q", EXPR + 0x40 + 0x40 * index)
        self.put(EXPR + 0x10, "Q", self.get(self.blocks[successors[0]] + 0x70, "Q")[0])
        self.machine.ctl_flush_tb()
        self.machine.emu_start(ANALYZED, RETURN, count=100_000)
        end = self.machine.reg_read(UC_X86_REG_RIP)
        assert end in (REJECT, REWRITE), hex(end)
        if end == REJECT:
            return None
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        plan = self.machine.reg_read(UC_X86_REG_RDX)
        assert plan == frame + 0x80
        start = self.position(*self.get(plan, "2Q"))
        flags = self.position(*self.get(plan + 0xA0, "2Q"))
        equal, second, branch = self.get(plan + 0xB0, "2B6xQ")
        assert equal in (0, 1) and second == inside_second
        buffer, size, capacity = self.get(plan + 0x50, "Q2I")
        assert size <= capacity
        rows = [self.position(*self.get(buffer + 16 * i, "2Q"))[1] for i in range(size)]
        return dict(site=start[1], flags=flags[1], compared_equal=bool(equal), inside_successor=self.blocks.index(branch),
                    instruction_indices=rows)


def compare(image):
    probe = PeekCmpxchgBranchProbe(image)
    ids = probe.register_ids
    lock = inst("LOCK_PREFIX")
    jump = inst("JMP_1", ((SYMBOL, EXPR),))
    other_condition = inst("JCC_1", ((SYMBOL, EXPR), (IMMEDIATE, 5)))
    witnesses = []
    for width, inside_second in product((32, 64), (False, True)):
        accumulator, count, source = (ids[name] for name in (("EAX", "ECX", "EDX") if width == 32 else
                                                              ("RAX", "RCX", "RDX")))
        exchange = compare_exchange(width, ids["RCX"], 0, 1, (IMMEDIATE, 0), 0, source)
        cmp = inst(f"CMP{width}ri8", ((REGISTER, accumulator), (IMMEDIATE, 0)))
        move = inst(f"MOV{width}rr", ((REGISTER, accumulator), (REGISTER, count)))
        forms = {
            "direct": ((), (), range(16)),
            "trailing_jump": ((), (jump,), (4, 5, 6)),
            "later_compare": ((cmp,), (), (4, 5, 6)),
            "accumulator_overwrite": ((move, cmp), (), (4, 5, 6)),
            "extra_conditional_branch": ((), (other_condition,), (4, 5, 6)),
        }
        for form, (middle, suffix, conditions) in forms.items():
            for condition in conditions:
                branch = inst("JCC_1", ((SYMBOL, EXPR), (IMMEDIATE, condition)))
                plan = probe.select((lock, exchange, *middle, branch, *suffix), inside_second)
                accepted = condition in (4, 5) and form in ("direct", "trailing_jump", "later_compare")
                assert (plan is not None) == accepted, (width, inside_second, form, condition, plan)
                if accepted:
                    assert plan == dict(site=1, flags=2 if middle else 1, compared_equal=condition == 4,
                                        inside_successor=1, instruction_indices=list(range(1, 3 + len(middle))))
                witnesses.append(dict(width=width, inside_is_second=inside_second, form=form,
                                      condition=condition, plan=plan))
    return dict(cases=len(witnesses), reached_rewrite=sum(row["plan"] is not None for row in witnesses),
                witnesses=witnesses)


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
