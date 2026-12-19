"""Replay native exit analysis and the vectorizer's lowering-plan cache."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profile_branch_cleanup import TERMINAL_TRAP
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_lowering_counts import VectorizerLoweringCountProbe
from .audit_intel_x86_shortening import MASK64, RETURN, VTABLE, map_ranges


CHECK, BUILD = 0x83DE80, 0x83B1B0
COUNT, RELATED_COUNT, PREDICATE = 0x83B4E0, 0x83DED7, 0x8348AA
RANGES = {
    "prepare_loop_for_lowering": (CHECK, 0x83DEF7),
    "look_up_or_construct_loop_plan": (0x837430, 0x837593),
    "initialize_loop_plan_and_check_loop_structure": (BUILD, 0x83B50F),
    "identify_exit_comparison_and_its_polarity": (0x834D50, 0x835003),
    "normalize_compare_operands_and_predicate": (0x834600, 0x834B26),
}
CODE = (
    (0x34000, 0x35000), (0x37000, 0x38000), (0x98000, 0x99000), (0x9F000, 0xA0000),
    (0x136000, 0x137000), (0x273000, 0x275000), (0x292000, 0x293000), (0x2A9000, 0x2AA000),
    (0x2AE000, 0x2AF000), (0x2B6000, 0x2B7000), (0x2C5000, 0x2C6000), (0x2DB000, 0x2DC000),
    (0x307000, 0x308000), (0x309000, 0x30A000), (0x30E000, 0x30F000), (0x332000, 0x333000),
    (0x361000, 0x362000), (0x39A000, 0x39C000), (0x39D000, 0x39E000), (0x3A1000, 0x3A2000),
    (0x454000, 0x455000), (0x45B000, 0x45C000), (0x4BB000, 0x4BC000), (0x4EA000, 0x4EB000),
    (0x4FA000, 0x4FB000), (0x503000, 0x504000), (0x508000, 0x50A000), (0x50E000, 0x510000),
    (0x51A000, 0x51B000), (0x521000, 0x522000), (0x525000, 0x526000), (0x712000, 0x713000),
    (0x835000, 0x836000), (0x837000, 0x838000), (0x83A000, 0x83D000), (0x849000, 0x84B000),
    (0xAC5000, 0xAC6000), (0xACE000, 0xACF000), (0xAFB000, 0xAFE000), (0xB03000, 0xB05000),
    (0xB07000, 0xB08000), (0xB0A000, 0xB0B000), (0xB0F000, 0xB11000),
)
DATA = ((0x18CE000, 0x18CF000), (0x18EF000, 0x18F0000))
ZERO_DATA = ((TERMINAL_TRAP, 1), (0x2213610, 1), (0x22136F0, 4), (0x2213C38, 4), (0x2214258, 4))
METHODS = {VTABLE + 0x1A0: 0x3A3F00, VTABLE + 0x548: 0x3A1070, VTABLE + 0x920: 0x39DE90}
NORMALIZED = {4: (32, 33), 5: (33, 32), 12: (40, 39)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x83DE89, "call", "0x83df00"), (0x83DE99, "call", "0x837430"),
        (0x83DEA2, "cmp", "byte ptr [rax + 0x28], 0"), (0x83DEA8, "cmp", "byte ptr [rax + 0x2b], 0"),
        (0x83DED2, "call", "0x8363b0"), (0x83750A, "call", "0x83b1b0"),
        (0x83B471, "jne", "0x83b4f7"), (0x83B4CF, "cmp", "ebx, 1"),
        (0x83B4DB, "call", "0x8362a0"), (0x83B4EF, "call", "0x83b8a0"),
        (0x834E24, "call", "0x2c55e0"), (0x834F30, "call", "qword ptr [rax + 0x770]"),
        (0x834F48, "call", "0x2923d0"), (0x834F67, "xor", "al, 1"),
        (0x834670, "cmp", "qword ptr [rsp + 0x38], 1"), (PREDICATE, "cmp", "eax, 0x21"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for address, size in ZERO_DATA:
        section = image.get_section_by_rva(address)
        offset = address - section.VirtualAddress
        assert section.SizeOfRawData <= offset and offset + size <= section.Misc_VirtualSize
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                       for start, end in (*CODE, *DATA)},
                zero_initialized_data=ZERO_DATA, runtime_terminal_trap=1, builder_methods=METHODS,
                fixtures=["original lifts and natural loops with decoded compare and conditional branch variants",
                          "compiler and temporary storage and an initially empty plan cache",
                          "fresh loop expression state for each of two original eligibility calls",
                          "observe eligibility and plan reuse before native code generation"])


class VectorizerLoweringPlanProbe(VectorizerLoweringCountProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for slot, target in METHODS.items():
            self.put(slot, "Q", target)
        for address, size in ZERO_DATA:
            page = address & -4096
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 4096, UC_PROT_READ)
            self.machine.mem_write(address, bytes(size))
        # Intel's option constructor at 0x20bfb8 enables the terminal-trap classifier.
        self.put(TERMINAL_TRAP, "B", 1)
        self.builds, self.counts, self.derived, self.predicates = 0, [], [], []
        self.machine.hook_add(UC_HOOK_CODE, self.record_build, begin=BUILD, end=BUILD)
        for site in (COUNT, RELATED_COUNT):
            self.machine.hook_add(UC_HOOK_CODE, self.record_count, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_predicate, begin=PREDICATE, end=PREDICATE)

    def record_build(self, uc, address, size, data):
        self.builds += 1

    def record_count(self, uc, address, size, data):
        values = self.counts if address == COUNT else self.derived
        values.append(self.read_count(uc.reg_read(UC_X86_REG_RAX)))

    def record_predicate(self, uc, address, size, data):
        self.predicates.append(uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF)

    def prepare_plan_loop(self, operand, condition, taken_exit, size, step, shape, *, entry_rows=(),
                          bound_register="RCX", exit_rows=()):
        if shape == "two_preheaders":
            edges, head, latch, update_at = ((1, 2), (3,), (3,), (3, 4), ()), 3, 3, 3
        elif shape == "two_latches":
            edges, head, latch, update_at = ((1,), (3, 2), (1,), (1, 4), ()), 1, 3, 1
        else:
            entry = ((1,),) if shape == "entry_predecessor" else ()
            head, latch = 1 + len(entry), size + len(entry)
            final = (latch + 1, head) if taken_exit else (head, latch + 1)
            edges = (*entry, (head,), *((i + 1,) for i in range(head, latch)), final, ())
            update_at = latch
        incoming = tuple(tuple(i for i, targets in enumerate(edges) if dst in targets) for dst in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(edges, incoming, ((),) * len(edges))
        constants, _ = self.seed_constants(module, context, compiler_state, (step, 4, 16, condition or 0))
        rax = (REGISTER, self.register_ids["RAX"])
        bodies = [[] for _ in blocks]
        preheader = int(shape == "entry_predecessor")
        if preheader:
            label, = self.get(blocks[preheader] + 0x70, "Q")
            bodies[0].append(Row("JMP_1", 0xFC, ((SYMBOL, self.symbolic_reference(label, 0)),)))
        bodies[preheader].append(self.row("XOR64rr", 0x100, "RAX", "RAX", "RAX"))
        bodies[preheader].extend(entry_rows)
        if operand == "invariant_load":
            load = self.encode(Address("R15"), False, 64, 0x110, {})
            bodies[preheader].append(load._replace(operands=((REGISTER, self.register_ids[bound_register]), *load.operands[1:])))
        bodies[head].extend(self.uses_of_counter("load_index"))
        bodies[update_at].append(Row("ADD64ri8", 0x200, (rax, rax, (IMMEDIATE, step & MASK64))))
        if operand == "literal":
            bodies[latch].append(Row("CMP64ri32", 0x204, (rax, (IMMEDIATE, 16))))
        elif operand != "none":
            rhs = bound_register if operand in ("invariant_load", "invariant_register") else "RAX"
            bodies[latch].append(self.row("CMP64rr", 0x204, "RAX", rhs))
        if condition is not None:
            target = blocks[-1] if taken_exit else blocks[head]
            label, = self.get(target + 0x70, "Q")
            symbol = self.symbolic_reference(label, 0)
            bodies[latch].append(Row("JCC_1", 0x208, ((SYMBOL, symbol), (IMMEDIATE, condition))))
        bodies[-1].extend(exit_rows)
        for block, rows in zip(blocks, bodies, strict=True):
            self.write_block_code(block, rows, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, head, latch)
        self.publish_functions(module, ((function, lifted),))
        backend = self.initialize_backend(module, compiler_state, context, lifted, constants[0])
        self.put(backend + 0x588, "Q", self.get(function + 0xB0, "Q")[0])
        return module, compiler_state, backend, loop, lifted

    def check_plan(self, operand, condition, taken_exit, size, step, shape="linear"):
        module, compiler_state, backend, loop, lifted = self.prepare_plan_loop(operand, condition, taken_exit, size, step, shape)
        cache = self.reserve(0x28)
        self.put(cache + 0x18, "2Q", backend, module)
        self.builds = 0
        self.counts.clear()
        self.derived.clear()
        self.predicates.clear()
        decisions, plans = [], []
        for _ in range(2):
            state = self.initialize_loop_state(backend, loop, lifted)
            analysis = self.reserve(0x68)
            self.put(analysis, "3Q", loop, module, state)
            self.put(analysis + 0x48, "3Q", cache, 0, compiler_state + 0x860)
            decisions.append(self.call(CHECK, ((UC_X86_REG_RCX, analysis),), count=600_000) & 255)
            plans.append(self.get(analysis + 0x50, "Q")[0])
        reached_plan = step != 0
        checked_count = reached_plan and shape != "two_latches"
        has_predicate = checked_count and condition is not None and operand in ("same_value", "invariant_load", "invariant_register")
        predicate = NORMALIZED[condition][taken_exit] if has_predicate else None
        admitted = predicate == 33 and operand == "same_value"
        case = (operand, condition, taken_exit, size, step, shape)
        assert decisions == [admitted, admitted], (case, decisions)
        assert plans[0] == plans[1] and bool(plans[0]) == reached_plan, (case, plans)
        assert self.get(cache + 8, "I") == (reached_plan,) and self.builds == reached_plan
        assert self.counts == ([0 if admitted else None] if checked_count else []), (case, self.counts)
        assert self.derived == ([0, 0] if admitted else []) and self.predicates == ([predicate] if has_predicate else [])
        assert not self.locked
        return dict(cases=1, plan_builds=self.builds, plan_reuses=reached_plan, count_checks=checked_count,
                    known_counts=admitted, admitted=admitted), dict(
            comparison=operand, condition=condition, taken_exit=taken_exit, loop_blocks=size, step=step, shape=shape,
            predicate=predicate, cached=bool(plans[0]), counts=self.counts.copy(), admitted=admitted,
        )


def compare(probe):
    totals, witnesses = Counter(), []
    for params in product(("same_value", "literal", "invariant_load"), NORMALIZED, (False, True), (1, 2), (-1, 1)):
        result, witness = probe.check_plan(*params)
        totals.update(result)
        if params[-2:] == (1, 1):
            witnesses.append(witness)
    for params in (("same_value", None, False, 1, 1), ("none", 5, False, 1, 1), ("same_value", 5, False, 1, 0),
                   ("same_value", 5, False, 1, 1, "two_preheaders"), ("same_value", 5, False, 3, 1, "two_latches")):
        result, witness = probe.check_plan(*params)
        totals.update(result)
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringPlanProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
