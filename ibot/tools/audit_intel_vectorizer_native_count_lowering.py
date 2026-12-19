"""Replay a header-tested loop from its native bound through packed load lowering."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_vectorizer_lowering_scaffold import MATERIALIZE
from .audit_intel_vectorizer_symbolic_counts import VectorizerSymbolicCountProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


RANGES = {
    "prepare_symbolic_count_for_lowering": (0x34685A, 0x3468F7),
    "lower_scalar_count_arithmetic": (0x115E79B, 0x115E8BA),
    "retrieve_the_materialized_trip_count": (0x33DE7B, 0x33DEA7),
    "select_packed_load_opcode": (0x842539, 0x8425A9),
}
CODE = ((0x526000, 0x527000), (0x532000, 0x533000), (0x742000, 0x743000),
        (0xAC8000, 0xAC9000), (0xB73000, 0xB74000), (0x115F000, 0x1160000))
RECIPE_METHOD = (0x1D9EE68, 0x843670)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x34685A, "call", "0x83de80"), (0x3468F2, "call", "0x848fd0"), (0x115E828, "mov", "r10, qword ptr [rax + 0x220]"),
        (0x115E88E, "call", "r10"), (0x115E8AD, "call", "0x830bc0"), (0x33DE9E, "call", "0x845d30"),
        (0x8425A3, "call", "qword ptr [rax + 0x350]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    slot, callee = RECIPE_METHOD
    assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + callee,)
    return dict(ranges=ranges, recipe_method=RECIPE_METHOD, fixtures=[
        "zero-start header-tested loop with an outside register bound and unit-step latch",
        "original scalar evolution defaults, primitive types, and x86 opcode maps",
        "original lowering driver from the decoded loop through its scaffold worker return",
    ])


class VectorizerNativeCountProbe(VectorizerSymbolicCountProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        slot, callee = RECIPE_METHOD
        map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
        self.put(slot, "Q", callee)
        self.load = "VMOVSSrm"
        self.continue_materialization = False

    def prepare_plan_loop(self, operand, condition, taken_exit, size, step, shape, *, entry_rows=(), exit_rows=()):
        assert size == 2 and step == 1 and condition == (4 if taken_exit else 5)
        edges = ((1,), (3, 2) if taken_exit else (2, 3), (1,), ())
        incoming = ((), (0, 2), (1,), (1,))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(edges, incoming, ((),) * 4)
        constants, _ = self.seed_constants(module, context, compiler_state, (1, 4, 16, condition))
        rax = (REGISTER, self.register_ids["RAX"])
        branch_label, = self.get(blocks[edges[1][0]] + 0x70, "Q")
        header_label, = self.get(blocks[1] + 0x70, "Q")
        body = (
            (self.row("XOR64rr", 0x100, "RAX", "RAX", "RAX"), *entry_rows),
            (*self.uses_of_counter("load_index"), self.row("CMP64rr", 0x204, "RAX", self.bound),
             Row("JCC_1", 0x208, ((SYMBOL, self.symbolic_reference(branch_label, 0)), (IMMEDIATE, condition)))),
            (Row("ADD64ri8", 0x210, (rax, rax, (IMMEDIATE, 1))),
             Row("JMP_1", 0x214, ((SYMBOL, self.symbolic_reference(header_label, 0)),))),
            exit_rows,
        )
        for block, rows in zip(blocks, body, strict=True):
            self.write_block_code(block, rows, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, 1, 2)
        self.publish_functions(module, ((function, lifted),))
        backend = self.initialize_backend(module, compiler_state, context, lifted, constants[0])
        self.put(backend + 0x588, "Q", self.get(function + 0xB0, "Q")[0])
        return module, compiler_state, backend, loop, lifted

    def stop_at_materialization(self, uc, address, size, data):
        if not self.continue_materialization:
            return super().stop_at_materialization(uc, address, size, data)
        recipe = uc.reg_read(UC_X86_REG_RCX)
        count, cached = self.get(recipe + 0x20, "2Q")
        assert recipe == self.recipe and count == self.materialization[0]
        self.native_requests.append(cached)

    def check_native_count(self, register, taken_exit):
        self.bound = register
        self.seed_arithmetic_defaults()
        self.counts.clear()
        self.derived.clear()
        self.predicates.clear()
        self.differences = []
        self.machine.ctl_flush_tb()
        function, _, original, source = self.run_scaffold(
            "header_bound", 4 if taken_exit else 5, taken_exit, 2, 1,
            entry_rows=(self.row("MOV64rr", 0x108, register, "RDX"),),
        )
        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE
        assert self.counts == self.derived == [("register", register)] and self.predicates == [33]
        assert len(self.differences) == 1 and self.differences[0][0] == "recurrence"
        before = self.pointer_vector(function + 0x3E0)
        assert before[:4] == original and len(before) == 7 and len(self.new_labels) == 3
        value, setup = self.materialization
        assert self.get(value, "B") == (0x1D,) and setup == before[-1]
        trip, = self.get(value + 0x114, "I")
        emitter, = self.get(self.recipe, "Q")
        first, used = self.get(emitter + 0x28, "2Q")
        assert trip == first and used == 1 and self.get(self.recipe + 0xB8, "I") == (8,)
        count, bound = (REGISTER, trip), (REGISTER, self.register_ids[register])
        guard = (Row("MOV64rr", 0, (count, bound)), Row("ADD64ri32", 0, (count, count, (IMMEDIATE, 1))),
                 Row("CMP64ri32", 0, (count, (IMMEDIATE, 8))), Row("JCC_1", 0, ((SYMBOL, 5), (IMMEDIATE, 6))))
        assert self.describe_graph(before, ())[0] == (source[0][0], (*source[0][1], *guard), ((5, 0, 0), (6, 0, 0)), ())

        self.continue_materialization = True
        self.native_requests = []
        self.machine.ctl_flush_tb()
        self.machine.emu_start(MATERIALIZE, SCAFFOLD_RETURN, count=1_000_000)
        self.continue_materialization = False
        assert self.machine.reg_read(UC_X86_REG_RIP) == SCAFFOLD_RETURN and not self.locked
        cached, = self.get(self.recipe + 0x28, "Q")
        assert cached and self.native_requests == [0, cached] and self.get(cached + 0x114, "I") == (trip + 12,)
        blocks = self.pointer_vector(function + 0x3E0)
        assert blocks[:-1] == before and len(blocks) == 8 and self.pointer_vector(function + 0x410) == blocks
        graph = self.describe_graph(blocks, ())
        rounded, scaled, index, induction = ((REGISTER, trip + offset) for offset in (12, 16, 20, 24))
        rax = (REGISTER, self.register_ids["RAX"])
        setup_code = (*self.rounding_rows(trip, 8, trip + 4),
                      Row("IMUL64rri32", 0, (scaled, rounded, (IMMEDIATE, 1))),
                      Row("MOV32ri", 0, (index, (IMMEDIATE, 0))), Row("MOV64rr", 0, (induction, rax)))
        assert graph[6][1:3] == (setup_code, ((7, 0, 0),))
        assert graph[4][1:3] == ((Row("MOV64rr", 0, (rax, scaled)), Row("CMP64rr", 0, (count, rounded)),
                                 Row("JCC_1", 0, ((SYMBOL, 3), (IMMEDIATE, 4)))), ((3, 1, 0), (5, source[0][0], 0)))
        load = source[1][1][0]
        _, base, scale, _, displacement, segment = load.operands
        packed = Row("VMOVDQUYrm", 0, ((REGISTER, self.register_ids["YMM0"]), base, scale, induction, displacement, segment))
        expected_body = (packed, Row("ADD32ri", 0, (index, index, (IMMEDIATE, 8))),
                         Row("ADD64ri32", 0, (induction, induction, (IMMEDIATE, 8))),
                         Row("CMP32rr", 0, (index, rounded)), Row("JCC_1", 0, ((SYMBOL, 7), (IMMEDIATE, 4))))
        assert graph[7] == (source[0][0], expected_body, ((4, source[0][0], 0), (7, 0, 0)), (6, 7))
        return dict(bound_register=register, taken_exit=taken_exit, backedge_count=self.counts[0],
                    trip_count_register=trip, rounded_count_register=trip + 12, graph=graph)


def compare(probe):
    witnesses = [probe.check_native_count(register, taken_exit) for register, taken_exit in product(("R10", "R8"), (True, False))]
    return dict(cases=len(witnesses), native_trip_counts=len(witnesses), packed_indexed_loads=len(witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerNativeCountProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
