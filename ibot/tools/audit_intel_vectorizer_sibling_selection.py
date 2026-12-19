"""Follow two sequential self-loops through Intel's candidate collector, lowering and final code."""

import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vectorization import CandidateInstruction, select_loop_candidates
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_driver_lowering import VectorizerDriverLoweringProbe
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_loop_filter import EMPTY, FILTER, GATES, SURVIVORS
from .audit_intel_vectorizer_selected_outputs import PLACEMENTS, encode_placements
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import MASK64, RETURN


CASES = ("signature_first", "load_first", "live_last_load")
ROLES = {2: "signature", 4: "load"}
PACKED_BODY = ("VMOVDQUYrm", "ADD32ri", "ADD64ri32", "CMP32rr", "JCC_1")


class SiblingSelectionProbe(VectorizerDriverReturnProbe):
    roles = ROLES
    packed_body = PACKED_BODY

    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.record_candidates, begin=FILTER, end=FILTER)

    def store(self, register, width, displacement, location):
        row = self.encode(Address("R9", displacement=displacement), True, width, location, {})
        return row._replace(operands=(*row.operands[:-1], (REGISTER, self.register_ids[register])))

    def sibling_operations(self):
        load, = self.uses_of_counter("load_index")
        return (), (load._replace(location=0x1A0),)

    def live_sibling_store(self):
        return self.store("XMM0", 32, 16, 0x1C4)._replace(opcode="VMOVSSmr")

    def build(self, mode, signature_exit, load_exit):
        self.load = "VMOVSSrm"
        self.seed_arithmetic_defaults()
        edges = ((1,), (2,), (3, 2) if signature_exit else (2, 3), (4,), (5, 4) if load_exit else (4, 5), ())
        preds = ((), (0,), (1, 2), (2,), (3, 4), (4,))
        self.function, blocks, symbol = self.prepare_signature_graph(edges, preds)
        signature = self.signature_blocks(blocks, symbol, "exact", signature_exit, edges)
        counter = (REGISTER, self.register_ids["RAX"])
        setup, operations = self.sibling_operations()
        target, = self.get(blocks[edges[4][0]] + 0x70, "Q")
        body = (*operations, Row("ADD64ri8", 0x1A8, (counter, counter, (IMMEDIATE, 1))),
                self.row("CMP64rr", 0x1AC, "RAX", "R10"),
                Row("JCC_1", 0x1B0, ((SYMBOL, self.symbolic_reference(target, 0)), (IMMEDIATE, 4 if load_exit else 5))))
        bridge = (self.store("R11D", 32, 0, 0x180), self.row("XOR64rr", 0x188, "RAX", "RAX", "RAX"), *setup)
        exit_rows = [self.store("RAX", 64, 8, 0x1C0)]
        if mode == "live_last_load":
            exit_rows.append(self.live_sibling_store())
        rows = (*signature[:3], bridge, body, (*exit_rows, Row("RET64", 0x1C8)))
        self.write_profiled_blocks(self.function, blocks, rows, edges, set(self.roles))
        self.blocks, self.owned_order = blocks, tuple(range(len(blocks)))
        if mode == "load_first":
            # Only the owning collection and its IDs change. Keep the separate layout vector and its IDs.
            self.owned_order = (0, 1, 4, 3, 2, 5)
            owned, = self.get(self.function + 0x3E0, "Q")
            self.put(owned, "6Q", *(blocks[i] for i in self.owned_order))
            for ordinal, i in enumerate(self.owned_order):
                self.put(blocks[i] + 0xA0, "I", ordinal)
        assert self.pointer_vector(self.function + 0x410) == blocks
        assert tuple(self.get(b + 0xA4, "I")[0] for b in blocks) == tuple(range(6))
        candidates = tuple(tuple(CandidateInstruction(self.opcodes[r.opcode], r.opcode == "CALL64pcrel32",
                                                      self.helper if r.opcode == "CALL64pcrel32" else None)
                                 for r in code) for code in rows)
        self.predicted = select_loop_candidates(candidates, preds, self.owned_order, {self.helper}, {self.helper}).blocks
        return blocks

    def record_candidates(self, machine, pc, size, data):
        frame = machine.reg_read(x86.UC_X86_REG_RBP)
        self.candidates.append(tuple(self.blocks.index(b) for b in self.read_vector(frame - 0x70)))

    def stop_empty(self, machine, pc, size, data):
        self.filter_results.append(pc)
        if pc == SURVIVORS:
            start, = self.get(machine.reg_read(x86.UC_X86_REG_RBP) - 0x70, "Q")
            end = machine.reg_read(x86.UC_X86_REG_R12)
            assert end == start + 8 and self.get(start, "Q") == (self.blocks[4],)

    def record_gate(self, machine, pc, size, data):
        loop = machine.reg_read(x86.UC_X86_REG_RDX)
        member, = self.read_vector(loop + 0x20)
        self.checks[self.roles[self.blocks.index(member)]].append(GATES[pc])

    def record_lowering(self, machine, pc, size, data):
        loop = machine.reg_read(x86.UC_X86_REG_RDX)
        assert self.read_vector(loop + 0x20) == (self.blocks[4],)
        self.lowered_heads.append(4)
        self.lifted = self.read_tree(self.get(self.module, "Q")[0])[self.function]
        self.function_analysis, = self.get(self.function + 0xB0, "Q")
        self.caller_args, self.setup_backend = (self.state, loop, self.module), 0
        VectorizerDriverLoweringProbe.record_lowering(self, machine, pc, size, data)
        abstract = self.read_tree(self.get(self.lifted, "Q")[0])[self.blocks[4]]
        body = self.read_vector(abstract + 0x10)
        compare = self.read_block_code(self.blocks[4])[-2]
        assert compare.opcode == "CMP64rr"
        index = compare.operands[0][1]
        phi, = (v for v in self.read_vector(self.lifted + 0xD0)
                if v in body and self.get(v + 0x110, "I") == (index,))
        entry, add = (self.get(slot, "Q")[0] for slot in self.operand_slots(phi))
        assert add in body and self.get(self.operand_slots(add)[0], "Q") == (phi,)
        assert [self.opcode_name(self.get(self.get(v + 0x38, "Q")[0], "I")[0]) for v in (entry, add)] == [
            "XOR64rr", "ADD64ri8"]

    record_invalidation = VectorizerDriverLoweringProbe.record_invalidation

    def record_request(self, machine, pc, size, data):
        raise AssertionError("The only admitted loop contains no calls")

    def inspect(self, mode, signature_exit, load_exit):
        self.visited, self.selected, self.lift_order, self.filter_results = [], [], [], []
        self.candidates, self.lowered_heads, self.checks = [], [], defaultdict(list)
        self.results, self.invalidations, self.materializations, self.differences = [], [], [], []
        self.preheader_predecessors, self.stack_ops = [], []
        self.clone, self.nested, self.supply_type = 0, False, False
        self.counts.clear()
        self.builder_calls.clear()
        blocks = self.build(mode, signature_exit, load_exit)
        self.preheader = blocks[3]
        source_helper = self.calls(self.read_block_code(blocks[2]))
        original = self.describe_graph(blocks, (source_helper,))
        leaf, = self.pointer_vector(self.helper + 0x3E0)
        helper_rows = self.read_block_code(leaf)
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, result = self.create_pass_state(), self.reserve(8)
        self.put(result, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, compiler, self.main = self.setup_native_module(self.context, self.stack_pointer,
                                                                   state=self.state, output=result)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=12_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and not self.locked
        assert self.machine.reg_read(x86.UC_X86_REG_RSP) == self.stack_pointer + 8
        assert self.machine.reg_read(x86.UC_X86_REG_RAX) == result and self.get(result, "Q") == (0,)
        assert self.module not in self.allocations and compiler not in self.allocations
        assert self.selected == self.visited == [0x500] and self.lift_order == [self.helper, self.function]
        assert self.candidates == [self.predicted] and self.predicted == ((2,) if mode == "load_first" else (2, 4))
        assert self.get(self.state + 0x38, "Q") == (0,) and self.get(self.context + 0xB8, "Q") == (1,)
        assert self.read_block_code(leaf) == helper_rows and self.calls(self.read_block_code(blocks[2])) == source_helper
        assert self.checks["signature"] == list(GATES.values())[:3]
        layout = self.pointer_vector(self.function + 0x410)
        graph = self.describe_graph(layout, (source_helper,))
        packed = bool(self.lowered_heads)
        assert packed == (mode == "signature_first") and not self.builder_calls
        if packed:
            assert self.checks[self.roles[4]] == list(GATES.values())
            assert self.filter_results == [SURVIVORS] and self.lowered_heads == [4]
            assert self.results == self.invalidations == [1] and len(layout) == 12
            assert self.counts == [("add", (MASK64, ("register", "R10")))]
            assert self.materializations == [(self.register_ids["R10"], False), (self.register_ids["R10"], True)]
            assert layout[:6] == blocks and graph[:3] == original[:3]
            assert tuple(r.opcode for r in self.read_block_code(layout[-1])) == self.packed_body
        else:
            assert self.filter_results == [EMPTY] and self.results == self.invalidations == []
            assert self.checks.get(self.roles[4], []) == (list(GATES.values())[:3] if mode == "live_last_load" else [])
            assert layout == blocks and graph == original
        return dict(mode=mode, signature_taken_exit=signature_exit, load_taken_exit=load_exit,
                    owned_order=self.owned_order, input_layout=list(range(6)), automatically_selected=self.predicted,
                    gates=dict(self.checks), lowered_heads=self.lowered_heads, worker_results=self.results,
                    plan_invalidations=self.invalidations, emitted_blocks=len(layout), generated_helpers=0,
                    backedge_count=self.counts.copy(), packed_body=self.packed_body if packed else (),
                    packed_counter_input="RAX header phi" if packed else None, driver_returned=True)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe = SiblingSelectionProbe(image)
    initialize_terminal_trap(probe, image)
    writer, encoder = BranchFixupProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, originals, totals = [], {}, Counter()
    for signature_exit, load_exit, mode in product((False, True), (False, True), CASES):
        probe.build(mode, signature_exit, load_exit)
        source = encode_placements(probe, encoder, writer, decoder, load_exit, ("forward",))["forward"]
        if mode == "signature_first":
            originals[signature_exit, load_exit] = source
        elif mode == "load_first":
            assert source == originals[signature_exit, load_exit]
        row = probe.inspect(mode, signature_exit, load_exit)
        after = encode_placements(probe, encoder, writer, decoder, load_exit, PLACEMENTS)
        assert (source == after["forward"]) == (not row["lowered_heads"])
        assert source["helper"] == after["forward"]["helper"]
        row.update(source=source, returned=after["backward"], same_placement_identical=source == after["forward"])
        cases.append(row)
        totals.update(modules=1, automatically_selected_heads=len(row["automatically_selected"]),
                      packed_loops=len(row["lowered_heads"]), scalar_modules=int(not row["lowered_heads"]))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
