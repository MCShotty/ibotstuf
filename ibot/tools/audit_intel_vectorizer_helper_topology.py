"""Compare the original vectorizer's count decision on multi-block generated helpers."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_helper_registration import RegistrationProbe
from .audit_intel_vectorizer_loop_filter import GATES, SURVIVORS
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_x86_shortening import MASK64, RETURN


FLAG_USERS, COUNT_RETURN, COUNT_ACCEPTED = 0x834670, 0x34685F, 0x34686C
BACKEDGES = ("add", (("integer", 64, MASK64), ("extend", 64, ("register", 404))))
# Each shape retains the same sixteen literal loads in its source function.
SHAPES = {
    "linear_two": ((8, 8), ((1,), ()), (0, 1)),
    "linear_three": ((1, 5, 10), ((1,), (2,), ()), (0, 1, 2)),
    "diamond": ((4, 4, 4, 4), ((1, 2), (3,), (3,), ()), (0, 2, 1, 3)),
    "separate_returns": ((6, 5, 5), ((1, 2), (), ()), (0, 2, 1)),
}
RANGES = {
    "test_generated_helper_count": (0x34685A, 0x34687A),
    "require_one_terminal_flag_user": (0x834646, 0x834680),
    "read_that_user_as_a_branch": (0x8346F4, 0x834715),
}


class HelperTopologyProbe(RegistrationProbe):
    shapes = SHAPES

    def __init__(self, image):
        super().__init__(image)
        for site in (FLAG_USERS, COUNT_RETURN, COUNT_ACCEPTED):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_count, begin=site, end=site)

    def stop_empty(self, machine, address, size, data):
        if address == SURVIVORS:
            self.admitted = True

    def observe_count(self, machine, address, size, data):
        if not self.nested:
            return
        if address == COUNT_ACCEPTED:
            machine.emu_stop()
        elif address == COUNT_RETURN:
            self.check_results.append(machine.reg_read(x86.UC_X86_REG_AL))
        else:
            stack = machine.reg_read(x86.UC_X86_REG_RSP)
            head, count = self.get(stack + 0x30, "2Q")
            pending = [self.get(head + 8, "Q")[0]]
            users = []
            while pending:
                node = pending.pop()
                if node == head:
                    continue
                left, _, right, _, instruction = self.get(node, "QQQH6xQ")
                users.append(self.branches[instruction])
                pending.extend((left, right))
            assert len(users) == len(set(users)) == count
            self.flag_users.append(sorted(users))

    def prepare_source(self, shape, flags, condition, taken_exit):
        self.helper_load = self.load = "VMOVSSrm"
        self.function, caller = self.prepare_signature("exact", taken_exit)
        # Supply a defined incoming condition even for helpers that branch on the caller's flags.
        operations = self.read_block_code(caller[2])
        self.write_block_code(caller[2], (self.row("CMP64rr", 0x12C, "RCX", "RDX"), *operations), 0)
        leaf, = self.pointer_vector(self.helper + 0x3E0)
        loads = self.read_block_code(leaf)[:-1]
        widths, edges, order = self.shapes[shape]
        assert len(loads) == sum(widths) == 16 and {row.opcode for row in loads} == {"VMOVSSrm"}
        incoming = tuple(tuple(i for i, successors in enumerate(edges) if j in successors) for j in range(len(edges)))
        owner, blocks = self.prepare_graph(edges, incoming, tuple(range(len(edges))), ())
        self.put(self.helper + 0x3E0, "QII", *self.get(owner + 0x3E0, "QII"))
        layout = self.reserve(len(order) * 8)
        self.put(layout, f"{len(order)}Q", *(blocks[i] for i in order))
        self.put(self.helper + 0x410, "QII", layout, len(order), len(order))
        labels = [self.get(b + 0x70, "Q")[0] for b in blocks]
        put_profile_split_cache(self, self.helper + 0x2A8, labels, blocks)
        frequencies, pos = [9600] + [0] * (len(edges) - 1), 0
        for i, (block, width, successors) in enumerate(zip(blocks, widths, edges, strict=True)):
            position = order.index(i)
            fallthrough = order[position + 1] if position + 1 < len(order) else None
            self.put(block + 0x68, "Q", self.helper)
            self.put(block + 0xA0, "2I", i, position)
            # Locations are identifiers in decoded input; successors and layout carry the actual CFG.
            start = 0x220 + 0x90 * position
            code = [row._replace(location=start + 8 * j) for j, row in enumerate(loads[pos:pos + width])]
            pos += width
            if len(successors) == 2:
                assert successors[1] == fallthrough
                dest = (SYMBOL, self.symbolic_reference(labels[successors[0]], 0))
                if flags in ("branch", "branch_and_returns"):
                    code.append(self.row("CMP64rr", start + 0x74, "RCX", "RDX"))
                code.append(Row("JCC_1", start + 0x78, (dest, (IMMEDIATE, condition))))
            elif not successors:
                if flags in ("returns", "branch_and_returns"):
                    code.append(self.row("CMP64rr", start + 0x74, "RCX", "RCX"))
                code.append(Row("RET64", start + 0x78))
            elif successors[0] != fallthrough:
                dest = (SYMBOL, self.symbolic_reference(labels[successors[0]], 0))
                code.append(Row("JMP_1", start + 0x78, (dest,)))
            self.write_block_code(block, code, 0)
            self.put(block + 0x98, "Q", frequencies[i])
            weights = self.reserve(16 * max(1, len(successors)))
            self.put(block + 0x38, "QII", weights, len(successors), len(successors))
            for edge, target in enumerate(successors):
                share = frequencies[i] // len(successors)
                self.put(weights + edge * 16, "2Q", share, 0)
                frequencies[target] += share
        extent = len(edges) * 0x90
        self.put(self.helper + 0x58, "3Q", extent, 0x600, extent)
        self.source_caller, self.source_helper = self.source_graph(self.function), self.source_graph(self.helper)
        assert sum(row.opcode == "CALL64pcrel32" for _, rows, _ in self.source_caller for row in rows) == 3

    def read_counter(self):
        blocks = self.pointer_vector(self.clone + 0x3E0)
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        mapping = self.read_tree(self.get(lifted, "Q")[0])
        pools = [self.read_vector(mapping[b] + 0x10) for b in blocks]
        self.branches = {}
        instructions = {}
        for index, nodes in enumerate(pools):
            for node in nodes:
                decoded, = self.get(node + 0x38, "Q")
                if decoded:
                    opcode = self.opcode_name(self.get(decoded, "I")[0])
                    instructions[node] = opcode
                    if opcode == "JCC_1":
                        self.branches[node] = "loop_latch" if index == len(blocks) - 2 else "helper_branch"
        phis = [n for n in self.read_vector(lifted + 0xD0) if self.get(n + 0x110, "I") == (400,)]
        self.counter_phi, = (phi for phi in phis if phi in pools[1])
        zero, increment = (self.get(slot, "Q")[0] for slot in self.operand_slots(self.counter_phi))
        assert zero in pools[0] and instructions[zero] == "XOR32rr"
        assert increment in pools[-2] and instructions[increment] == "ADD32ri"
        slot = self.operand_slots(increment)[0]
        source, = self.get(slot, "Q")
        assert source in (zero, self.counter_phi) and slot in self.uses(source)
        assert self.read_tree(self.get(mapping[blocks[-2]] + 0x58, "Q")[0])[400] == self.counter_phi
        assert self.read_tree(self.get(mapping[blocks[-2]] + 0x68, "Q")[0])[400] == increment
        other_phis = [phi for phi in phis if phi != self.counter_phi]
        definitions = {zero: "entry_zero", self.counter_phi: "header_phi", increment: "increment"}
        unused_inputs = []
        for phi in other_phis:
            assert not any(phi in pool for pool in pools) and not self.uses(phi)
            unused_inputs.append([definitions[self.get(arg, "Q")[0]] for arg in self.operand_slots(phi)])
        return dict(clone_blocks=len(blocks), increment_reads="header_phi" if source == self.counter_phi else "entry_zero",
                    header_phi_uses=len(self.uses(self.counter_phi)), unused_counter_phi_inputs=unused_inputs)

    def run(self, shape, flags, condition, taken_exit):
        self.nested = self.supply_type = self.admitted = False
        self.clone = self.nested_loop = self.requests = self.fixture_relinks = 0
        self.lift_order, self.differences, self.visited, self.selected = [], [], [], []
        self.gates.clear()
        self.used_outputs.clear()
        self.publications, self.nested_results = [], []
        self.seed_arithmetic_defaults()
        self.prepare_source(shape, flags, condition, taken_exit)
        self.prepare_registration()
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, _, self.main = self.setup_native_module(
            self.context, self.stack_pointer, state=self.state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=8_000_000)
        pc = self.machine.reg_read(x86.UC_X86_REG_RIP)
        assert self.selected == [0x500]
        row = dict(shape=shape, flag_definitions=flags, helper_branch_condition=condition, caller_taken_exit=taken_exit,
                   gates=[gate for _, gate in self.gates], used_call_outputs=list(self.used_outputs),
                   clone_requests=self.requests, nested=None)
        if pc == RETURN:
            assert not self.admitted and self.requests == 0 and row["gates"] == list(GATES.values())[:3]
            row["outcome"] = "caller_declined"
        else:
            assert pc == NESTED_LOWER and self.admitted and self.requests == 1 and row["gates"] == list(GATES.values())
            assert self.lift_order == [self.helper, self.function, self.clone]
            row["nested"] = self.read_counter()
            self.nested = True
            self.check_results, self.flag_users, self.matches = [], [], []
            self.materializations, self.unknown_recurrences = [], []
            for observation in (self.counts, self.derived, self.predicates, self.recurrences, self.builder_calls):
                observation.clear()
            self.machine.ctl_flush_tb()
            self.machine.emu_start(NESTED_LOWER, NESTED_RETURN, count=6_000_000)
            pc = self.machine.reg_read(x86.UC_X86_REG_RIP)
            self.machine.hook_del(self.output_hook)
            accepted = pc == COUNT_ACCEPTED
            assert accepted or (pc == NESTED_RETURN and self.machine.reg_read(x86.UC_X86_REG_AL) == 0)
            assert self.check_results == [int(accepted)]
            assert self.counts == [BACKEDGES if accepted else None]
            assert self.derived == ([BACKEDGES] if accepted else [])
            assert not self.publications and self.get(self.body_slot, "Q") == (self.output_before,)
            row["outcome"] = "count_accepted" if accepted else "worker_declined"
            found = [self.get(node + 0x110, "I")[0] for node, _ in self.recurrences]
            row["nested"].update(flag_consumers=self.flag_users, normalized_predicates=list(self.predicates),
                                 counter_matches=list(self.matches), recurrence_registers=found,
                                 backedge_count=self.counts[0], native_count_accepted=accepted,
                                 body_writes_at_observation=len(self.publications))
        assert self.source_graph(self.function) == self.source_caller and self.source_graph(self.helper) == self.source_helper
        assert not self.locked and not self.fixture_relinks and not self.supply_type
        assert self.get(ADDOPS_INLINE_THRESHOLD, "I") == (500,)
        return row


def check_shape(row):
    flags, shape = row["flag_definitions"], row["shape"]
    if flags == "branch":
        assert row["outcome"] == "caller_declined" and row["used_call_outputs"] == []
        return
    assert row["used_call_outputs"] == [0, 0, 0]
    nested = row["nested"]
    assert nested["clone_blocks"] == len(SHAPES[shape][0]) + 3
    branched = shape in ("diamond", "separate_returns")
    recurring = shape == "separate_returns"
    assert nested["increment_reads"] == ("header_phi" if recurring else "entry_zero")
    assert nested["counter_matches"] == ([True] if recurring else [False, False])
    assert nested["recurrence_registers"] == ([400] if recurring else [])
    assert nested["header_phi_uses"] == int(branched) + int(recurring)
    assert [sorted(inputs) for inputs in nested["unused_counter_phi_inputs"]] == (
        [["entry_zero", "header_phi"]] if branched else [])
    shared_flags = branched and flags in ("incoming", "returns")
    assert nested["flag_consumers"] == [["helper_branch", "loop_latch"] if shared_flags else ["loop_latch"]]
    assert nested["normalized_predicates"] == ([] if shared_flags else [33])
    assert row["outcome"] == ("count_accepted" if recurring and not shared_flags else "worker_declined")


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operand in ((0x34685A, "call", "0x83de80"), (0x346866, "je", "0x346e97"),
                                    (FLAG_USERS, "cmp", "qword ptr [rsp + 0x38], 1"),
                                    (0x834676, "je", "0x8346ce"), (0x83470B, "mov", "rdx, qword ptr [rdx + 0x38]")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operand)
    probe = HelperTopologyProbe(image)
    initialize_terminal_trap(probe, image)
    cases = []
    for shape in SHAPES:
        variants = (("incoming", None),) if shape.startswith("linear") else product(
            ("incoming", "branch", "returns", "branch_and_returns"), (4, 5))
        for flags, condition in variants:
            for taken_exit in (False, True):
                row = probe.run(shape, flags, condition, taken_exit)
                check_shape(row)
                cases.append(row)
    totals = Counter(row["outcome"] for row in cases)
    assert totals == {"caller_declined": 8, "worker_declined": 24, "count_accepted": 4}
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
