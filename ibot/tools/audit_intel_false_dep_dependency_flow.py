"""Replay the original dependency worklist through register and stack definitions."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.false_dependencies import (
    DependencyDefinition, DependencyFlowPoint, DependencyState, solve_false_dependency_dataflow,
)
from .audit_intel_false_dep_admission import EMPTY_KEY, METHODS as ADMISSION_METHODS, RANGES as ADMISSION_RANGES
from .audit_intel_false_dep_callee_admission import ARENA as CALLEE_ARENA, CALLEE, RECORDS
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_predecessor_merge import INITIAL
from .audit_intel_false_dep_register_reads import CONTEXT
from .audit_intel_false_dep_resource_writes import ANALYSIS, REFERENCES, STACK_ANALYSIS
from .audit_intel_false_dep_stack_flow import (
    ARENA as GRAPH_ARENA, LIMIT, BlockSpec, CallSpec, RANGES as FLOW_RANGES, StackFlowProbe,
    block_pointer, instruction_pointer, make_points,
)
from .audit_intel_false_dep_stack_offsets import ARENA as STATE_ARENA, FUNCTION, REGION, STATE
from .audit_intel_false_dep_state_change import StateChangeProbe
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


SOLVE = 0x371680
RANGES = {
    "solve_reaching_dependency_definitions": (SOLVE, 0x37218A),
    "seed_instruction_states": (0x371080, 0x37167D),
    "find_instruction_state": (0x372190, 0x372240),
    "rehash_instruction_states": (0x372240, 0x372440),
    "grow_instruction_state_map": (0x372440, 0x372524),
    "find_instruction_state_bucket": (0x2B6000, 0x2B60C4),
    "insert_instruction_state": (0x379C60, 0x379DDF),
    "collect_predecessor_states": (0x378A50, 0x378EEB),
    "move_predecessor_states": (0x378950, 0x378A50),
    "destroy_predecessor_states": (0x3788C0, 0x378941),
    "allocate_predecessor_storage": (0x2812A0, 0x281388),
    **{name: ADMISSION_RANGES[name] for name in ("x86_return_classifier", "descriptor_return_test")},
    **{name: FLOW_RANGES[name] for name in ("owned_block", "append_first_position", "append_next_positions", "append_position",
                                           "grow_position_queue", "destroy_position_queue")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x371743], 1) == LIMIT
    for site, mnemonic, operands in (
        (0x3716BB, "call", "0x371080"), (0x371725, "call", "0x3782e0"), (0x371749, "jae", "0x372186"),
        (0x371826, "call", "0x378a50"), (0x371A50, "call", "0x372670"), (0x371B43, "call", "0x373480"),
        (0x372057, "call", "0x378770"), (0x372072, "call", "0x378770"), (0x372151, "call", "0x2a9f90"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["profiled decoded CFGs", "initial register and stack entries",
                                                 "admitted calls and stack references", "runtime allocation"])


class DependencyFlowProbe(StateChangeProbe):
    heap_size = 0x90000
    max_fill = 0x400
    write_graph = StackFlowProbe.write_graph
    seed_hash = StackFlowProbe.seed_hash
    seed_call = StackFlowProbe.seed_call

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slot, target in (ADMISSION_METHODS[1], ADMISSION_METHODS[3]):
            self.put(table + slot, "Q", target)
        for arena, length in ((GRAPH_ARENA, 0xB000), (STATE_ARENA, 0x2000), (CALLEE_ARENA, 0x8000)):
            self.machine.mem_map(arena, length, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STATE, "Q", REGION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CALLEE + 0xA0, "Q", CONTEXT)

    def set_callee(self, resolution):
        admitted = resolution == "admitted"
        for index in range(8):
            self.put(RECORDS + 72 * index, "Q", EMPTY_KEY)
        if admitted:
            index = ((CALLEE ^ (CALLEE >> 5)) >> 4) & 7
            self.put(RECORDS + 72 * index, "Q", CALLEE)
        self.put(STATE + 0x38, "Q3I", RECORDS, int(admitted), 0, 8)

    def solve(self, graph, rows, counts, base, link, limit):
        self.heap_cursor, self.allocations = HEAP, {}
        self.machine.mem_write(ANALYSIS, bytes(0x80))
        self.put(ANALYSIS + 8, "Q", STATE)
        self.put(ANALYSIS + 0x78, "Q", STACK_ANALYSIS)
        self.put(LIMIT, "I", limit)
        self.seed_state(ANALYSIS + 0x10, base)
        self.seed_call(link)
        self.write_graph(graph, rows, link)
        stores = []
        for i, (block, count) in enumerate(zip(graph, counts, strict=True)):
            self.put(block_pointer(i) + 0x98, "Q", count)
            stores.extend((instruction_pointer(i, j),) for j, name in enumerate(block.instructions) if name == "store")
        refs = self.seed_table(STACK_ANALYSIS + 0x18, 40, "Q", (EMPTY_KEY,), stores,
                               lambda key: (key[0] ^ (key[0] >> 5)) >> 4)
        for address in refs.values():
            self.put(address + 8, "IiI4xI4xQ", 1, -8, 8, 0, 51)
        self.call(SOLVE, ((UC_X86_REG_RCX, ANALYSIS),), count=1_500_000)
        iterations, complete = self.get(ANALYSIS, "IB")
        assert complete in (0, 1)
        before, after = (self.read_instruction_states(ANALYSIS + offset) for offset in (0x48, 0x60))
        assert before.keys() == after.keys() and self.state(ANALYSIS + 0x10) == base
        return bool(complete), iterations, {key: (before[key], after[key]) for key in before}

    def read_instruction_states(self, header):
        start, count, deleted, capacity = self.get(header, "Q3I")
        assert deleted == 0
        result = {}
        for index in range(capacity):
            address = start + 64 * index
            key, = self.get(address, "Q")
            if key != EMPTY_KEY:
                result[key] = self.state(address + 8)
        assert len(result) == count
        return result


def compare(image):
    probe = DependencyFlowProbe(image)
    names = probe.names
    rax, rdx, rsp, eax, x1, x2 = ((REGISTER, names.index(name)) for name in ("RAX", "RDX", "RSP", "EAX", "XMM1", "XMM2"))
    no_register = REGISTER, 0
    memory = (rsp, (IMMEDIATE, 1), no_register, (IMMEDIATE, -8), no_register)
    rows = {
        "nop": ("NOOP", ()), "rax": ("MOV64rr", (rax, rdx)), "rdx": ("MOV64rr", (rdx, rax)),
        "scalar": ("VCVTSI2SSrr", (x1, x2, eax)), "store": ("MOV64mr", (*memory, rax)),
        "call": ("CALL64pcrel32", ((SYMBOL, REFERENCES),)), "ret": ("RET64", ()),
        "vzero": ("VZEROUPPER", ()), "unknown": ("CALL64r", (rax,)),
    }
    tracked = frozenset((rax[1], rdx[1], names.index("ZMM1")))
    writes = {"rax": frozenset({rax[1]}), "rdx": frozenset({rdx[1]}), "scalar": frozenset({names.index("ZMM1")}),
              "unknown": tracked}
    base = DependencyState(0, dict.fromkeys(sorted(tracked), DependencyDefinition()), {-8: DependencyDefinition(), 0: DependencyDefinition()})
    graphs = (
        ((BlockSpec(("rax", "scalar", "vzero", "store", "nop")),), (40,), None),
        ((BlockSpec(("nop",), (1, 2)), BlockSpec(("rax",), (3,)), BlockSpec(("rdx",), (3,)), BlockSpec(("scalar", "nop"))),
         (40, 30, 10, 40), None),
        ((BlockSpec(("nop",), (1, 2)), BlockSpec(("rax", "store"), (3,)), BlockSpec(("rax", "store"), (3,)), BlockSpec(("nop",))),
         (40, 40, 0, 40), None),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("rax", "rdx"), (0, 2)), BlockSpec(("store",))), (40, 35, 5), None),
        ((BlockSpec(("nop",), (1, 2)), BlockSpec(("rax",), (2,), False), BlockSpec(("unknown",)), BlockSpec(("nop",))),
         (40, 100, 40, 0), None),
        ((BlockSpec(("rax", "call", "store")), BlockSpec(("rdx", "ret"))), (40, 40), CallSpec(0, 1, (1,), ((1, 1),))),
        ((BlockSpec(("call",), (1,)), BlockSpec(("nop",)), BlockSpec(("nop",), (3, 4)), BlockSpec(("rax", "ret")),
          BlockSpec(("scalar", "ret"))), (40, 40, 40, 25, 15), CallSpec(0, 0, (2, 3, 4), ((3, 1), (4, 1)))),
    )
    totals = dict(cases=0, completed=0, limited=0, instructions=0, state_comparisons=0, with_callees=0)
    digest = hashlib.sha256()
    for (number, (graph, counts, link)), limit in product(enumerate(graphs), (0, 1, 4, 16, 65_536)):
        edges = make_points(graph, dict.fromkeys(rows, 0), link)
        points = {}
        for block, item in enumerate(graph):
            for index, name in enumerate(item.instructions):
                address = instruction_pointer(block, index)
                if address in edges:
                    point = edges[address]
                    points[address] = DependencyFlowPoint(block_pointer(block), counts[block], index == len(item.instructions) - 1,
                                                          point.sources, point.successors, writes.get(name, frozenset()),
                                                          frozenset({-8}) if name == "store" else frozenset())
        expected = solve_false_dependency_dataflow(base, points, instruction_pointer(0, 0), initial_block=INITIAL, anchor=ANCHOR,
                                                    max_iterations=limit)
        actual = probe.solve(graph, rows, counts, base, link, limit)
        assert actual == expected, (number, limit, actual, expected)
        complete, iterations, states = actual
        totals["cases"] += 1
        totals["completed"] += complete
        totals["limited"] += not complete
        totals["instructions"] += len(states)
        totals["state_comparisons"] += len(states) * 2
        totals["with_callees"] += link is not None
        digest.update(json.dumps((number, limit, complete, iterations)).encode())
        for address, pair in sorted(states.items()):
            digest.update(json.dumps((address, [state.block for state in pair])).encode())
            for state in pair:
                for resources in (state.registers, state.stack):
                    for key, definition in sorted(resources.items()):
                        digest.update(json.dumps((key, definition.position, sorted(definition.hot), sorted(definition.cold))).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
