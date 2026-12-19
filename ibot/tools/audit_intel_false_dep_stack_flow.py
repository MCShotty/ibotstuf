"""Replay Intel's stack offset worklist over regions and resolved callees."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.false_dependencies import STACK_CONFLICT, STACK_UNREACHABLE, StackFlowPoint, solve_false_dependency_stack_flow
from .audit_intel_false_dep_admission import COOKIE, EMPTY_KEY, OPTIONS, VERIFY_COOKIE
from .audit_intel_false_dep_callee_admission import CALLEE, EXPRESSION, RECORDS
from .audit_intel_false_dep_instruction_index import RANGES as INDEX_RANGES
from .audit_intel_false_dep_lane_effects import LaneEffectsProbe
from .audit_intel_false_dep_stack_offsets import FUNCTION, REGION, STATE, TRACKER, StackOffsetProbe
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import LiveTransferProbe, MEMSET
from .audit_intel_mispredict_region_entry import RANGES as REGION_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


SOLVE = 0x36E360
LIMIT = OPTIONS["max_iterations"].value
ARENA = 0x55E0000
BLOCK_LIST, OWNED, INSTRUCTIONS_TO_CALLEES, CALLEE_LIST, RETURN_PAIRS, BLOCKS, CODE, OPERANDS = (
    ARENA + offset for offset in (0, 0x200, 0x400, 0x600, 0x800, 0x1000, 0x3000, 0x5000)
)
RANGES = {
    "initialize_stack_offset_maps": (0x36DEB0, SOLVE),
    "propagate_offsets": (SOLVE, 0x36EB25),
    "append_first_position": (0x3782E0, 0x3783A0),
    "append_predecessor_result": (0x3783A0, 0x378457),
    "collect_predecessor_results": (0x378460, 0x378770),
    "append_next_positions": (0x378770, 0x3788BD),
    "append_position": (0x34D620, 0x34D6C0),
    "grow_position_queue": (0x34D460, 0x34D5FB),
    "destroy_position_queue": (0x2A9F90, 0x2AA058),
    "find_outgoing_offset": (0x2B4BD0, 0x2B4C80),
    "owned_block": REGION_RANGES["find_seen_block"],
    **{name: INDEX_RANGES[name] for name in ("find_instruction_ordinal", "grow_instruction_map")},
}


class BlockSpec(NamedTuple):
    instructions: tuple[str, ...]
    successors: tuple[int, ...] = ()
    owned: bool = True


class CallSpec(NamedTuple):
    block: int
    instruction: int
    callee_blocks: tuple[int, ...]
    returns: tuple[tuple[int, int], ...]


def block_pointer(index):
    return BLOCKS + index * 0x100


def instruction_pointer(block, instruction):
    return CODE + block * 0x100 + instruction * 32


def predecessor_blocks(graph, index):
    return tuple(block for block, description in enumerate(graph) for successor in description.successors if successor == index)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x36E424], 1) == LIMIT
    for site, mnemonic, operands in (
        (0x36E398, "call", "0x36deb0"), (0x36E406, "call", "0x3782e0"), (0x36E42A, "jae", "0x36eb21"),
        (0x36E507, "call", "0x378460"), (0x36E5A3, "cmp", "r14, qword ptr [rcx]"),
        (0x36E7C8, "call", "0x36eb30"), (0x36E7D5, "je", "0x36eabb"), (0x36EAB6, "call", "0x378770"),
        (0x378801, "call", "0x36b4d0"), (0x378704, "call", "0x2b4bd0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, iteration_limit=LIMIT, synthetic_inputs=["decoded regions and CFG edges", "callee and return records",
                                                                       "memory allocation, byte fill and cookie services"])


class StackFlowProbe(StackOffsetProbe):
    max_fill = 0x400
    fill = LiveTransferProbe.fill
    verify_cookie = LaneEffectsProbe.verify_cookie

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0xB000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(LIMIT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(COOKIE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(COOKIE, "Q", 0x1B2CD3)
        for address, handler in ((MEMSET, self.fill), (VERIFY_COOKIE, self.verify_cookie)):
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=address, end=address)

    def seed_hash(self, header, table, size, entries):
        capacity = 32
        for row in range(capacity):
            self.put(table + size * row, "Q", EMPTY_KEY)
        for entry in entries:
            key = entry[0]
            slot = ((key ^ (key >> 5)) >> 4) & (capacity - 1)
            stride = 1
            while self.get(table + size * slot, "Q") != (EMPTY_KEY,):
                slot = (slot + stride) & (capacity - 1)
                stride += 1
            self.put(table + size * slot, f"{len(entry)}Q", *entry)
        self.put(header, "Q3I", table, len(entries), 0, capacity)

    def seed_call(self, link):
        self.set_callee("admitted" if link else "absent")
        if link is None:
            self.put(STATE + 0x50, "Q3I", 0, 0, 0, 0)
            return
        block, instruction = block_pointer(link.block), instruction_pointer(link.block, link.instruction)
        self.seed_hash(STATE + 0x50, INSTRUCTIONS_TO_CALLEES, 16, ((instruction, CALLEE),))
        self.put(CALLEE + 0x3E0, "Q2I", CALLEE_LIST, len(link.callee_blocks), len(link.callee_blocks))
        self.put(CALLEE_LIST, f"{len(link.callee_blocks)}Q", *(block_pointer(index) for index in link.callee_blocks))
        callee = RECORDS + 72 * (((CALLEE ^ (CALLEE >> 5)) >> 4) & 7)
        self.put(callee + 8, "2Q", block, instruction)
        self.put(callee + 0x18, "Q3I", RETURN_PAIRS, len(link.returns), 0, 8)
        for index in range(8):
            self.put(RETURN_PAIRS + 16 * index, "2Q", EMPTY_KEY, EMPTY_KEY)
        for index, (b, i) in enumerate(link.returns):
            self.put(RETURN_PAIRS + 16 * index, "2Q", block_pointer(b), instruction_pointer(b, i))

    def prepare_graph(self, graph, rows, link, limit):
        self.heap_cursor, self.allocations = HEAP, {}
        self.locked, self.lookups = False, 0
        self.machine.mem_write(TRACKER, bytes(0x50))
        self.put(TRACKER + 8, "Q", STATE)
        self.put(LIMIT, "I", limit)
        self.seed_call(link)
        self.write_graph(graph, rows, link)

    def write_graph(self, graph, rows, link):
        callee_blocks = frozenset(link.callee_blocks) if link else frozenset()
        self.seed_hash(STATE + 8, OWNED, 8, tuple((block_pointer(index),) for index, item in enumerate(graph) if item.owned))
        order = tuple(block_pointer(index) for index in range(len(graph)) if index not in callee_blocks)
        self.put(REGION + 0x20, "2Q", BLOCK_LIST, BLOCK_LIST + 8 * len(order))
        self.put(BLOCK_LIST, f"{len(order)}Q", *order)
        for index, item in enumerate(graph):
            block = block_pointer(index)
            begin = instruction_pointer(index, 0)
            self.put(block, "2Q", begin, begin + 32 * len(item.instructions))
            incoming, outgoing = predecessor_blocks(graph, index), item.successors
            self.put(block + 0x18, "Q2I", block + 0x1000, len(incoming), len(incoming))
            self.put(block + 0x28, "Q2I", block + 0x1080, len(outgoing), len(outgoing))
            self.put(block + 0x1000, f"{len(incoming)}Q", *(block_pointer(p) for p in incoming))
            self.put(block + 0x1080, f"{len(outgoing)}Q", *(block_pointer(s) for s in outgoing))
            self.put(block + 0x68, "Q", CALLEE if index in callee_blocks else FUNCTION)
            for ordinal, name in enumerate(item.instructions):
                opcode, operands = rows[name]
                self.put_instruction(instruction_pointer(index, ordinal), OPERANDS + index * 0x600 + ordinal * 0xA0,
                                     self.opcodes[opcode], 0, 0, operands)

    def solve(self, graph, rows, link, limit):
        self.prepare_graph(graph, rows, link, limit)
        self.call(SOLVE, ((UC_X86_REG_RCX, TRACKER),), count=400_000)
        iterations, complete = self.get(TRACKER, "IB")
        assert complete in (0, 1) and not self.locked
        before, after = (self.read_offsets(TRACKER + offset) for offset in (0x18, 0x30))
        assert before.keys() == after.keys() and len(self.allocations) == 2
        return bool(complete), iterations, {key: (before[key], after[key]) for key in before}

    def read_offsets(self, header):
        storage, count, deleted, capacity = self.get(header, "Q3I")
        assert self.allocations[storage] == 16 * capacity and deleted == 0
        rows = (self.get(storage + 16 * index, "Qi") for index in range(capacity))
        result = {key: value for key, value in rows if key != EMPTY_KEY}
        assert len(result) == count
        return result


def make_points(graph, adjustments, link):
    points = {}
    callsite = (link.block, link.instruction) if link else None
    returns = link.returns if link else ()

    def next_positions(block, index):
        if index + 1 < len(graph[block].instructions):
            return ((block, index + 1),)
        return tuple((target, 0) for target in graph[block].successors if graph[target].owned)

    for block, item in enumerate(graph):
        if not item.owned:
            continue
        for index, name in enumerate(item.instructions):
            position = block, index
            sources = ((block, index - 1),) if index else tuple(
                (pred, len(graph[pred].instructions) - 1) for pred in predecessor_blocks(graph, block) if graph[pred].owned
            )
            sources = tuple(source for entry in sources for source in (returns if entry == callsite else (entry,)))
            if link and position == (link.callee_blocks[0], 0):
                sources += (callsite,)
            successors = next_positions(block, index)
            if position == callsite:
                successors = ((link.callee_blocks[0], 0),)
            if position in returns:
                successors = next_positions(*callsite)
            points[instruction_pointer(*position)] = StackFlowPoint(tuple(instruction_pointer(*source) for source in sources),
                                                                   tuple(instruction_pointer(*target) for target in successors),
                                                                   adjustments[name])
    return points


def compare(image):
    probe = StackFlowProbe(image)
    names, _, _ = decode_aliases(image)
    rsp, rax = ((REGISTER, names.index(name)) for name in ("RSP", "RAX"))
    rows = {
        "nop": ("NOOP", ()), "sub": ("SUB64ri8", (rsp, rsp, (IMMEDIATE, 8))),
        "add": ("ADD64ri8", (rsp, rsp, (IMMEDIATE, 8))), "push": ("PUSH64r", (rax,)),
        "clobber": ("MOV64rr", (rsp, rax)), "ret": ("RET64", ()), "call": ("CALL64pcrel32", ((SYMBOL, EXPRESSION),)),
    }
    adjustments = dict(nop=0, sub=-8, add=8, push=-8, clobber=None, ret=8, call=-8)
    simple = (
        (BlockSpec(("nop", "sub", "add", "nop")),),
        (BlockSpec(("nop",), (1, 2)), BlockSpec(("sub",), (3,)), BlockSpec(("sub",), (3,)), BlockSpec(("nop",))),
        (BlockSpec(("nop",), (1, 2)), BlockSpec(("sub",), (3,)), BlockSpec(("add",), (3,)), BlockSpec(("nop",))),
        (BlockSpec(("nop",), (1,)), BlockSpec(("sub",), (0, 2)), BlockSpec(("nop",))),
        (BlockSpec(("nop",), (1,)), BlockSpec(("sub", "add"), (0, 2)), BlockSpec(("nop",))),
        (BlockSpec(("nop",), (1, 1, 2)), BlockSpec(("clobber",), (2,)), BlockSpec(("nop",)), BlockSpec(("nop",), (2,))),
        (BlockSpec(("nop",), (1, 2)), BlockSpec(("clobber",), (2,), False), BlockSpec(("nop",))),
        (BlockSpec(("nop",), tuple(range(1, 11))), *(BlockSpec(("push", "add"), (11,)) for _ in range(10)), BlockSpec(("nop",))),
    )
    with_callee = (
        ((BlockSpec(("push", "call", "add", "nop")), BlockSpec(("sub", "add", "ret"))), CallSpec(0, 1, (1,), ((1, 2),))),
        ((BlockSpec(("call",), (1,)), BlockSpec(("nop",)), BlockSpec(("push", "add", "ret"))), CallSpec(0, 0, (2,), ((2, 2),))),
        ((BlockSpec(("call", "nop")), BlockSpec(("nop",), (2, 3)), BlockSpec(("ret",)), BlockSpec(("push", "ret"))),
         CallSpec(0, 0, (1, 2, 3), ((2, 0), (3, 1)))),
        ((BlockSpec(("call", "nop")), BlockSpec(("nop",), (1,))), CallSpec(0, 0, (1,), ())),
    )
    graphs = (*((graph, None) for graph in simple), *with_callee)
    totals = dict(cases=0, completed=0, capped=0, callee_graphs=0, instructions=0, conflict_values=0, unreachable_values=0)
    digest = hashlib.sha256()
    for (number, (graph, link)), limit in product(enumerate(graphs), (0, 1, 4, 15, 65_536)):
        points = make_points(graph, adjustments, link)
        expected = solve_false_dependency_stack_flow(points, instruction_pointer(0, 0), limit)
        actual = probe.solve(graph, rows, link, limit)
        assert actual == expected, (number, limit, actual, expected)
        complete, iterations, state = actual
        totals["cases"] += 1
        totals["completed"] += complete
        totals["capped"] += not complete
        totals["callee_graphs"] += link is not None
        totals["instructions"] += len(state)
        totals["conflict_values"] += sum(value == STACK_CONFLICT for pair in state.values() for value in pair)
        totals["unreachable_values"] += sum(value == STACK_UNREACHABLE for pair in state.values() for value in pair)
        digest.update(json.dumps((number, limit, complete, iterations, sorted(state.items()))).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
