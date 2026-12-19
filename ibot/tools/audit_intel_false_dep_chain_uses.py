"""Replay the original collection of reads that depend on a prior region visit."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import (
    DependencyDefinition, DependencyState, DependencyUse, collect_false_dependency_uses, false_dependency_chain_use,
)
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_state_change import TOMBSTONE
from .audit_intel_false_dep_dependency_flow import DependencyFlowProbe
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_predecessor_merge import INITIAL
from .audit_intel_false_dep_resource_writes import ANALYSIS, STACK_ANALYSIS
from .audit_intel_false_dep_stack_flow import LIMIT, BlockSpec, block_pointer, instruction_pointer
from .audit_intel_false_dep_stack_offsets import STATE
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


WALK, COLLECT = 0x373CD0, 0x374250
CHAIN, WRITER, READER = 0x56A0000, 0x56A0040, 0x56A0050
RANGES = {
    "collect_region_crossing_reads": (COLLECT, 0x37480D),
    "test_cross_iteration_read": (WALK, 0x373E65),
    "walk_provenance_blocks": (0x373BE0, WALK),
    "record_resource_read": (0x373AA0, 0x373BE0),
    "find_resource_insertion_slot": (0x3790E0, 0x3792D0),
    "insert_resource": (0x378F90, 0x3790E0),
    "grow_resource_map": (0x3740C0, 0x3741B7),
    "move_resource_map": (0x373E70, 0x3740BE),
    "hash_resource": (0x36AE20, 0x36AEC3),
    "hash_eight_byte_resource_components": (0x2BF1D0, 0x2BF240),
    "initialize_read_set": (0x36B070, 0x36B139),
    "scan_owned_blocks": (0x36B460, 0x36B4C4),
    "contains_eligible_marker": (0x36B4D0, 0x36B54A),
    "find_stack_resource": (0x3792D0, 0x379380),
    "check_stack_cookie": (0x3BAB10, 0x3BAB2E),
}


def pointer_hash(values):
    return (values[0] ^ (values[0] >> 5)) >> 4


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (0x373BFB, 0x373CE9, 0x373DAD):
        assert rip_target(instructions[site], 1) == LIMIT
    assert rip_target(instructions[0x373D21], 1) == ANCHOR
    for site, mnemonic, operands in (
        (0x37429A, "call", "0x372190"), (0x3742C0, "call", "0x36b4d0"), (0x374333, "cmp", "qword ptr [rax + 0x98], 0"),
        (0x37438A, "call", "0x36c660"), (0x37439A, "call", "0x36c330"), (0x3745B2, "call", "0x373cd0"),
        (0x374699, "cmp", "dword ptr [r14 + 8], 0"), (0x374715, "call", "0x373cd0"),
        (0x373D59, "jg", "0x373e5e"), (0x373D88, "call", "0x373aa0"), (0x373E54, "call", "0x373be0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded profiled blocks", "incoming definitions and exit block markers",
                                                 "stack references", "runtime allocation and byte copy"])


class ChainUseProbe(DependencyFlowProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(CHAIN, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def initialize_chain(self, limit, iterations=0):
        self.machine.mem_write(CHAIN, bytes(0x38))
        self.put(CHAIN, "3QI", STATE, STACK_ANALYSIS, ANALYSIS, iterations)
        self.put(LIMIT, "I", limit)

    def seed_instructions(self, offset, states):
        capacity = max(8, 1 << (len(states) * 2).bit_length())
        entries = self.seed_table(ANALYSIS + offset, 64, "Q", (EMPTY_KEY,), ((key,) for key in states),
                                  pointer_hash, capacity=capacity)
        for (key,), row in entries.items():
            self.seed_state(row + 8, states[key])

    def seed_exits(self, markers, graph):
        terminals = {block_pointer(i): instruction_pointer(i, len(block.instructions) - 1) for i, block in enumerate(graph)}
        self.seed_instructions(0x60, {terminals[b]: DependencyState(marker, {}, {}) for b, marker in markers.items()})

    def seed_stack_references(self, refs):
        entries = self.seed_table(STACK_ANALYSIS + 0x18, 40, "Q", (EMPTY_KEY,), ((inst,) for inst in refs), pointer_hash)
        for (inst,), address in entries.items():
            offset, store = refs[inst]
            self.put(address + 8, "IiI4xI4xQ", int(store), offset, 8, 0, 51)

    def chain_results(self, result):
        iterations, = self.get(CHAIN + 0x18, "I")
        table, count, deleted, capacity = self.get(CHAIN + 0x20, "Q3I")
        chains = {}
        for index in range(capacity):
            row = table + 32 * index
            kind, resource = self.get(row, "Ii")
            if kind >= 2:
                continue
            chains[kind, resource] = self.read_position_set(row + 8)
        assert result in (0, 1) and len(chains) == count and deleted == 0
        return bool(result), iterations, chains

    def read_position_set(self, header):
        start, count, deleted, capacity = self.get(header, "Q3I")
        pairs = set()
        removed = 0
        for i in range(capacity):
            pair = self.get(start + 16 * i, "2Q")
            if pair == (TOMBSTONE, TOMBSTONE):
                removed += 1
            elif pair != (EMPTY_KEY, EMPTY_KEY):
                pairs.add(pair)
        assert len(pairs) == count and removed == deleted
        return pairs

    def owned_block_order(self):
        owned, _, _, capacity = self.get(STATE + 8, "Q3I")
        return tuple(block for index in range(capacity) if (block := self.get(owned + index * 8, "Q")[0]) != EMPTY_KEY)

    def walk(self, resource, writer, reader, marker):
        self.put(WRITER, "2Q", *writer)
        self.put(READER, "2Q", *reader)
        self.put(self.stack_pointer + 0x28, "Q", READER)
        kind, number = resource
        result = self.call(WALK, ((UC_X86_REG_RCX, CHAIN), (UC_X86_REG_RDX, kind | ((number & 0xFFFFFFFF) << 32)),
                                  (UC_X86_REG_R8, marker), (UC_X86_REG_R9, WRITER)), count=100_000)
        return self.chain_results(result & 0xFF)

    def collect(self, graph, rows, counts, incoming, markers, eligible, refs, limit):
        self.heap_cursor, self.allocations = HEAP, {}
        self.write_graph(graph, rows, None)
        for block, count in counts.items():
            self.put(block + 0x98, "Q", count)
        self.seed_instructions(0x48, incoming)
        self.seed_exits(markers, graph)
        self.seed_table(STATE + 0x20, 8, "Q", (EMPTY_KEY,), ((marker,) for marker in sorted(eligible)), pointer_hash)
        self.seed_stack_references(refs)
        self.initialize_chain(limit)
        result = self.call(COLLECT, ((UC_X86_REG_RCX, CHAIN),), count=600_000)
        return self.chain_results(result & 0xFF), self.owned_block_order()


def compare(image):
    probe = ChainUseProbe(image)
    digest = hashlib.sha256()
    totals = dict(walks=0, walk_limits=0, walks_recorded=0, duplicate_reads=0, collections=0,
                  completed_collections=0, collection_reads=0, collected_stack_reads=0)
    b0, b1, b2, b3, b4 = map(block_pointer, range(5))

    def position(block, instruction):
        return block_pointer(block), instruction_pointer(block, instruction)

    rows = {"nop": ("NOOP", ())}
    graph = tuple(BlockSpec(("nop", "nop", "nop")) for _ in range(5))
    probe.write_graph(graph, rows, None)
    route = {b0: b1, b1: b0, b2: b1, b3: b3}
    rax, rdx, rsp = (probe.names.index(name) for name in ("RAX", "RDX", "RSP"))
    for resource, writer, reader, marker, (initial, limit) in product(
        ((0, rax), (1, -8)), ((0, 0), (0, ANCHOR), position(1, 0), position(1, 1), position(1, 2), position(2, 0)),
        (position(0, 0), position(1, 1), position(4, 1)), (0, INITIAL, b0, b1, b2, b3, b4),
        ((0, 0), (0, 1), (0, 2), (0, 3), (0, 6), (2, 4)),
    ):
        probe.heap_cursor, probe.allocations = HEAP, {}
        probe.initialize_chain(limit, initial)
        probe.seed_exits(route, graph)
        complete, iterations, record = false_dependency_chain_use(writer, reader, marker, route, b0, INITIAL, ANCHOR, initial, limit)
        expected = complete, iterations, {resource: {reader}} if record else {}
        actual = probe.walk(resource, writer, reader, marker)
        assert actual == expected, (resource, writer, reader, marker, initial, limit, actual, expected)
        totals["walks"] += 1
        totals["walk_limits"] += not complete
        totals["walks_recorded"] += record
        digest.update(json.dumps((resource, writer, reader, marker, initial, limit, complete, iterations, record)).encode())
        if record and iterations < limit:
            done, visits, recorded = false_dependency_chain_use(writer, reader, marker, route, b0, INITIAL, ANCHOR, iterations, limit)
            assert probe.walk(resource, writer, reader, marker) == (done, visits, {resource: {reader}})
            assert not done or recorded
            totals["duplicate_reads"] += done
            digest.update(json.dumps((done, visits, recorded)).encode())

    memory = ((REGISTER, rsp), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, -8), (REGISTER, 0))
    rows.update({"rax": ("MOV64rr", ((REGISTER, rax), (REGISTER, rdx))),
                 "rdx": ("MOV64rr", ((REGISTER, rdx), (REGISTER, rax))),
                 "load": ("MOV64rm", ((REGISTER, rax), *memory)),
                 "store": ("MOV64mr", (*memory, (REGISTER, rax)))})
    graph = (BlockSpec(("rax", "load", "store")), BlockSpec(("rdx", "load", "nop")), BlockSpec(("rdx", "nop")),
             BlockSpec(("rax", "load"), owned=False), BlockSpec(("rax", "load")))
    registers = {rax: DependencyDefinition(position(2, 1)), rdx: DependencyDefinition(position(1, 2))}
    stack = {-8: DependencyDefinition(position(2, 1))}
    states = {}
    refs = {}
    uses = {}
    for i, block in enumerate(graph):
        block_address = block_pointer(i)
        uses[block_address] = []
        for j, name in enumerate(block.instructions):
            reader = position(i, j)
            if name in ("load", "store"):
                refs[reader[1]] = (-24 if i == 4 else -8, name == "store")
            reads = {"rax": (rdx,), "rdx": (rax,), "store": (rax,)}.get(name, ())
            use = DependencyUse(reader, reads, refs[reader[1]][0] if name == "load" else None)
            uses[block_address].append(use)
            marker = {b0: INITIAL, b1: b0, b2: b1, b3: b0, b4: b3}[block_address]
            states[reader[1]] = DependencyState(marker, registers, stack)
    for gate, cold_count, missing, limit in product(("admit", "missing", "disallowed"), (0, 20), (False, True), (0, 1, 3, 12, 65_536)):
        exits = {**route, b3: b0, b4: b2}
        if gate == "missing":
            del exits[b0]
        eligible = {b1} if gate != "disallowed" else {b2}
        counts = {b0: 50, b1: 35, b2: cold_count, b3: 70, b4: 15}
        incoming = {address: state for address, state in states.items() if not missing or address != position(1, 1)[1]}
        actual, order = probe.collect(graph, rows, counts, incoming, exits, eligible, refs, limit)
        assert set(order) == {b0, b1, b2, b4}
        expected = collect_false_dependency_uses((use for block in order for use in uses[block]), incoming, counts, exits, eligible,
                                                 entry_block=b0, initial_block=INITIAL, anchor=ANCHOR, max_iterations=limit)
        assert actual == expected, (gate, cold_count, missing, limit, actual, expected)
        complete, iterations, chains = actual
        totals["collections"] += 1
        totals["completed_collections"] += complete
        totals["collection_reads"] += sum(map(len, chains.values()))
        totals["collected_stack_reads"] += sum(len(items) for (kind, _), items in chains.items() if kind == 1)
        digest.update(json.dumps((gate, cold_count, missing, limit, complete, iterations,
                                  [(key, sorted(items)) for key, items in sorted(chains.items())])).encode())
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
