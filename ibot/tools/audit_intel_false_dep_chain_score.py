"""Replay Intel's longest dependency cycle search and simulated edge cuts."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import DependencyDefinition, DependencyState, DependencyUse, score_false_dependency_chain
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_chain_uses import ChainUseProbe, pointer_hash
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_resource_writes import ANALYSIS, STACK_ANALYSIS
from .audit_intel_false_dep_stack_flow import LIMIT, BlockSpec, block_pointer, instruction_pointer
from .audit_intel_false_dep_stack_offsets import STATE
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


SCORE, INSERT_CUT = 0x3764C0, 0x374F40
EVAL, PATH, ROOT, MEMBERS, CUT, INSERT_RESULT = (0x56B0000 + offset for offset in (0, 0x200, 0x300, 0x310, 0x330, 0x350))
STACK = 0x56C0000
RANGES = {
    "visit_dependency_instruction": (SCORE, 0x37686E),
    "follow_uncut_dependency_edge": (0x3768E0, 0x376A95),
    "append_active_position": (0x36C090, 0x36C111),
    "copy_longest_path": (0x36C120, 0x36C200),
    "find_cut_edge": (0x3797E0, 0x379970),
    "insert_cut_edge": (INSERT_CUT, 0x37503A),
    "grow_cut_map": (0x374D30, 0x374EE0),
    "find_stack_access": (0x36EDB0, 0x36EE47),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37650A], 1) == ANCHOR
    assert rip_target(instructions[0x376520], 1) == LIMIT
    for site, mnemonic, operands in (
        (0x376551, "call", "0x372190"), (0x3765B3, "call", "0x36c660"), (0x3765C3, "call", "0x36c330"),
        (0x37670E, "call", "0x3768e0"), (0x376789, "call", "0x36edb0"), (0x376819, "call", "0x3768e0"),
        (0x376934, "call", "0x3797e0"), (0x37697E, "jbe", "0x376985"), (0x376980, "call", "0x36c120"),
        (0x3769C4, "call", "0x379a30"), (0x3769EA, "call", "0x379a30"), (0x376A37, "call", "0x3764c0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded profiled blocks", "incoming definitions", "candidate cycle members",
                                                 "simulated edge cuts", "runtime allocation and byte copy"])


class ChainScoreProbe(ChainUseProbe):
    stack_pointer = STACK + 0x1F008

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(EVAL, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(STACK, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STATE + 0x80, "QQ", STACK_ANALYSIS, ANALYSIS)

    def seed_cuts(self, header, cuts):
        self.put(header, "Q3I", 0, 0, 0, 0)
        for position, (kind, resource) in sorted(cuts):
            self.put(CUT, "2QIi", *position, kind, resource)
            result = self.call(INSERT_CUT, ((UC_X86_REG_RCX, header), (UC_X86_REG_RDX, INSERT_RESULT), (UC_X86_REG_R8, CUT)),
                               count=60_000)
            assert result == INSERT_RESULT and self.get(INSERT_RESULT + 0x10, "B") == (1,)

    def score(self, root, graph, rows, incoming, refs, members, cuts, limit, initial):
        self.heap_cursor, self.allocations = HEAP, {}
        self.machine.mem_write(EVAL, bytes(0xD0))
        self.machine.mem_write(PATH, bytes(0xA8))
        for item in (EVAL, PATH):
            self.put(item, "Q2I", item + 0x10, 0, 8)
        self.put(EVAL + 0xA8, "QI", STATE, initial)
        self.put(ROOT, "2Q", *root)
        self.put(LIMIT, "I", limit)
        self.write_graph(graph, rows, None)
        self.seed_instructions(0x48, incoming)
        self.seed_stack_references(refs)
        capacity = max(8, 1 << (len(members) * 2).bit_length())
        self.seed_table(MEMBERS, 16, "2Q", (EMPTY_KEY, EMPTY_KEY), sorted(members), lambda pair: pointer_hash(pair[1:]),
                        capacity=capacity)
        self.seed_cuts(EVAL + 0xB8, cuts)
        self.put(self.stack_pointer + 0x28, "Q", MEMBERS)
        result = self.call(SCORE, ((UC_X86_REG_RCX, EVAL), (UC_X86_REG_RDX, ROOT), (UC_X86_REG_R8, PATH), (UC_X86_REG_R9, ROOT)),
                           count=2_000_000) & 0xFF
        start, length, capacity = self.get(EVAL, "Q2I")
        path = tuple(self.get(start + 16 * i, "2Q") for i in range(length))
        assert result in (0, 1) and length <= capacity and self.get(PATH + 8, "I") == self.get(PATH + 0x98, "I") == (0,)
        return bool(result), self.get(EVAL + 0xB0, "I")[0], path


def chain_operations(probe):
    rax, rdx, rsp, eax, xmm1, xmm2, zmm2 = (probe.names.index(n) for n in ("RAX", "RDX", "RSP", "EAX", "XMM1", "XMM2", "ZMM2"))
    memory = ((REGISTER, rsp), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, -8), (REGISTER, 0))
    rows = {
        "nop": ("NOOP", ()), "ax": ("MOV64rr", ((REGISTER, rdx), (REGISTER, rax))),
        "dx": ("MOV64rr", ((REGISTER, rax), (REGISTER, rdx))),
        "both": ("VCVTSI2SSrr", ((REGISTER, xmm1), (REGISTER, xmm2), (REGISTER, eax))),
        "load": ("MOV64rm", ((REGISTER, rax), *memory)), "store": ("MOV64mr", (*memory, (REGISTER, rax))),
    }
    ordered = sorted((rax, zmm2), key=lambda reg: (37 * reg) & 63)
    reads = {"ax": (rax,), "dx": (rdx,), "both": tuple(ordered), "store": (rax,)}
    return rows, reads


def compare(image):
    probe = ChainScoreProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, completed=0, cycles=0, cut_cases=0, partial_results=0, long_paths=0, maximum_length=0)
    rows, reads = chain_operations(probe)
    rax, rdx, zmm2 = (probe.names.index(n) for n in ("RAX", "RDX", "ZMM2"))
    # Each edge names the resource read and the ordinal of its reaching definition.
    ax, dx, vec, slot = (0, rax), (0, rdx), (0, zmm2), (1, -8)
    fixtures = (
        (("nop",), ({},)),
        (("ax",), ({ax: 0},)),
        (("ax", "dx"), ({ax: 1}, {dx: 0})),
        (("both", "ax", "load", "dx", "store"), ({ax: 1, vec: 2}, {ax: 3}, {slot: 4}, {dx: 0}, {ax: 0, slot: 3})),
        (("both", "load", "ax", "ax", "ax", "ax"), ({ax: 1, vec: 2}, {slot: 0}, {ax: 3}, {ax: 4}, {ax: 5}, {ax: 0})),
        (("both", "ax", "ax", "ax", "ax"), ({ax: 1, vec: 2}, {ax: 3}, {ax: 0}, {ax: 1}, {ax: 0})),
        (("both", "ax", "ax"), ({ax: -1, vec: 1}, {ax: -2}, {ax: 0})),
        (("ax",) * 12, tuple({ax: (i + 1) % 12} for i in range(12))),
    )
    for index, (names, definitions) in enumerate(fixtures):
        graph = tuple(BlockSpec(names[i:i + 3]) for i in range(0, len(names), 3))
        positions = tuple((block_pointer(i // 3), instruction_pointer(i // 3, i % 3)) for i in range(len(names)))
        refs = {pos[1]: (-8, name == "store") for pos, name in zip(positions, names, strict=True) if name in ("load", "store")}
        uses = {pos[1]: DependencyUse(pos, reads.get(name, ()), -8 if name == "load" else None)
                for pos, name in zip(positions, names, strict=True)}
        states = {}
        for pos, edges in zip(positions, definitions, strict=True):
            register_state, stack_state = {}, {}
            for (kind, resource), target in edges.items():
                writer = positions[target] if target >= 0 else ((0, ANCHOR) if target == -1 else (0, 0))
                (stack_state if kind else register_state)[resource] = DependencyDefinition(writer)
            states[pos[1]] = DependencyState(0, register_state, stack_state)
        root = positions[0]
        explicit_cuts = (set(), {(root, ax)}, {(root, vec)}, {(root, dx), (positions[-1], ax)},
                         {(pos, resource) for pos, edges in zip(positions, definitions, strict=True) for resource in edges})
        for variant, (initial, limit), cuts in product(range(3), ((0, 0), (0, 1), (0, 3), (0, 9), (2, 6), (0, 65_536)), explicit_cuts):
            incoming = {pc: state for pc, state in states.items() if variant != 1 or pc != positions[-1][1]}
            members = set(positions if variant != 2 else positions[1:-1]) | {(0, 0), (0, ANCHOR)}
            expected = score_false_dependency_chain(root, uses, incoming, members, cuts, anchor=ANCHOR, max_iterations=limit, iterations=initial)
            actual = probe.score(root, graph, rows, incoming, refs, members, cuts, limit, initial)
            assert actual == expected, (index, variant, cuts, initial, limit, actual, expected)
            complete, iterations, path = actual
            totals["cases"] += 1
            totals["completed"] += complete
            totals["cycles"] += bool(path)
            totals["cut_cases"] += bool(cuts)
            totals["partial_results"] += not complete and bool(path)
            totals["long_paths"] += len(path) > 8
            totals["maximum_length"] = max(totals["maximum_length"], len(path))
            digest.update(json.dumps((index, variant, sorted(cuts), initial, limit, complete, iterations, path)).encode())
    for root in ((0, 0), (0, ANCHOR)):
        assert probe.score(root, (BlockSpec(("nop",)),), rows, {}, {}, set(), set(), 0, 0) == (True, 0, ())
    assert totals["partial_results"] and totals["long_paths"]
    return dict(**totals, zero_budget_initial_positions=2, result_sha256=digest.hexdigest())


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
