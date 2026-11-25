"""Run Intel's whole intraprocedural liveness solver on small x86 CFGs."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

from .audit_intel_icp_aggressive_index import ADD64rr, RAX, RCX, RDX
from .audit_intel_icp_index_vector import IMMEDIATE, LOCATION, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_jump_annotations import ALLOCATOR
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, RETURN
from .audit_intel_icp_live_state import RANGES as STATE_RANGES, STATE_TAG
from .audit_intel_icp_live_successors import LiveSuccessorProbe
from .audit_intel_icp_live_transfer import ANALYSIS, REGISTER_COUNT, WORD_COUNT
from .audit_intel_icp_live_worklist import RANGES as WORKLIST_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


SOLVER, BLOCK_MAP_CTOR = 0x35DAB0, 0x8231E0
ALIGNED_ALLOCATE, RECORD_OWNER = 0x281280, 0x305610
RANGES = {
    "solve_function_liveness": (SOLVER, 0x35E6B7),
    "initialize_block_map": (BLOCK_MAP_CTOR, 0x8232A7),
    "get_or_insert_block_state": (0x335350, 0x335643),
    "get_or_create_instruction_state": (0x3350E0, 0x33524E),
    "probe_instruction_position": STATE_RANGES["probe_position_buckets"],
    "get_or_insert_instruction_position": STATE_RANGES["get_or_insert_instruction_position"],
    "grow_instruction_positions": (0x35D6E0, 0x35D8D4),
    "grow_worklist": WORKLIST_RANGES["grow_worklist"],
    "destroy_worklist": (0x2A9F90, 0x2AA06C),
}
PAGES = (0x2A9000, 0x305000, 0x823000)
FIXTURES = 0x1420000
FUNCTION, LAYOUT, EDGES, PREDS, BLOCKS, INSTRUCTIONS, OPERANDS, QUERY, POSITION, SEARCH = (
    FIXTURES + offset for offset in (0, 0x500, 0x600, 0x800, 0xC00, 0x1400, 0x1900, 0x3A00, 0x3A40, 0x3A80)
)
EXIT_REGISTERS = frozenset(range(REGISTER_COUNT)) - {EFLAGS}
OPCODES = {
    "nop": (0xB04, (), (), ()),
    "mov": (0x9F1, ((REGISTER, RAX), (REGISTER, RDX)), (RAX,), (RDX,)),
    "add": (ADD64rr, ((REGISTER, RAX), (REGISTER, RAX), (REGISTER, RCX)), (RAX, EFLAGS), (RAX, RCX)),
    "jcc": (0x797, ((SYMBOL, 0), (IMMEDIATE, 4)), (), (EFLAGS,)),
    "jmp": (0x7A7, ((REGISTER, RDX),), (), (RDX,)),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x35DB49, "call", "0x35e6c0"), (0x35DBE9, "call", "0x3350e0"),
        (0x35DD05, "mov", "r12, qword ptr [rsi - 8]"),
        (0x35DF49, "mov", "r14, qword ptr [rcx + rdx*8]"),
        (0x35E2E0, "call", "0x35e8b0"), (0x35E66A, "jne", "0x35df20"),
        (0x35E675, "call", "0x2a9f90"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded CFGs", "register alias caches", "interned annotation ID",
                                                "allocation and annotation-owner bookkeeping"])


class SolverProbe(LiveSuccessorProbe):
    max_fill = 0x100

    def __init__(self, image):
        super().__init__(image)
        for page in PAGES:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(FIXTURES, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        for site, callback in ((ALIGNED_ALLOCATE, self.allocate_positions), (RECORD_OWNER, self.record_owner)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.note_block, begin=0x35DF4D, end=0x35DF4D)

    def allocate_positions(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == 8
        uc.reg_write(UC_X86_REG_RAX, self.reserve(uc.reg_read(UC_X86_REG_RCX)))

    def allocate_owner(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == ALLOCATOR
        assert (uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (0x50, 8)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(0x50))

    def record_owner(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == ALLOCATOR + 0x68
        owner, = self.get(uc.reg_read(UC_X86_REG_R8), "Q")
        assert self.allocations[owner] == 0x50
        self.owners.append(owner)

    def note_block(self, uc, address, size, data):
        self.visits.append((uc.reg_read(UC_X86_REG_R14) - BLOCKS) // 0x100)

    def prepare_graph(self, blocks, order):
        self.setup_analysis(False)
        self.machine.mem_write(FIXTURES, bytes(0x4000))
        self.machine.mem_write(ANALYSIS, bytes(0x90))
        self.put(ANALYSIS + 8, "IB", STATE_TAG, 1)
        self.put(ANALYSIS + 0x10, "QQH", BC, FUNCTION, 0)
        self.put(ANALYSIS + 0x88, "H", REGISTER_COUNT)
        assert self.invoke(BLOCK_MAP_CTOR, ANALYSIS + 0x28, 0) == ANALYSIS + 0x28
        self.put(FUNCTION + 0xA0, "Q", BC)
        self.put(FUNCTION + 0x3E0, "QII", LAYOUT, len(order), len(order))
        self.put(LAYOUT, f"{len(order)}Q", *(BLOCKS + i * 0x100 for i in order))

        incoming = [[] for _ in blocks]
        for index, (_, successors) in enumerate(blocks):
            for successor in successors:
                incoming[successor].append(index)
        instructions = []
        for index, (opcodes, successors) in enumerate(blocks):
            block = BLOCKS + index * 0x100
            first = INSTRUCTIONS + index * 0x80
            self.put(block, "QQ", first, first + 0x20 * len(opcodes))
            self.put(block + 0xC1, "B", 1)
            for offset, storage, edges in ((0x18, PREDS, incoming[index]), (0x28, EDGES, successors)):
                array = storage + index * 0x40
                self.put(block + offset, "QII", array, len(edges), len(edges))
                self.put(array, f"{len(edges)}Q", *(BLOCKS + 0x100 * edge for edge in edges))
            addresses = []
            for step, opcode in enumerate(opcodes):
                address = first + step * 0x20
                data = OPERANDS + index * 0x400 + step * 0x100
                code, operands, _, _ = OPCODES[opcode]
                self.prepare_instruction(address, data, code, operands)
                addresses.append(address)
            instructions.append(addresses)
        return instructions

    def read_state(self, kind, key):
        self.put(POSITION, "B7xQ", kind, key)
        self.put(QUERY, "3Q", 0, 0, 0)
        assert self.invoke(STATE_RANGES["read_live_out_state"][0], ANALYSIS, QUERY, POSITION) == QUERY
        assert self.get(QUERY + 0x10, "B") == (0,)
        return self.get(QUERY, "Q")[0]

    def solve(self, graph, order):
        decoded = self.prepare_graph(graph, order)
        self.owners, self.visits = [], []
        self.visitors, self.eh_checks = [], 0
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(UC_X86_REG_RCX, ANALYSIS)
        self.machine.emu_start(SOLVER, RETURN, count=350000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        assert self.visits[:len(order)] == list(reversed(order))
        assert len(self.owners) == sum(map(len, decoded))
        expected_block, expected_before = solve_reference(graph, self.def_aliases, self.use_aliases)
        for index, addresses in enumerate(decoded):
            block = BLOCKS + index * 0x100
            self.check_mask(self.read_state(0, block), expected_block[index])
            for step, address in enumerate(addresses):
                typed = self.instruction(address)
                assert typed[:3] == (self.opcode_name(OPCODES[graph[index][0][step]][0]), 0, LOCATION)
                assert typed[3][-2] == (MARKER, 0)
                kind, annotation = typed[3][-1]
                assert kind == IMMEDIATE and annotation >> 56 == STATE_TAG
                assert (annotation & 0x00FFFFFFFFFFFFFF) in self.owners
                self.check_mask(self.read_state(1, address), expected_before[index][step])
                self.put(SEARCH, "Q", address)
                position = self.invoke(STATE_RANGES["get_or_insert_instruction_position"][0], ANALYSIS + 0x68, SEARCH)
                expected = (1, addresses[step + 1]) if step + 1 < len(addresses) else (0, block)
                assert self.get(position, "B7xQ") == expected
        assert self.get(ANALYSIS + 0x70, "I") == (len(self.owners),)
        return self.visits.copy()


def solve_reference(graph, definitions, uses):
    outputs = [set() for _ in graph]
    before = [[set() for _ in opcodes] for opcodes, _ in graph]
    while True:
        previous = [set(instructions[0] if instructions else outputs[i]) for i, instructions in enumerate(before)]
        for i, (opcodes, successors) in enumerate(graph):
            live = set().union(*(previous[successor] for successor in successors)) if successors else set(EXIT_REGISTERS)
            outputs[i] = live
            for offset in reversed(range(len(opcodes))):
                _, _, defined, used = OPCODES[opcodes[offset]]
                killed = set().union(*(definitions[register] for register in defined))
                generated = set().union(*(uses[register] for register in used))
                live = live.difference(killed).union(generated)
                before[i][offset] = live
        if previous == [instructions[0] if instructions else outputs[i] for i, instructions in enumerate(before)]:
            return outputs, before


def compare(probe):
    graphs = {
        "empty_function": (),
        "one_empty_exit": (((), ()),),
        "single_block": ((("mov", "add"), ()),),
        "straight_line": ((("mov",), (1,)), ((), (2,)), (("add", "jcc"), ())),
        "diamond": ((("jcc",), (1, 2)), (("mov",), (3,)), ((), (3,)), (("add",), ())),
        "closed_cycle": ((("mov",), (1,)), (("add", "jcc"), (2,)), (("jmp",), (0,))),
        "empty_loop_body": ((("jcc",), (1, 2)), ((), (0,)), (("mov",), ())),
        "duplicate_edges": ((("nop",), (1, 1, 2)), (("jmp",), (0,)), ((), ())),
    }
    cases = {}
    for mode, expand in (("identity", False), ("wide_and_narrow", True)):
        probe.seed_aliases(expand)
        cases[mode] = {}
        for name, graph in graphs.items():
            order = tuple(range(len(graph)))
            layouts = tuple(dict.fromkeys((order, order[::-1], order[::2] + order[1::2])))
            results = [probe.solve(graph, layout) for layout in layouts]
            if name in ("closed_cycle", "empty_loop_body", "duplicate_edges"):
                assert all(len(visits) > len(graph) for visits in results)
            cases[mode][name] = results
    return dict(layout_cases=sum(len(visits) for mode in cases.values() for visits in mode.values()), visit_orders=cases)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(SolverProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
