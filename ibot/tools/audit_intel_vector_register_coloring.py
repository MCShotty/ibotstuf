"""Replay physical register selection on linked Windows read loops with increasing register pressure."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_coloring import RegisterChoice, RegisterConstraints, choose_vector_register
from ibot.reference.vector_register_interference import VIRTUAL_BASE
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64
from .llvm19_mc import build_encoder


ALLOCATE, RETURN_TO_LOWERING = 0x850DB0, 0x345288
START_VALUE = 0x850FBD
NORMALIZED = {0x850FF9: (1, reg.UC_X86_REG_R13), 0x851229: (2, reg.UC_X86_REG_R12)}
COMMIT = {0x8511AE: 1, 0x8513EE: 2}
LIVE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "r14", "r15", "r12", "r13", "rbp")


def tree_nodes(probe, storage):
    head, count = probe.get(storage, "2Q")
    root, = probe.get(head + 8, "Q")
    nodes, pending = {}, [root]
    while pending:
        node = pending.pop()
        if node == head:
            continue
        left, _, right = probe.get(node, "3Q")
        key, = probe.get(node + 0x20, "Q")
        assert key not in nodes and len(nodes) < count
        nodes[key] = node
        pending.extend((left, right))
    assert len(nodes) == count
    return nodes


def vector_bounds(probe, storage, element_bytes):
    begin, end, limit = probe.get(storage, "3Q")
    assert begin <= end <= limit and (end - begin) % element_bytes == 0
    return range(begin, end, element_bytes)


def virtual_roles(probe):
    blocks = probe.pointer_vector(probe.function + 0x410)
    setup, packed = (probe.read_block_code(b) for b in blocks[-2:])

    def operand(rows, opcode, index):
        matches = [row.operands[index] for row in rows if row.opcode == opcode]
        (kind, register), = matches
        assert kind == 1
        return register

    roles = dict(divisor=operand(setup, "MOV64ri", 0), remainder=operand(setup, "SUB64rr", 2),
                 rounded=operand(setup, "SUB64rr", 0), resume_index=operand(setup, "IMUL64rri32", 0),
                 packed_count=operand(packed, "ADD32ri", 0), packed_index=operand(packed, "ADD64ri32", 0))
    broadcasts = [row.operands[0][1] for row in packed if row.opcode == "VBROADCASTSSYrm"]
    roles.update((f"broadcast_{i}", r) for i, r in enumerate(broadcasts))
    virtuals = {r for row in (*setup, *packed) for kind, r in row.operands if kind == 1 and r >= VIRTUAL_BASE}
    arithmetic = sorted(virtuals.difference(roles.values()))
    roles.update((f"arithmetic_{i}", r) for i, r in enumerate(arithmetic))
    return roles


class RegisterColoringProbe(CompiledSiblings):
    def __init__(self, vendor):
        super().__init__(vendor)
        self.choices, self.attempts = {}, {}
        self.initial_assignments = {}
        for site in (ALLOCATE, START_VALUE, *NORMALIZED, *COMMIT):
            self.machine.hook_add(UC_HOOK_CODE, self.inspect_allocator, begin=site, end=site)

    def inspect_allocator(self, machine, pc, size, data):
        r = machine.reg_read
        if pc == ALLOCATE:
            state, groups = r(reg.UC_X86_REG_RCX), r(reg.UC_X86_REG_RDX)
            assert self.get(r(reg.UC_X86_REG_RSP), "Q") == (RETURN_TO_LOWERING,)
            self.state_nodes = tree_nodes(self, state + 0x10)
            self.virtual_bindings = virtual_roles(self)
            self.groups = [tuple(self.get(i, "Q")[0] for i in vector_bounds(self, start, 8))
                           for start in vector_bounds(self, groups, 24)]
            self.constraints = {}
            for v in (v for group in self.groups for v in group):
                node = self.state_nodes[v]
                first, second, neighbors = (frozenset(tree_nodes(self, node + offset)) for offset in (0x70, 0x50, 0x60))
                self.constraints[v] = RegisterConstraints(first, second, neighbors)
            self.initial_assignments = {v: p for v, n in self.state_nodes.items()
                                        if (p := self.get(n + 0x80, "Q")[0]) != MASK64}
            self.class_roots = {}
        elif pc == START_VALUE:
            self.virtual, = self.get(r(reg.UC_X86_REG_RBX) + 0x20, "Q")
            descriptor = r(reg.UC_X86_REG_R14)
            start, = self.get(descriptor, "Q")
            count, = self.get(descriptor + 0x14, "H")
            raw = self.get(start, f"{count}H")
            self.class_roots[self.virtual] = tuple(self.roots[idx] for idx in raw)
            assert self.virtual not in self.attempts
            self.attempts[self.virtual] = []
        elif pc in NORMALIZED:
            scan, pointer = NORMALIZED[pc]
            raw, = self.get(r(pointer), "H")
            actual = r(reg.UC_X86_REG_RAX) & 0xFFFF
            assert self.roots[raw] == actual
            self.attempts[self.virtual].append((scan, actual))
        else:
            assert self.state_nodes[self.virtual] == r(reg.UC_X86_REG_RAX)
            self.choices[self.virtual] = RegisterChoice(r(reg.UC_X86_REG_R15), COMMIT[pc])

    def verify(self):
        assigned = self.initial_assignments.copy()
        order = [v for group in self.groups for v in group]
        assert order == list(self.attempts) == list(self.choices)
        assert set(order) == set(self.virtual_bindings.values()) and set(order).isdisjoint(assigned)
        names = self.names
        records = []
        for v in order:
            candidates, constraint = self.class_roots[v], self.constraints[v]
            choice = choose_vector_register(candidates, constraint, assigned)
            assert choice == self.choices[v] and choice is not None
            assert self.get(self.state_nodes[v] + 0x80, "Q") == (choice.physical,)
            attempts = [(1, r) for r in candidates] if choice.search_pass == 2 else []
            attempts.extend((choice.search_pass, r) for r in candidates[:candidates.index(choice.physical) + 1])
            assert self.attempts[v] == attempts
            assigned[v] = choice.physical
            records.append(dict(virtual=v, physical=names[choice.physical], search_pass=choice.search_pass,
                                candidate_visits=len(attempts), first_exclusions=[names[i] for i in sorted(constraint.first_exclusions)],
                                second_exclusions=[names[i] for i in sorted(constraint.second_exclusions)],
                                neighbors=sorted(constraint.neighbors)))
        orders = []
        for group in self.groups:
            if group:
                order, = {self.class_roots[v] for v in group}
                orders.append([names[i] for i in order])
        report = dict(class_order=orders[0], choices=records,
                      roles={role: [v, names[assigned[v]]] for role, v in self.virtual_bindings.items()})
        if len(orders) > 1:
            report["class_orders"] = orders
        return report


def pressure_source(base, live):
    text = SOURCE.read_text()
    insertion = "    movq %rax, (%r15)"
    assert text.count(insertion) == 1
    tests = [f"    testq %{name}, %{name}" for name in live]
    text = text.replace(insertion, "\n".join((*tests, insertion)))
    return text if base == "rsi" else f"#define rsi {base}\n" + text


def audit(dll, work, tool, *, probe_class=RegisterColoringProbe):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    for base, pressure in [("rsi", n) for n in range(len(LIVE) + 1)] + [("r13", 0)]:
        directory = work / f"{base}-{pressure}"
        directory.mkdir()
        source = directory / "read.S"
        source.write_text(pressure_source(base, LIVE[:pressure]))
        raw, image, rvas, sizes = link(directory, source=source, modes=MODES)
        caller, helper = (decode_graph(tool, decoder, cs, image, rvas[name], sizes[name]) for name in ("count_reads", "twice"))
        probe = probe_class(vendor)
        initialize_terminal_trap(probe, vendor)
        probe.run_linked(caller, helper, rvas, "count_reads", until=RETURN_TO_LOWERING)
        case = probe.verify()
        cases.append(dict(base=base, registers_read_after_loop=LIVE[:pressure], source_pe_sha256=digest(raw), **case))
        records = case["choices"]
        totals.update(virtual_registers=len(records), candidate_visits=sum(r["candidate_visits"] for r in records),
                      first_pass=sum(r["search_pass"] == 1 for r in records),
                      second_pass=sum(r["search_pass"] == 2 for r in records))
    assert len({c["source_pe_sha256"] for c in cases}) == len(cases)
    assert totals["first_pass"] and totals["second_pass"]
    return dict(sha256=REFERENCE_SHA256, linked_pes=len(cases), totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
