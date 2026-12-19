"""Compare terminal instruction identities from the portable use walker and Intel's compiler."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_uses import ValueUses, terminal_consumers
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee_outputs import RANGES as CALLEE_RANGES, AbstractOutputProbe, Definition, has_visible_consumer
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_helper_topology import FLAG_USERS, SHAPES, HelperTopologyProbe, check_shape


COLLECT = 0x82FF60
GATE_CALLS = {0x340E34: "call_result", 0x341181: "loop_value"}
RANGES = {
    "follow_forwarding_values": CALLEE_RANGES["follow_forwarding_values_to_uses"],
    "collect_terminal_users": CALLEE_RANGES["collect_attached_uses"],
    **{name: (site, site + 5) for site, name in GATE_CALLS.items()},
}


def pointer_set(probe, output):
    head, count = probe.get(output, "2Q")
    pending, keys = [probe.get(head + 8, "Q")[0]], set()
    while pending:
        node = pending.pop()
        if node != head:
            left, _, right, _, value = probe.get(node, "QQQH6xQ")
            keys.add(value)
            pending.extend((left, right))
    assert len(keys) == count
    return keys


class UseSetProbe(AbstractOutputProbe):
    def prepare_abstract(self, bodies, split):
        abstract, self.nodes = super().prepare_abstract(bodies, split)
        return abstract, self.nodes

    def run(self, graph, roots, split):
        self.heap_cursor, self.allocations = HEAP, {}
        rows = tuple(Definition(51, users=v.users, forwarding=v.forwarding, attached=v.attached,
                                ignored_use=v.ignored_use) for v in graph.values())
        layout = (tuple(graph),)
        owner = self.prepare_definitions(rows, layout, split)
        native_ids = {value: index for index, value in enumerate(self.nodes)}
        results = []
        for origin in roots:
            output, head = self.reserve(16), self.reserve(0x28)
            self.put(output, "2Q", head, 0)
            self.put(head, "3QH", head, head, head, 0x101)
            self.call(COLLECT, ((x86.UC_X86_REG_RCX, owner), (x86.UC_X86_REG_RDX, output),
                                (x86.UC_X86_REG_R8, self.nodes[origin])), count=500_000)
            native = {native_ids[value] for value in pointer_set(self, output)}
            assert terminal_consumers(origin, graph) == native
            assert bool(native) == has_visible_consumer(rows, rows[origin].users)
            results.append(sorted(native))
        return results


class LiftedUseGraph(dict):
    """Read use edges on demand from a live, lifted native compiler graph."""

    def __init__(self, probe):
        super().__init__()
        self.probe = probe

    def __missing__(self, node):
        p = self.probe
        assert p.get(node, "B") == (0x1D,)
        users = tuple(p.get(slot + 0x18, "Q")[0] for slot in sorted(p.uses(node)))
        row = ValueUses(users, bool(p.get(node + 0x60, "B")[0]), bool(p.get(node + 0x28, "Q")[0]),
                       bool(p.get(node + 0x188, "B")[0]))
        self[node] = row
        return row


class LiftedUseProbe(HelperTopologyProbe):
    def __init__(self, image):
        super().__init__(image)
        for site in GATE_CALLS:
            self.machine.hook_add(UC_HOOK_CODE, self.observe_gate, begin=site, end=site)
            self.machine.hook_add(UC_HOOK_CODE, self.observe_gate, begin=site + 5, end=site + 5)

    def observe_gate(self, machine, pc, size, data):
        if pc in GATE_CALLS:
            origin = machine.reg_read(x86.UC_X86_REG_R8)
            target = machine.reg_read(x86.UC_X86_REG_RDX)
            expected = terminal_consumers(origin, LiftedUseGraph(self))
            self.pending_gate = target, pointer_set(self, target) | expected
        else:
            target, expected = self.pending_gate
            assert pointer_set(self, target) == expected
            self.gate_results[GATE_CALLS[pc - 5]][len(expected)] += 1
            self.pending_gate = None

    def observe_count(self, machine, pc, size, data):
        super().observe_count(machine, pc, size, data)
        if pc == FLAG_USERS and self.nested:
            origin = machine.reg_read(x86.UC_X86_REG_RDI)
            decoded, = self.get(origin + 0x38, "Q")
            assert self.opcode_name(self.get(decoded, "I")[0]) == "CMP32rr"
            graph = LiftedUseGraph(self)
            portable = sorted(self.branches[node] for node in terminal_consumers(origin, graph))
            assert portable == self.flag_users[-1]
            self.observations.append(dict(terminal_branches=portable, definitions_visited=len(graph),
                                          forwarding_values=sum(value.forwarding for value in graph.values())))


def compare_components(probe):
    histograms = {"two_nodes": Counter(), "larger_graphs": Counter()}
    digests = {name: hashlib.sha256() for name in histograms}
    properties = tuple(product((False, True), repeat=3))

    def compare(name, graph, roots, split):
        for result in probe.run(graph, roots, split):
            histograms[name][len(result)] += 1
            digests[name].update(bytes([len(result), *result]))

    for edges, a, b in product(range(16), properties, properties):
        graph = {i: ValueUses(tuple(j for j in range(2) if edges & (1 << (2 * i + j))), *flags)
                 for i, flags in enumerate((a, b))}
        compare("two_nodes", graph, (0, 1), bool(edges & 1))
    rng = Random(516)
    for trial in range(512):
        count = rng.randrange(3, 13)
        graph = {}
        for i in range(count):
            users = tuple(rng.randrange(count) for _ in range(rng.randrange(1, 6)))
            graph[i] = ValueUses(users, *rng.choice(properties))
        compare("larger_graphs", graph, tuple(graph), bool(trial & 1))
    return {name: dict(comparisons=sum(counts.values()), by_terminal_count=dict(sorted(counts.items())),
                       ordered_results_sha256=digests[name].hexdigest()) for name, counts in histograms.items()}


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site in GATE_CALLS:
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(COLLECT))
    components = compare_components(UseSetProbe(image))
    probe = LiftedUseProbe(image)
    initialize_terminal_trap(probe, image)
    cases = []
    for shape in SHAPES:
        variants = (("incoming", None),) if shape.startswith("linear") else product(
            ("incoming", "branch", "returns", "branch_and_returns"), (4, 5))
        for flags, cond in variants:
            for taken in (False, True):
                probe.observations = []
                probe.gate_results = {gate: Counter() for gate in GATE_CALLS.values()}
                probe.pending_gate = None
                result = probe.run(shape, flags, cond, taken)
                check_shape(result)
                assert len(probe.observations) == result["clone_requests"] and probe.pending_gate is None
                gate_counts = {k: dict(sorted(v.items())) for k, v in probe.gate_results.items()}
                cases.append(dict(shape=shape, flag_definitions=flags, condition=cond, taken_exit=taken,
                                  outcome=result["outcome"], comparison=probe.observations, output_gate_comparisons=gate_counts))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, native_collector=COLLECT,
                components=components, native_helper_cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
