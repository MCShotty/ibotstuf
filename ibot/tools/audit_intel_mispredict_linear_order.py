"""Replay Intel's ordering and link construction for conditional-region linearization."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import build_nested_regions, linear_region_order
from .audit_intel_mispredict_legality import REGION, LegalityProbe
from .audit_intel_mispredict_region_entry import node
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


ORDER, STAGE, CONDITIONS, PREDICATE_VTABLE = 0x8624F0, 0x8623A0, 0x863080, 0x1D9EF50
PROLOGUE, EPILOGUE, EXTERNAL = REGION + 0x1200, REGION + 0x1300, 14
RANGES = {
    "linearization_stage": (STAGE, 0x8624E5),
    "topologically_order_region": (ORDER, 0x862926),
    "find_visited_predecessor": (0x291AB0, 0x291B2D),
    "insert_visited_node": (0x451340, 0x4513DC),
    "probe_visited_node_bucket": (0x4513E0, 0x45145D),
    "expand_visited_node_set": (0x451520, 0x45164E),
    "predicate_synthesis_boundary": (CONDITIONS, CONDITIONS + 5),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, 0x1D9F178 + 16, 8)) == (base + STAGE,)
    assert rip_target(instructions[0x8623EB], 1) == PREDICATE_VTABLE
    for site, mnemonic, operands in (
        (0x8623BD, "call", "0x8624f0"), (0x862438, "call", "0x863080"),
        (0x862456, "mov", "qword ptr [rax + 0x80], rdx"), (0x86245D, "mov", "qword ptr [rdx + 0x78], rax"),
        (0x8625EF, "call", "0x451340"), (0x862604, "cmp", "rdi, qword ptr [r13 + 0x30]"),
        (0x86264F, "mov", "r14, qword ptr [rdi + 0x68]"), (0x86265C, "cmp", "r14, qword ptr [r13 + 0x38]"),
        (0x8626BA, "call", "0x291ab0"), (0x86278A, "mov", "rsi, qword ptr [rdi + 0x70]"),
        (0x862797, "cmp", "rsi, qword ptr [r13 + 0x38]"), (0x8627F2, "call", "0x291ab0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded branch graph, postdominators and runtime allocation",
                                                "boundary nodes, region membership and predicate-stage return"])


class LinearizationProbe(LegalityProbe):
    def __init__(self, image):
        super().__init__(image)
        inherited = {"linearization_stage", "topologically_order_region", "predicate_synthesis_boundary"}
        map_ranges(self.machine, image, tuple(span for name, span in RANGES.items() if name not in inherited),
                   UC_PROT_READ | UC_PROT_EXEC)
        for name in ("linearization_stage", "topologically_order_region"):
            start, end = RANGES[name]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_write(CONDITIONS, b"\xc3")
        self.predicate_hook = self.machine.hook_add(UC_HOOK_CODE, self.supply_predicate_stage,
                                                    begin=CONDITIONS, end=CONDITIONS)

    def prepare_ordering(self, head, exit_block, members, external):
        self.machine.mem_write(REGION, bytes(0x80))
        self.put(REGION + 0x30, "4Q", node(head), node(exit_block), PROLOGUE, EPILOGUE)
        member_data = self.reserve(8 * len(members))
        self.put(member_data, f"{len(members)}Q", *(node(label) for label in members))
        self.put(REGION + 0x50, "QII", member_data, len(members), len(members))
        self.node_ids.update({PROLOGUE: -1, EPILOGUE: -2})
        for address in (PROLOGUE, EPILOGUE):
            self.machine.mem_write(address, bytes(0xC0))
            self.put(address + 0x10, "B", 1)
        if external:
            for label in members:
                address = node(label) + 0x88
                pointer, count = self.get(address, "QI")
                incoming = (*self.get(pointer, f"{count}Q"), node(EXTERNAL))
                rows = self.reserve(8 * len(incoming))
                self.put(rows, f"{len(incoming)}Q", *incoming)
                self.put(address, "QII", rows, len(incoming), len(incoming))

    def supply_predicate_stage(self, uc, address, size, data):
        context, region, _, _ = self.arguments()
        stage_region, vector = self.get(context, "2Q")
        assert region == stage_region == REGION
        head, = self.get(region + 0x30, "Q")
        predicate, = self.get(head + 0xA8, "Q")
        assert self.allocations[predicate] == 0x38
        assert self.get(predicate, "QB") == (PREDICATE_VTABLE, 2)
        assert self.get(predicate + 0x10, "B7xQII") == (1, predicate + 0x28, 0, 2)
        pointer, count, capacity = self.get(vector, "QII")
        assert count <= capacity
        self.order = tuple(self.node_ids[address] for address in self.get(pointer, f"{count}Q"))
        self.grew_order = pointer != vector + 0x10
        self.predicate = predicate
        uc.reg_write(UC_X86_REG_RAX, int(self.accepted))

    def linearize(self, head, exit_block, accepted):
        self.order, self.predicate, self.accepted = None, None, accepted
        initial = {address: self.get(address + 0x10, "B")[0] for address in self.node_ids}
        allocations = self.allocations.copy()
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=50_000)
        assert self.order is not None and self.predicate and result == int(accepted)
        assert self.allocations == {**allocations, self.predicate: 0x38}
        links = []
        for address, label in self.node_ids.items():
            previous, following = self.get(address + 0x78, "2Q")
            if following:
                assert self.get(following + 0x78, "Q") == (address,)
                links.append((label, self.node_ids[following]))
            if previous:
                assert self.get(previous + 0x80, "Q") == (address,)
            clear = accepted and label in (head, -1, *self.order, -2) and label != exit_block
            assert self.get(address + 0x10, "B") == (0 if clear else initial[address],)
        return self.order, tuple(sorted(links)), self.grew_order


def compare(image):
    probe = LinearizationProbe(image)
    shapes = (
        (((1, 1), ()), {0: 1}),
        (((1, 2), (2,), ()), {0: 2}),
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (3,), (1,), ()), {0: 3}),
        (((1, 2), (3,), (3,), (4,), ()), {0: 4}),
        (((1, 2), (6,), (3, 4), (5,), (5,), (6,), ()), {0: 6, 2: 5}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
        (((1, 2), (3, 4), (4, 5), (6,), (6,), (6,), ()), {0: 6, 1: 6, 2: 6}),
        (((1, 5), (2,), (3,), (4,), (10,), (6,), (7,), (8,), (9,), (10,), ()), {0: 10}),
        (((1, 3), (2,), (7,), (4, 5), (6,), (6,), (7,), ()), {0: 7, 3: 6}),
    )
    digest = hashlib.sha256()
    totals = dict(cases=0, ordered_nodes=0, forward_links=0, predicate_rejections=0, external_predecessor_cases=0,
                  expanded_order_vectors=0, native_predecessor_probes=0)
    predecessor_probes = []
    probe.machine.hook_add(UC_HOOK_CODE, lambda *_: predecessor_probes.append(1), begin=0x291AB0, end=0x291AB0)
    for (adjacency, postdom), reverse, accepted, external, reverse_members in product(shapes, *((False, True),) * 4):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        conditions = {label: (label + 3) % 16 for label in postdom}
        exit_block = postdom[0]
        expected = build_nested_regions(0, graph, postdom, conditions, frozenset())
        assert expected.admitted
        probe.prepare_nested(graph, postdom, conditions, frozenset())
        assert probe.nested() == expected
        members = (0, *dict(expected.members)[0], exit_block)
        if reverse_members:
            members = members[::-1]
        probe.prepare_ordering(0, exit_block, members, external)
        external_edges = tuple((EXTERNAL, 0, node_id) for node_id in members) if external else ()
        order = linear_region_order(0, exit_block, (*expected.links, *external_edges), members)
        chain = (0, -1, *order, -2, exit_block)
        links = tuple(sorted(zip(chain, chain[1:]))) if accepted else ()
        actual, actual_links, grew = probe.linearize(0, exit_block, accepted)
        assert (actual, actual_links) == (order, links), (graph, members, external, actual, order, actual_links, links)
        digest.update(json.dumps((actual, actual_links, grew)).encode())
        totals["cases"] += 1
        totals["ordered_nodes"] += len(actual)
        totals["forward_links"] += len(actual_links)
        totals["predicate_rejections"] += not accepted
        totals["external_predecessor_cases"] += external
        totals["expanded_order_vectors"] += grew
    totals["native_predecessor_probes"] = len(predecessor_probes)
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
