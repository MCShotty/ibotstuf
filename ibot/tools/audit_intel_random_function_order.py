"""Replay seeded Intel random function clustering, index assignment and emission."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RDI

from ibot.reference.function_order import (
    MAX_CLUSTER_SIZE, CallSample, FunctionNode, ProfiledFunction, assign_function_indices, function_emission_order,
    random_function_clusters,
)
from .audit_intel_cdsort_handoff import GraphFunctionOrderProbe
from .audit_intel_cluster_shuffle import DEFAULT_SEED, SEED
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_function_order_options import EVENT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


MODE = 6
RANDOM, RANKED, DRAW, MERGE = 0x866040, 0x8661C6, 0x866238, 0x866279
SEED_CRT, RAND_CRT, CRT_STATE, STATE = 0x170B588, 0x170B5A0, 0x1712F88, EVENT + 0x500
RANGES = {
    "default_random_seed": (0x231CEB, 0x231CF5),
    "dispatch_seed_and_random_function_worker": (0x382D4E, 0x382D6F),
    "handoff_function_clusters_to_assignment": (0x382732, 0x38274F),
    "build_and_randomly_merge_sampled_clusters": (RANDOM, 0x86648B),
    "seed_and_advance_crt_random_state": (SEED_CRT, 0x170B5C9),
}
SUPPORT = ((0x384AD0, 0x384BBC),)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x231CEB], 0) == rip_target(instructions[0x382D4E], 1) == SEED
    assert instructions[0x231CEB].operands[1].imm == DEFAULT_SEED
    assert instructions[0x866216].operands[1].imm == MAX_CLUSTER_SIZE
    for site, mnemonic, operands in (
        (0x382D54, "call", hex(SEED_CRT)), (0x382D65, "call", hex(RANDOM)),
        (0x866157, "cmp", "qword ptr [r8 + 8], 0"), (0x866233, "call", hex(RAND_CRT)),
        (0x866240, "div", "rcx"), (0x86629A, "call", "0x35fbc0"),
        (0x170B5A9, "imul", "ecx, dword ptr [rax + 0x28], 0x343fd"), (0x170B5B0, "add", "ecx, 0x269ec3"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    return dict(ranges=ranges, seed_default=DEFAULT_SEED, max_cluster_size=MAX_CLUSTER_SIZE,
                support_sha256={hex(first): hashlib.sha256(read_rva(image, first, last - first)).hexdigest()
                                for first, last in SUPPORT},
                components=["function-order-options.json", "hfsort-graph.json", "function-emission-order.json"],
                synthetic_inputs=["function sizes and sampled counts", "thread-local CRT state lookup", "runtime allocation"])


class NativeRandomFunctionOrder:
    crt_state_address = STATE

    def install_random_function_order(self, image):
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (CRT_STATE, CRT_STATE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        page = SEED & -0x1000
        if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(CRT_STATE, b"\xc3")
        for site, handler in ((CRT_STATE, self.crt_state), (RANKED, self.record_size_order),
                              (DRAW, self.record_draw), (MERGE, self.record_random_merge)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def crt_state(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.crt_state_address)

    def record_size_order(self, uc, address, size, data):
        vector = uc.reg_read(UC_X86_REG_R14)
        self.ranked = tuple(self.ordinals(row + 8)[0] for row in self.rows(vector, 0x40))

    def record_draw(self, uc, address, size, data):
        self.draws.append(uc.reg_read(UC_X86_REG_RAX) & 0x7FFF)

    def record_random_merge(self, uc, address, size, data):
        self.merges.append((uc.reg_read(UC_X86_REG_R15), uc.reg_read(UC_X86_REG_RDI), self.draws[-1]))

    def configure_random_order(self, seed):
        self.ranked, self.draws, self.merges = None, [], []
        self.put(SEED, "I", seed)
        self.put(self.crt_state_address + 0x28, "I", 0x12345678)


class RandomFunctionOrderProbe(NativeRandomFunctionOrder, GraphFunctionOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_random_function_order(image)

    def random_order(self, rows, keys, seed):
        self.configure_random_order(seed)
        records, placement, clusters = self.place_graph(rows, keys, MODE)
        assert self.ranked is not None and len(self.draws) == len(self.merges)
        assert self.get(SEED, "I") == (seed,)
        return records, placement, clusters, self.get(self.crt_state_address + 0x28, "I")[0]


def cases():
    yield (), ()
    yield (FunctionNode(5, 0), FunctionNode(0, 10)), ()
    limit = MAX_CLUSTER_SIZE
    yield (FunctionNode(1, 7), FunctionNode(limit - 1, 3), FunctionNode(limit, 2), FunctionNode(limit + 1, 7)), ()
    yield (FunctionNode(limit // 4, 35), FunctionNode(limit // 2, 50), FunctionNode(limit // 2, 8), FunctionNode(limit // 4, 450)), ()
    yield tuple(FunctionNode(15, index + 1) for index in range(41)), ()
    rng = Random(0x866040)
    for count in (6, 23, 34):
        nodes = tuple(FunctionNode(rng.randrange(1, 1 + limit // 2), rng.choice((0, 1, 8, 360, 1027))) for _ in range(count))
        calls = tuple(CallSample(i, (i + 1) % count, i * 4, 0) for i in range(count))
        yield nodes, calls


def compare(image):
    probe = RandomFunctionOrderProbe(image)
    rng = Random(0x382D4E)
    totals, examples = Counter(), []
    digest = hashlib.sha256()
    for (nodes, calls), seed, use_calls in product(cases(), (0, 1, DEFAULT_SEED, 84619, 0xFFFFFFFF), (False, True)):
        graph = probe.build(nodes, calls if use_calls else ())
        expected = random_function_clusters(graph, seed)
        addresses = [ORIGINAL_BASE + 0x2000 + 0x80 * index for index in range(len(nodes) + 4)]
        rng.shuffle(addresses)
        rows = tuple(ProfiledFunction(address, None, rng.choice((0, None, 92)), rng.choice((0.5, 1.0, 1.0))) for address in addresses)
        keys = tuple(addresses[:len(nodes)])
        records, placed, clusters, state = probe.random_order(rows, keys, seed)
        assert (probe.ranked, tuple(probe.merges), state, clusters) == expected
        assert placed == assign_function_indices(graph, expected.clusters, keys, rows)
        emitted = probe.emit(records, (), True)
        assert emitted == function_emission_order(placed.indices, ())
        totals.update(graphs=1, included_nodes=len(expected.initial_order), omitted_zero_counts=len(nodes) - len(expected.initial_order),
                      draws=len(probe.draws), emitted_records=len(emitted.emitted), output_clusters=len(clusters),
                      clusters_at_limit=sum(cluster.size == MAX_CLUSTER_SIZE for cluster in clusters))
        digest.update(repr((expected, placed, emitted)).encode("ascii"))
        if len(nodes) == 23 and not use_calls:
            examples.append(dict(seed=seed, initial_rank=probe.ranked, clusters=[c.functions for c in clusters]))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
