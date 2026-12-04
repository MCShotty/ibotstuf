"""Compare Intel's block postdominators and a threshold-qualified zlib branch with two returns."""

import argparse
import gc
import hashlib
from itertools import permutations
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.control_flow import Block, Edge, EdgeKind
from ibot.reference.guarded_block_layout import JCC
from ibot.reference.loop_analysis import block_postdominators
from . import audit_intel_zlib_compilation as z
from .audit_intel_loop_analysis import write_block_graph
from .audit_intel_profiled_mispredict_branches import HAS_JOIN, MAKE_TREE, NO_JOIN, read_postdominators
from .audit_intel_zlib_alignment_retention import controlled_profiles
from .audit_intel_zlib_combined_regions import exercise_regions
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_intel_zlib_taken_region import placed_source_blocks
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import ModuleCompiler
from .decoded_region_observation import observe_regions
from .llvm19_mc import build_encoder


TREE_READY = 0x85C5C8
OWNER, HEAD, BRANCH, TAKEN, FALL = 0x127A0, 0x1286A, 0x128C3, 0x128E8, 0x128C5


def compare_graphs(image, module, raw):
    machine = ModuleCompiler(image, module, raw, z.BASES[0])
    examples = {}
    cases = {
        'one_return': ((1,), ()),
        'separate_returns': ((1, 2), (), ()),
        'closed_cycle': ((1,), (2,), (1,)),
        'shared_closed_cycle': ((1, 2), (3,), (3,), (1, 2)),
        'two_closed_cycles': ((1, 2), (3,), (4,), (1,), (2,)),
        'loop_or_return': ((1, 2), (1,), ()),
        'disconnected_cycle': ((1, 2), (1,), (), (4,), (3,)),
        'reachable_candidate_root': ((1, 2, 3), (1, 2), (2,), (4,), (3,)),
        'irreducible_closed_component': ((1, 2), (2, 3), (3, 4), (4,), (0, 1)),
    }
    for name, links in cases.items():
        digest = hashlib.sha256()
        count = 0
        variants = [links]
        reverse = tuple(tuple(reversed(edges)) for edges in links)
        if reverse != links:
            variants.append(reverse)
        base_parents = None
        for edges in variants:
            for order in permutations(range(len(links))):
                owner = machine.reserve(0x500)
                pointers = tuple(machine.reserve(0xd0) for _ in links)
                write_block_graph(machine, owner, pointers, edges, order)
                machine.call(MAKE_TREE, owner)
                actual = read_postdominators(machine, owner, {ptr: i for i, ptr in enumerate(pointers)})
                blocks = tuple(Block(i, successors=tuple(Edge(j, EdgeKind.JUMP) for j in edges[i])) for i in order)
                assert block_postdominators(blocks) == actual
                parents = [actual[i] for i in range(len(links))]
                if base_parents is None:
                    base_parents = parents
                digest.update(json.dumps([edges, order, parents]).encode())
                count += 1
        examples[name] = dict(edges=links, parents_in_source_order=base_parents, comparisons=count, sha256=digest.hexdigest())
    return examples


def observe_trees(machine, image):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    start, = (int(k) for k, v in sites.items() if v['name'] == 'IBTMispredictOpt')
    trees, by_pointer, decisions = {}, {}, []
    reports = dict(trees=trees, joins=decisions)
    capture = functions = None

    def trace(vm, pc, size, site):
        nonlocal capture, functions
        if site == start:
            capture = EarlyBlocks(machine, image)
            functions = decoded(capture.snapshot(), capture.preserve_nops)
            by_pointer.update((ptr, rva) for rva, ptr in capture.functions.items())
        elif site == TREE_READY:
            owner, = machine.get(vm.reg_read(x.UC_X86_REG_R13) + 0x60, 'Q')
            rva = by_pointer[owner]
            assert rva not in trees
            fn, _, _ = functions[rva]
            parents = read_postdominators(machine, owner, capture.labels[rva])
            assert parents == block_postdominators(fn.blocks)
            conditional = [b.label for b in fn.blocks if len(b.successors) == 2 and any(r.opcode in JCC for r in b.code[-2:])]
            edges = [(b.label, parents[b.label]) for b in fn.blocks]
            trees[rva] = dict(blocks=len(edges), virtual_parents=sum(v is None for _, v in edges),
                              conditionals=len(conditional), branches_without_join=sum(parents[k] is None for k in conditional),
                              parents_sha256=z.sha(json.dumps(edges).encode()))
        else:
            head = vm.reg_read(x.UC_X86_REG_RDI)
            parent = vm.reg_read(x.UC_X86_REG_RAX)
            assert (site == HAS_JOIN) == bool(parent)
            rva = by_pointer[machine.get(head + 0x68, 'Q')[0]]
            labels = capture.labels[rva]
            decisions.append(dict(function_rva=rva, block=labels[head], postdominator=labels[parent] if parent else None))

    machine.watch((start, TREE_READY, NO_JOIN, HAS_JOIN), trace)
    return reports


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    graphs = compare_graphs(image, module, raw)
    profile, wires = controlled_profiles(module, raw, (9_999, 10_000), branch=BRANCH, repetitions=4096, whole_module=True)
    assert profile['target_rva'] == TAKEN and profile['controlled_taken'] == 12_288
    assert sum(a != b for a, b in zip(*wires.values(), strict=True)) == 1
    heads = (HEAD, TAKEN, FALL)
    results, placements = {}, []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        for loaded in z.BASES:
            original = exercise_regions(raw, loaded, heads=heads)
            assert original['head_visits'] == {HEAD: 6, TAKEN: 3, FALL: 3}
            per_base = []
            for misses, wire in wires.items():
                offsets = {}

                def layout(blocks, positions):
                    offsets.update(placed_source_blocks(blocks, positions, OWNER, heads))

                def inspect(machine, built, ranges):
                    replay = exercise_regions(raw, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                              ranges=ranges, offsets=offsets, heads=heads)
                    assert replay == original
                    machine.reuse_heap_blocks = True
                    return dict(workload=replay, placed_blocks=offsets, conversion=observe_regions(machine, image, tool),
                                postdominators=observe_trees(machine, image))

                result = compare_run(*inputs, wire, loaded, tool, inspect=inspect, observe_layout=layout)
                observation, trees = result['conversion'], result['postdominators']
                qualified = misses == 10_000
                assert observation['compared_functions'] == len(trees['trees']) == 36
                assert sum(row['conditionals'] for row in trees['trees'].values()) == observation['conditional_blocks'] == 1334
                assert result['decisions']['misprediction_regions'] == observation['installed'] == 0
                assert len(observation['regions']) == int(qualified)
                assert trees['joins'] == ([dict(function_rva=OWNER, block=4, postdominator=None)] if qualified else [])
                if qualified:
                    region, = observation['regions']
                    assert (region['function_rva'], region['head_rva'], region['head_count']) == (OWNER, HEAD, 24_576)
                    assert region['edges'] == [[TAKEN, 12_288, misses], [FALL, 12_288, (1 << 64)-1]]
                    assert not region['stages'] and not region['installed']
                per_base.append(result.pop('linked_sha256'))
                if misses in results:
                    assert results[misses] == result
                results[misses] = result
                gc.collect()
            assert per_base[0] == per_base[1]
            placements.append(dict(loaded=loaded, sha256=per_base[0]))
    low, high = results.values()
    assert low['writer'] == high['writer'] and low['postdominators']['trees'] == high['postdominators']['trees']
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, graph_cases=graphs, profile=profile,
                profile_sha256={n: z.sha(wire) for n, wire in wires.items()}, linked_images=placements, results=results)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
