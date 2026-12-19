"""Reproduce the original function-ordering decisions on Intel's shipped Mono profile."""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.function_order import (
    CallArc, CallSample, FunctionNode, ProfiledFunction, assign_function_indices, hfsort_layout, normalize_call_graph,
)
from ibot.tools.audit_intel_function_order_pipeline import NORMALIZED
from ibot.tools.audit_intel_hfsort_graph import ADD_ARC, NORMALIZE, HFSortGraphProbe
from ibot.tools.audit_intel_hfsort_layout import MERGE, RANKED
from ibot.tools.audit_intel_hfsort_placement import APPLY, ASSIGNED
from ibot.tools.audit_intel_leaf_decode_windows import FRAME
from ibot.tools.audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, measure, replay_compiler
from ibot.tools.audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from ibot.tools.audit_package_mono_optimization_passes import INVALID_RANK, ModuleCompiler
from .llvm19_mc import build_encoder
from .mono_decoded_order_inputs import capture_inputs, project_inputs


def pass_site():
    sites = json.loads((EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(key) for key, row in sites.items() if row['name'] == 'ReorderFunctions')
    return site, sites[str(site)]['return_rva']


def capture(machine, start, end):
    context, = machine.get(FRAME + 0x820, 'Q')
    assert machine.vm.reg_read(x.UC_X86_REG_R8) == context
    state = machine.vm.reg_read(x.UC_X86_REG_RCX)
    functions = binary_functions(machine, context)
    by_pointer = {fn: rva for rva, fn in functions.items()}
    profile = []
    for rva, fn in functions.items():
        rank, = machine.get(fn + 0x290, 'I')
        samples, quality = machine.get(fn + 0x1a8, 'Qf')
        profile.append(ProfiledFunction(rva, None if rank == INVALID_RANK else rank, samples, quality))

    def rows(vector, stride):
        return HFSortGraphProbe.rows(machine, vector, stride)

    def ordinals(vector):
        return tuple(machine.get(item, 'Q')[0] for item in rows(vector, 8))

    def nodes(graph):
        return [FunctionNode(*machine.get(q, 'I4xQ')) for q in rows(graph, 0x40)]

    result = dict(profile=profile, raw_calls=[], merges=[])

    def observe(vm, pc, size, site):
        reg = vm.reg_read
        if site == ADD_ARC:
            bits = reg(x.UC_X86_REG_XMM3) & ((1 << 64) - 1)
            weight, = struct.unpack('<d', struct.pack('<Q', bits))
            offset, = machine.get(reg(x.UC_X86_REG_RSP) + 0x28, 'd')
            result['raw_calls'].append(CallSample(reg(x.UC_X86_REG_RDX), reg(x.UC_X86_REG_R8), weight, offset))
        elif site == NORMALIZE:
            assert reg(x.UC_X86_REG_RCX) == state + 0x10
            result['raw_graph_nodes'] = nodes(state + 0x10)
        elif site == NORMALIZED:
            graph = state + 0x10
            result['node_rvas'] = [by_pointer[fn] for fn in ordinals(graph + 0x98)]
            head, count = machine.get(graph + 0x20, '2Q')
            item, = machine.get(head, 'Q')
            arcs = []
            for _ in range(count):
                assert item != head
                arcs.append(CallArc(*machine.get(item + 0x10, '2Q3d')))
                item, = machine.get(item, 'Q')
            assert item == head
            result['graph'] = (nodes(graph), arcs, [ordinals(q + 0x10) for q in rows(graph, 0x40)],
                               [ordinals(q + 0x28) for q in rows(graph, 0x40)])
        elif site == RANKED:
            first, last = reg(x.UC_X86_REG_R13), reg(x.UC_X86_REG_R12)
            assert last >= first and (last-first) % 8 == 0
            result['rank'] = tuple(machine.get(q, 'Q')[0] for q in range(first, last, 8))
        elif site == MERGE:
            result['merges'].append((reg(x.UC_X86_REG_R14), reg(x.UC_X86_REG_R15),
                                     ordinals(reg(x.UC_X86_REG_RBX) + 8), ordinals(reg(x.UC_X86_REG_RDI) + 8)))
        elif site == APPLY:
            clusters = rows(reg(x.UC_X86_REG_RBP) - 0x68, 0x40)
            result['clusters'] = [(ordinals(q + 8), *machine.get(q + 0x20, 'QI4xd?')) for q in clusters]
        elif site == ASSIGNED:
            n = len(result['node_rvas'])
            result['placement'] = (machine.get(reg(x.UC_X86_REG_RSI), f'{n}Q') if n else (),
                                   reg(x.UC_X86_REG_RBX), reg(x.UC_X86_REG_R11))

    hooks = machine.watch((ADD_ARC, NORMALIZE, NORMALIZED, RANKED, MERGE, APPLY, ASSIGNED), observe)
    # The inliner can execute the same graph builder before this pass installs its probes.
    machine.vm.ctl_flush_tb()
    machine.run(start, end)
    for hook in hooks:
        machine.vm.hook_del(hook)
    result['ranks'] = {rva: machine.get(fn + 0x290, 'I')[0] for rva, fn in functions.items()}
    return result


def same_number(left, right):
    return left == right or (math.isnan(left) and math.isnan(right))


def compare_trace(trace, writer_order, source, encoder):
    prepared, decoded = project_inputs(source, encoder)
    addresses, nodes, calls = prepared
    assert addresses == tuple(trace['node_rvas'])
    assert nodes == tuple(FunctionNode(*row) for row in trace['raw_graph_nodes'])
    assert calls == tuple(CallSample(*row) for row in trace['raw_calls'])
    profiles = tuple(ProfiledFunction(*row) for row in trace['profile'])
    assert {int(rva): (row['count'], row['quality']) for rva, row in source['functions'].items()} == {
        p.address: (p.count, p.profile_quality) for p in profiles
    }
    assert len(nodes) == len(addresses) == len(set(addresses))
    graph = normalize_call_graph(nodes, calls)
    checked_nodes, checked_arcs, preds, succs = trace['graph']
    assert graph.nodes == tuple(FunctionNode(*row) for row in checked_nodes)
    arcs = {(arc.caller, arc.callee): arc for arc in graph.arcs}
    assert len(arcs) == len(checked_arcs) and set(arcs) == {tuple(row[:2]) for row in checked_arcs}
    for caller, callee, *metrics in checked_arcs:
        assert all(same_number(a, b) for a, b in zip(metrics, arcs[caller, callee][2:], strict=True))
    assert graph.predecessors == tuple(map(tuple, preds)) and graph.successors == tuple(map(tuple, succs))

    order = hfsort_layout(graph)
    assert order.processing_order == tuple(trace['rank'])
    for actual, expected in zip(trace['merges'], order.merges, strict=True):
        caller, callee, left, right = actual
        assert (caller, callee, tuple(left), tuple(right)) == expected
    for actual, expected in zip(trace['clusters'], order.clusters, strict=True):
        members, samples, size, density, frozen = actual
        assert (tuple(members), samples, size, frozen) == (expected.functions, expected.samples, expected.size, expected.frozen)
        assert same_number(density, expected.density)

    placement = assign_function_indices(graph, order.clusters, addresses, profiles)
    offsets, byte_size, next_index = trace['placement']
    assert (tuple(offsets), byte_size, next_index) == (placement.offsets, placement.clustered_size, placement.next_index)
    ranks = {int(rva): (None if rank == INVALID_RANK else rank) for rva, rank in trace['ranks'].items()}
    assert ranks == placement.indices
    final_order = sorted((rva for rva, rank in placement.indices.items() if rank is not None), key=placement.indices.get)
    assert final_order == writer_order and [ranks[rva] for rva in final_order] == list(range(len(final_order)))
    cluster_histogram = Counter(len(c.functions) for c in order.clusters)
    return dict(decoded=decoded, functions=len(profiles), nodes=len(nodes), sampled_nodes=len(order.processing_order),
                call_contributions=len(calls), distinct_arcs=len(arcs), merges=len(order.merges), clusters=len(order.clusters),
                clustered_bytes=byte_size, assigned_indices=next_index, cluster_sizes=sorted(cluster_histogram.items()),
                rvas_moved_from_source_order=sum(rva != source_rva for rva, source_rva in zip(final_order, sorted(final_order), strict=True)),
                node_rvas=addresses, size_and_samples=nodes, call_inputs=calls, processing_order=order.processing_order,
                cluster_merges=[(m.caller, m.callee) for m in order.merges],
                ordered_clusters=[c.functions for c in order.clusters], clustered_offsets=offsets, writer_order=final_order)


def placed(image, module, raw, section, profile, decoded, previous, loaded, encoder):
    start, end = pass_site()
    p = ModuleCompiler(image, module, raw, loaded)
    replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    p.run(DISPATCH_START, start)
    source = capture_inputs(p, image)
    writer = json.loads((EVIDENCE / 'package-mono-image-writer.json').read_bytes())['result']['function_records']
    return compare_trace(capture(p, start, end), [row[0] for row in writer['rows']], source, encoder)


def compare(prior, runs, version):
    assert len(runs) == 2 and runs[0] == runs[1] and version == '19.1.7'
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, llvm_version=version, result=runs[0],
                scope=['The reconstruction receives Intel’s post-split decoded blocks, symbolic operands, profiles and '
                       'fragment assignments. Upstream LLVM measures their instructions. The portable graph builder '
                       'predicts every node size and the caller, callee, weight and offset of each individual contribution.',
                       'The portable model computes all normalized edge metrics, predecessor and successor order, '
                       'density traversal, accepted merges, cluster order, byte offsets and function ranks. '
                       'The final order is also compared with the physical records from the original image writer.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        _, prior, runs = measure(args.dll, module, args.tables, args.members, lambda *args: placed(*args, encoder))
    args.out.write_text(json.dumps(compare(prior, runs, version), indent=2, allow_nan=False)+'\n')


if __name__ == '__main__':
    main()
