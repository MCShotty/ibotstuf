"""Compare HFSort and the writer's physical block order on the split solver modules."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_module import DirectTarget, direct_call_target
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.llvm_split_replay import TRANSFER_SIZES
from .audit_intel_function_order_pipeline import FLAGS, verify_placement
from .audit_intel_module_writer_layout import FRAGMENT_MODE, ModuleBlockOrderProbe
from .audit_intel_packaged_split_placement import SplitFunctionOrder
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_cold_split import compare as split_region
from .llvm19_mc import build_encoder


class RegionFunctionOrder(SplitFunctionOrder):
    max_allocation_size = 0x100000


def compare(image, encoder, *, after_order=None, profiles=None):
    prior = json.loads((EVIDENCE / 'retained-cold-split.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    base = image.OPTIONAL_HEADER.ImageBase
    cases = []

    def order(eighths, layout, split, owners, ordered, trials, describe):
        inputs, tags, sites = {}, {}, []
        symbols = {rva: DirectTarget(base + rva) for rva in owners}
        for row in trials:
            rva, fragments = row['rva'], row['final_fragments']
            fn = ordered[rva]
            address = base + rva
            labels = tags[address] = dict(zip(fn.layout, fragments, strict=True))
            inputs[address] = fix_guarded_branches(fn, fragments=labels) if row['trials'] else fn
            for block in fn.blocks:
                for inst in block.code:
                    target = direct_call_target(inst, symbols, include_tail_calls=True)
                    if target is not None and target.function != address:
                        sites.append(dict(caller=rva, site=inst.location - base, callee=target.function - base,
                                          weight=block.count, fragment=labels[block.label]))

        def size(inst):
            return InlineInstruction(TRANSFER_SIZES[inst.opcode]) if inst.opcode in TRANSFER_SIZES else describe(inst)

        model = order_decoded_functions(inputs, symbols, size, block_fragments=tags)
        probe = RegionFunctionOrder(image)
        expression_bytes = 0x4000 + 128 * sum(len(b.code) for fn in ordered.values() for b in fn.blocks)
        probe.adopt(layout, split, owners, expression_bytes=expression_bytes)
        records = tuple(ProfiledFunction(a, None, fn.count, fn.profile_quality) for a, fn in inputs.items())
        assert tuple(owners) == tuple(row.address - base for row in records)
        assert all(probe.get(owner + 0x2B, 'B') == (2,) for owner in owners.values())
        probe.prepare_function_order(records, (2,) * len(records))
        clusters, placement = probe.order_prepared(records, tuple(opt[-1] for opt in FLAGS), instruction_limit=25_000_000)
        writer = ModuleBlockOrderProbe(image)
        writer.put(FRAGMENT_MODE, 'I', 1)
        keys = tuple(a - base for a in model.node_addresses)
        ordinals = tuple(tuple(owners).index(rva) for rva in keys)
        emitted = verify_placement(probe, writer, ordinals, model.graph, records, clusters, placement,
                                   expected_clusters=model.clusters)
        assert placement == model.placement and emitted == model.emission
        layouts = {a: tuple(tags[a][label] for label in fn.layout) for a, fn in inputs.items()}
        physical, warnings = writer.flatten(layouts)
        expected = tuple((a, i) for fragment in (0, 1) for a in emitted.emitted
                         for i, tag in enumerate(layouts[a]) if tag == fragment)
        assert not warnings and physical == expected
        groups = [(a - base, tag, len(tuple(items))) for (a, tag), items in
                  groupby(physical, key=lambda p: (p[0], layouts[p[0]][p[1]]))]
        arcs = [dict(caller=keys[e.caller], callee=keys[e.callee], weight=e.weight, probability=e.probability,
                     average_offset=e.average_offset) for e in probe.graph.arcs]
        weights = Counter()
        for s in sites:
            if s['fragment'] == 0:
                weights[s['caller'], s['callee']] += s['weight']
        assert dict(weights) == {(e['caller'], e['callee']): e['weight'] for e in arcs}
        cases.append(dict(eighths=eighths, sites=sites,
                          nodes=[dict(rva=r, size=n.size, samples=n.samples) for r, n in zip(keys, probe.graph.nodes, strict=True)],
                          arcs=arcs, clusters=[dict(rvas=[keys[i] for i in c.functions], samples=c.samples, size=c.size,
                                                  density=c.density, frozen=c.frozen) for c in clusters],
                          assigned_indices={str(a - base): i for a, i in placement.indices.items()},
                          emitted_rvas=[a - base for a in emitted.emitted], writer_groups=groups,
                          physical_block_rvas=[inputs[a].layout[i] for a, i in physical]))
        if after_order is not None:
            after_order(eighths, layout, split, owners, ordered, tags, cases[-1], describe)

    observed = split_region(image, encoder, after_split=order, profiles=profiles)
    if profiles is None:
        assert json.loads(json.dumps(observed)) == prior
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['The five original retained modules directly after the verified split measurements',
                       'Original call-graph builder, normalized arc weights and call offsets, HFSort clusters and assigned indices',
                       'Writer function records and complete block order across hot and cold fragments before final linking'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as tmp:
        result = compare(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
