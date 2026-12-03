"""Reproduce HFSort and writer fragment placement on the measured inlined and split scoring pair."""

import argparse
import gc
import hashlib
from itertools import groupby
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.llvm_split_replay import TRANSFER_SIZES
from .audit_intel_function_order_pipeline import FLAGS, FunctionOrderPipelineProbe, verify_placement
from .audit_intel_module_writer_layout import FRAGMENT_MODE, ModuleBlockOrderProbe
from .audit_intel_packaged_inline_split import InlinedBlockLayout, SourceBlocks, SplitBytes
from .audit_intel_packaged_tail_inlining import decoded_pair, instruction_descriptor, measured_profiles, read_pair
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_scalar_split import copy_data
from .audit_intel_profiled_tail_layout import BEGIN, CHILD
from .audit_intel_profiled_tail_order import RVAS
from .audit_intel_split_branch_sizing import EXPRESSIONS
from .audit_intel_x86_emission import EMIT_CONTEXT
from .llvm19_mc import build_encoder


class SplitFunctionOrder(FunctionOrderPipelineProbe):
    def adopt(self, layout, split, owners, *, expression_bytes=0x4000):
        # Split measurement can replace instructions and label expressions in either allocation arena.
        copy_data(self, split, layout.heap_base, layout.heap_cursor - layout.heap_base)
        copy_data(self, split, split.heap_base, split.heap_cursor - split.heap_base)
        copy_data(self, split, EXPRESSIONS, 0x2000)
        self.allocations = dict(split.allocations)
        self.heap_base = self.heap_cursor = 0x19000000
        self.heap_size = 0x200000
        self.machine.mem_map(self.heap_base, self.heap_size, UC_PROT_READ | UC_PROT_WRITE)
        self.context, self.functions, self.locked = layout.context, tuple(owners.values()), False
        self.put(EMIT_CONTEXT + 0xB8, 'Q', layout.get(EMIT_CONTEXT + 0xB8, 'Q')[0])
        expressions = self.reserve(expression_bytes)
        self.put(EMIT_CONTEXT + 0xE8, '2Q', expressions, expressions + expression_bytes)
        for owner in self.functions:
            self.put(owner + 0xA0, 'Q', self.context)

    def place(self, functions, tags, describe, writer):
        base = self.image.OPTIONAL_HEADER.ImageBase
        records = tuple(ProfiledFunction(base + rva, None, functions[base + rva].count, 1.0) for rva in RVAS)
        self.prepare_function_order(records, (2, 2))
        clusters, placement = self.order_prepared(records, tuple(flag[-1] for flag in FLAGS))
        reference = order_decoded_functions(functions, {CHILD: DirectTarget(base + CHILD)}, describe, block_fragments=tags)
        nodes = tuple(RVAS.index(a - base) for a in reference.node_addresses)
        writer.put(FRAGMENT_MODE, 'I', 1)
        emitted = verify_placement(self, writer, nodes, reference.graph, records, clusters, placement,
                                   expected_clusters=reference.clusters)
        assert reference.placement == placement and reference.emission == emitted
        fragment_tags = {a: tuple(tags[a][label] for label in f.layout) for a, f in functions.items()}
        flat, warnings = writer.flatten(fragment_tags)
        assert not warnings
        expected = tuple((a, i) for fragment in (0, 1) for a in emitted.emitted
                         for i, tag in enumerate(fragment_tags[a]) if fragment == tag)
        assert flat == expected
        groups = [(address - base, tag, len(tuple(members))) for (address, tag), members in
                  groupby(flat, key=lambda key: (key[0], fragment_tags[key[0]][key[1]]))]
        assert not self.graph.arcs and tuple(a - base for a in emitted.emitted) == (BEGIN, CHILD)
        return dict(nodes=[dict(rva=a - base, size=n.size, samples=n.samples) for a, n in
                           zip(reference.node_addresses, self.graph.nodes, strict=True)],
                    arcs=self.graph.arcs, clusters=[[reference.node_addresses[i] - base for i in c.functions] for c in clusters],
                    assigned_indices={str(a - base): index for a, index in placement.indices.items()},
                    emitted_rvas=[a - base for a in emitted.emitted], writer_fragments=groups)


def compare(image, tool):
    base = image.OPTIONAL_HEADER.ImageBase
    inliner, layout, writer = SourceBlocks(image), InlinedBlockLayout(image), ModuleBlockOrderProbe(image)
    source = read_pair(image, tool, inliner.opcodes)
    describe = instruction_descriptor(image, source)
    tails = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    prior = json.loads((EVIDENCE / 'packaged-inline-passes.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    known = {(row['taken_eighths'], row['function_rva']): row for row in prior['cases']}

    def size(row):
        # Branch repair can add a new transfer with no source instruction address.
        return InlineInstruction(TRANSFER_SIZES[row.opcode]) if row.opcode in TRANSFER_SIZES else describe(row)

    cases = []
    for eighths, visits, arcs in measured_profiles(image, source):
        graphs = inliner.run_pair(source, visits, arcs, tails)
        functions = inline_decoded_calls(decoded_pair(image, source, visits, arcs, tails),
                                         {r: DirectTarget(r) for r in RVAS}, describe).functions
        owners = dict(zip(RVAS, inliner.functions, strict=True))
        layout.adopt(inliner)
        ordered = {r: layout.order(owner, graphs[r], functions[r], describe) for r, owner in owners.items()}
        split = SplitBytes(image)
        split.import_functions(layout, owners, extra_regions=())
        inputs, tags, remaining = {}, {}, []
        for rva, fn in ordered.items():
            actual = split.run(rva)
            previous = known[eighths, rva]
            hashes = [[hashlib.sha256(buf).hexdigest() for buf in m['sections']] for m in actual['measured']]
            assert hashes == previous['trial_section_sha256'] and actual['retained'] == previous['split_retained']
            address = base + rva
            labels = tags[address] = dict(zip(fn.layout, actual['final_fragments'], strict=True))
            assert actual['retained'] == bool(actual['measured'])
            inputs[address] = fix_guarded_branches(fn, fragments=labels) if actual['measured'] else fn
            remaining.extend(dict(offset=row.location - base - BEGIN, fragment=labels[b.label], count=b.count)
                             for b in fn.blocks for row in b.code if row.location in tails)
        probe = SplitFunctionOrder(image)
        probe.adopt(layout, split, owners)
        result = probe.place(inputs, tags, size, writer)
        assert all(site['fragment'] == 1 and site['count'] == 0 for site in remaining)
        cases.append(dict(taken_eighths=eighths, surviving_tail_sites=remaining, **result))
        del probe, split
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['Post-split objects whose native trial bytes match the intervening-pass replay from checkpoint 592',
                       'Default function graph builder, HFSort, assigned indices, writer function order and fragment enumeration',
                       'Writer block sequence before final branch shortening, data relocation and section emission'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
