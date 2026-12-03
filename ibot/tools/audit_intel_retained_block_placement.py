"""Compare default block placement on the unmodified functions retained from the solver region."""

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RDX

from ibot.reference.block_order import ext_tsp_inputs
from ibot.reference.decoded_block_layout import DEFAULT_PRECISE_MAX_BLOCKS, place_profiled_blocks
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, INSTALL, RELEASE, SOLVE
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_packaged_inline_passes import DecodedSource, PackagedMispredict
from .audit_intel_packaged_inline_split import InlinedBlockLayout
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_module_inlining import ModuleInliner, inline_module, read_region, retained_profiles
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_shortening import map_ranges
from .llvm19_mc import build_encoder


DENSITY_COMPARATOR = (0x86E7C0, 0x86E86F)


class RegionSource(ModuleInliner, DecodedSource):
    """Initialize all block and function fields consumed after the inliner."""

    heap_base = 0x8000000


class RegionMispredict(PackagedMispredict):
    heap_base, heap_size = RegionSource.heap_base, RegionSource.heap_size
    max_allocation_size = RegionSource.max_allocation_size

    def describe_graph(self, blocks, source_labels):
        return NativeInlineBlocks.describe_graph(self, blocks, self.public)


def adjacent_edge_count(fn, layout):
    following = dict(zip(layout, layout[1:]))
    return sum(edge.samples for block in fn.blocks for edge in block.successors
               if following.get(block.label) == edge.target)


class RegionLayout(InlinedBlockLayout):
    heap_base, heap_size = RegionSource.heap_base, RegionSource.heap_size
    max_allocation_size = RegionSource.max_allocation_size

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (DENSITY_COMPARATOR,), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        entry, _ = DENSITY_COMPARATOR
        self.machine.hook_add(UC_HOOK_CODE, self.compare_chains, begin=entry, end=entry)
        for address in (0x86E86B, 0x86E86E):
            assert image.get_data(address, 1) == b'\xc3'
            self.machine.hook_add(UC_HOOK_CODE, self.check_comparison, begin=address, end=address)

    def chain_key(self, chain):
        identifier, = self.get(chain, 'Q')
        samples, size, members = self.get(chain + 0x10, 'd2Q')
        first, = self.get(members, 'Q')
        head, = self.get(first, 'Q')
        assert size and head == identifier
        return head != 0, -samples / size, identifier

    def compare_chains(self, machine, _pc, _size, _data):
        left = self.chain_key(machine.reg_read(UC_X86_REG_RDX))
        right = self.chain_key(machine.reg_read(UC_X86_REG_R8))
        assert self.expected_comparison is None
        self.expected_comparison = left < right
        self.comparisons += 1
        self.density_ties += int(left[:2] == right[:2])

    def check_comparison(self, machine, _pc, _size, _data):
        assert bool(machine.reg_read(UC_X86_REG_RAX) & 0xFF) == self.expected_comparison
        self.expected_comparison = None

    def place(self, owner, graph, fn, describe):
        self.caller, self.inputs, self.comparisons = owner, None, 0
        self.expected_comparison, self.density_ties = None, 0
        ordered = place_profiled_blocks(fn, describe)
        indices = {b.label: i for i, b in enumerate(fn.blocks)}
        selected, changed = self.run_reorder(graph, instruction_limit=150_000_000)
        assert selected == tuple(indices[label] for label in ordered.layout)
        if len(selected) <= DEFAULT_PRECISE_MAX_BLOCKS:
            assert self.layout_calls == [SOLVE, INSTALL, RELEASE] and self.inputs is None
            solver = 'PreciseTSP'
        else:
            assert self.layout_calls == [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]
            sizes = tuple(sum(describe(row).size for row in b.code) for b in fn.blocks)
            assert self.inputs == ext_tsp_inputs(fn.control_flow(), sizes, tuple(b.count for b in fn.blocks))
            solver = 'ExtTSP'
        assert self.expected_comparison is None
        return dict(solver=solver, order=selected, changed=bool(changed), density_comparisons=self.comparisons,
                    density_ties=self.density_ties,
                    moved=sum(i != pos for pos, i in enumerate(selected)),
                    adjacent_before=adjacent_edge_count(fn, fn.layout), adjacent_after=adjacent_edge_count(fn, ordered.layout))


def compare(image, encoder, *, after_placement=None, profiles=None):
    profiles_record = json.loads((EVIDENCE / 'wrapper-profile.json').read_bytes())
    inliner_record = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert profiles_record['sha256'] == inliner_record['sha256'] == REFERENCE_SHA256
    use_archive = profiles is None
    if use_archive:
        profiles = retained_profiles(image, profiles_record)
    pipeline, predict, layout = RegionSource(image), RegionMispredict(image), RegionLayout(image)
    _, source, _, edge_order = read_region(image, profiles, encoder, pipeline.opcodes)
    cases = []
    inlined = {r['eighths']: r['original'] for r in inliner_record['runs']}
    for eighths, module in profiles:
        rows = []

        def place(probe, public, graphs, modeled, describe):
            predict.adopt(probe)
            predict.public = public
            owners = dict(zip(module, probe.functions, strict=True))
            branches = {a: predict.run_function(owner) for a, owner in owners.items()}
            layout.adopt(predict)
            layout.public = public
            # The native size estimator uses this arena for temporary MC expressions.
            span = 128 * sum(len(b.code) for fn in modeled.functions.values() for b in fn.blocks)
            arena = layout.reserve(span)
            layout.put(EMIT_CONTEXT + 0xE8, '2Q', arena, arena + span)
            for a, owner in owners.items():
                decisions = branches[a]
                assert not decisions['candidates'] and not decisions['converted']
                rows.append(dict(rva=a, maximum_count=decisions['maximum_block_count'],
                                 conditional_blocks=len(decisions['conditional_blocks']),
                                 **layout.place(owner, graphs[a], modeled.functions[a], describe)))
            if after_placement is not None:
                after_placement(eighths, layout, owners, modeled.functions, graphs, rows, subset)

        subset = {a: source[a] for a in module}
        replay = inline_module(pipeline, subset, module, edge_order, False, after_inline=place)
        if use_archive:
            assert json.loads(json.dumps(replay)) == inlined[eighths]
        cases.append(dict(eighths=eighths, functions=rows))
    if use_archive:
        assert [r['eighths'] for r in cases] == list(inlined)
    start, end = DENSITY_COMPARATOR
    return dict(sha256=REFERENCE_SHA256, comparator_rvas=DENSITY_COMPARATOR,
                comparator_sha256=hashlib.sha256(image.get_data(start, end - start)).hexdigest(), cases=cases,
                scope=['All retained functions from the five original region profiles in checkpoint 601',
                       'The original misprediction worker precedes both default block-order solvers',
                       'Adjacent counts sum measured edge weights whose destination follows their source in physical order'])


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
