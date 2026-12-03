"""Compare Intel's cold-split decisions, trial bytes and relocations on entire retained modules."""

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.guarded_block_layout import SYMBOL
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_packaged_inline_split import SplitBytes, check_trial
from .audit_intel_packaged_tail_inlining import instruction_descriptor
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_block_placement import compare as place_region
from .audit_intel_split_fragment_emission import ASSEMBLER
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_shortening import map_ranges
from .llvm19_mc import build_encoder


class RegionSplit(SplitBytes):
    max_allocation_size = 0x100000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((0x172A20, 0x172BFE),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(0x281280, b'\xc3')
        self.machine.hook_add(UC_HOOK_CODE, self.allocate, begin=0x281280, end=0x281280)

    def import_region(self, layout, owners, functions):
        self.import_functions(layout, owners, extra_regions=())
        # Keep the scratch buffers separate from the native function, block and MC operand objects.
        self.arena_size = 0x2000 + 256 * max(sum(len(b.code) for b in fn.blocks) for fn in functions.values())
        self.fragment_storage = self.reserve(self.arena_size)
        expressions = self.reserve(self.arena_size)
        self.put(EMIT_CONTEXT + 0xE8, '2Q', expressions, expressions + self.arena_size)
        self.destinations = super().target_symbols()
        for rva, owner in owners.items():
            for ptr, block in zip(layout.vector(owner + 0x3E0), functions[rva].blocks, strict=True):
                for native, row in zip(layout.read_block_code(ptr), block.code, strict=True):
                    if row.operands and row.operands[0][0] == SYMBOL:
                        expression = native.operands[0][1]
                        symbol, = layout.get(expression + 0x10, 'Q')
                        target = row.operands[0][1]
                        dest = self.destinations.setdefault(symbol, (target, 0))
                        if dest[0] in functions:
                            assert functions[dest[0]].blocks[dest[1]].label == target
                        else:
                            assert dest == (target, 0)

    def target_symbols(self):
        return self.destinations

    def create_streamer(self, *args):
        super().create_streamer(*args)
        capacity = 3 * len(self.ids) + 32
        self.put(ASSEMBLER + 0x38, 'Q2I', self.reserve(8 * capacity), 0, capacity)

    def initialize_mc_context(self, *args):
        super().initialize_mc_context(*args)
        self.machine.mem_write(self.fragment_storage, bytes(self.arena_size))
        self.put(self.mc_context + 0x150, '2Q', self.fragment_storage, self.fragment_storage + self.arena_size)


def compare(image, encoder, *, after_split=None, profiles=None):
    loops = json.loads((EVIDENCE / 'retained-dependency-loops.json').read_bytes())
    placement = json.loads((EVIDENCE / 'retained-block-placement.json').read_bytes())
    assert loops['sha256'] == placement['sha256'] == REFERENCE_SHA256
    cases = []

    def split_module(eighths, layout, owners, functions, graphs, placements, source):
        natural = run_dispatch(layout, image, layout.context, owners)
        assert not natural['reached_graph']
        if profiles is None:
            prior = loops['cases'][len(cases)]
            assert prior['eighths'] == eighths and json.loads(json.dumps(natural)) == prior['natural']
        describe = instruction_descriptor(image, source)
        fixed = {r.address: r.encoded for blocks in source.values() for b in blocks for r in b.rows}
        split = RegionSplit(image)
        split.import_region(layout, owners, functions)
        measured, ordered = [], {}
        for row in placements:
            rva = row['rva']
            fn = functions[rva]
            assert layout.describe_graph(layout.vector(owners[rva] + 0x3E0), ()) == graphs[rva]
            fn = replace(fn, layout=tuple(fn.blocks[i].label for i in row['order']))
            ordered[rva] = fn
            assert all(split.get(ptr + 0xC0, 'B') == (1,) for ptr in split.block_ids[rva])
            plan = plan_decoded_split(fn, lambda inst: describe(inst).size, splittable=fn.layout)
            native = split.run(rva, instruction_limit=25_000_000)
            assert tuple(native['final_order']) == tuple(row['order'])
            assert native['retained'] == plan.retained and native['final_fragments'] == plan.fragments
            trials = [check_trial(rva, fn, guess, real, fixed)
                      for guess, real in zip(plan.measurements, native['measured'], strict=True)]
            measured.append(dict(rva=rva, retained=plan.retained, final_fragments=plan.fragments, trials=trials))
        if after_split is not None:
            after_split(eighths, layout, split, owners, ordered, measured, describe)
        cases.append(dict(eighths=eighths, functions=measured))

    previous = place_region(image, encoder, after_placement=split_module, profiles=profiles)
    if profiles is None:
        assert json.loads(json.dumps(previous)) == placement
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['Five original region profiles and the native block orders and dependency scans from checkpoints 602–603',
                       'Cold split trials on the original MC instructions, including branch repair, relaxation and rel32 fields',
                       'Trial section hashes and relocation destinations precede final module linking'])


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
