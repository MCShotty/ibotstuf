"""Run native NOP removal, CFG normalization, and inlining on the same function."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_early_cfg import NORMALIZE, REMOVE_NOPS, NativeEarlyCFG
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_inline_pipeline import ADD, MOV, NOOP, RET, InlinePipelineProbe, expected_pipeline
from .audit_intel_inline_traversal import CALL_PROFILE_NAME, COUNT_NAME, WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_emission import EMIT_CONTEXT


NAMES = (COUNT_NAME, CALL_PROFILE_NAME)
CALL_BLOCKS = {2: 22, 3: 4, 4: 15}
CALLEE_BODIES = ((MOV, RET), (ADD, MOV, NOOP, RET))
LAYOUTS = ((0, 1, 4, 2, 3), (0, 3, 1, 2, 4), (0, 4, 1, 2, 3), (0, 2, 3, 1, 4))
COUNTS = ((19, 19, 38, 38, 38), (38, 38, 19, 19, 19), (10, 0, 20, UNKNOWN_COUNT, 17))


class InlineEarlyCFGProbe(NativeEarlyCFG, NativeInlineBlocks, InlinePipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_native_blocks(image)
        self.install_early_cfg(image)

    def run_cfg_pipeline(self, layout, counts, mov_padding, nops, remove, protect, cascade):
        pass_state, summary, symbols = self.prepare_pipeline(NAMES, cascade)
        self.mc_context, self.new_labels = EMIT_CONTEXT, []
        caller, *callees = self.functions
        for function, body, count in zip(callees, CALLEE_BODIES, (40, 11), strict=True):
            (block,) = self.setup_function(function, (symbols[self.functions.index(function)],), count, 1.0)
            self.put(function + 0xF8, "B", 1)
            self.put(block + 0x98, "Q", count)
            self.write_block_code(block, body, 0)
        labels = tuple(self.reserve(0x28) for _ in layout)
        blocks = self.setup_function(caller, labels, 100, 1.0)
        self.put(caller + 0xF8, "B", 1)
        jump_tables = self.reserve(0x40)
        put_address_tree(self, jump_tables, ())
        self.put(caller + 0x3A8, "Q", jump_tables)
        self.block_ids = {pointer: i for i, pointer in enumerate(blocks)}
        start, = self.get(caller + 0x410, "Q")
        self.put(start, "5Q", *(blocks[i] for i in layout))
        fragment, = self.pointer_vector(caller + 0x400)
        for position, block in enumerate(layout):
            self.put(blocks[block] + 0xA4, "I", position)
        program = [(MOV,), ((MOV,) if mov_padding else ()) + (NOOP,) * nops]
        program.extend((MOV, self.make_call(CALL_BLOCKS[i], symbols)) for i in range(2, 5))
        program[layout[-1]] += (RET,)
        for block, code, count in zip(blocks, program, counts, strict=True):
            self.put(block + 0xC1, "B", 1)
            self.put(block + 0x98, "Q", count)
            self.write_block_code(block, code, 0)
        if protect:
            self.put(blocks[1] + 0xB0, "B", 1)
        for source, target in zip(layout, layout[1:]):
            self.add_edge(blocks[source], blocks[target], counts[source], 2 + source)
        outcomes = self.normalize_native(caller, remove)
        normalized = tuple(self.block_ids[ptr] for ptr in self.pointer_vector(caller + 0x410))
        removed = not (mov_padding or protect or not remove)
        expected_layout = tuple(i for i in layout if i != 1 or not removed)
        assert normalized == expected_layout and outcomes == (int(remove), int(removed), 0)
        assert self.get(fragment + 0x10, "I") == (len(expected_layout),)
        assert self.pointer_vector(caller + 0x3F0) == ((blocks[1],) if removed else ())
        initial = tuple(tuple(row for row in rows if not remove or row.opcode != "NOOP") for rows in program)
        assert tuple(self.read_block_code(block) for block in blocks) == initial
        for source, target in zip(expected_layout, expected_layout[1:]):
            assert self.pointer_vector(blocks[source] + 0x28) == (blocks[target],)
            assert self.pointer_vector(blocks[target] + 0x18) == (blocks[source],)
            profile, length = self.get(blocks[source] + 0x38, "QI")
            assert length == 1 and self.get(profile, "2Q") == (counts[source], 2 + source)
        actual = self.execute_inliner(pass_state, summary)
        expected = expected_pipeline(expected_layout, counts, CALLEE_BODIES, initial, NAMES, cascade)
        assert actual == expected, (layout, counts, mov_padding, nops, remove, protect, cascade, actual, expected)
        return normalized, outcomes, actual


def compare(image):
    probe = InlineEarlyCFGProbe(image)
    totals, witnesses = Counter(), []
    for layout, counts, mov, nops, remove, protect, cascade in product(
        LAYOUTS, COUNTS, (False, True), (1, 3), (False, True), (False, True), (False, True),
    ):
        normalized, (_, removed, _), actual = probe.run_cfg_pipeline(layout, counts, mov, nops, remove, protect, cascade)
        _, _, pops, visits, clones, _, _, _, _ = actual
        sequence = tuple(site for _, site, _ in clones)
        totals.update(cases=1, removed_padding_blocks=removed, cloned_calls=len(clones), popped_blocks=len(pops),
                      instruction_visits=len(visits), total_post_cfg_slots=len(normalized))
        if layout == LAYOUTS[0] and counts == COUNTS[0] and nops == 3 and remove and not protect and cascade:
            assert sequence == ((15, 4, 22) if mov else (22, 4, 15))
            witnesses.append(dict(padding="mov" if mov else "nop", counts=counts, starting_layout=layout,
                                  normalized_layout=normalized, call_sequence=sequence, clone_statistics=actual[-1]))
    assert len(witnesses) == 2
    return dict(comparisons=dict(totals), competing_call_witnesses=witnesses)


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
    result = dict(sha256=digest, native_workers=[REMOVE_NOPS, NORMALIZE, WORKER],
                  audited_components=["early-cfg.json", "inline-pipeline.json"], **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
