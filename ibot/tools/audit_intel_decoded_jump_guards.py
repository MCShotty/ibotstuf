"""Run selected decoded switch candidates through Intel's guard builders and CFG repair."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

import pefile

from ibot.reference.promotion import ProfiledEdge, TargetProfile, fix_jump_table_promotion_layout, plan_index_promotion
from .audit_intel_decoded_jump_selection import compare as compare_selection
from .audit_intel_icp_index_vector import IMMEDIATE, OPERANDS, REGISTER, SOURCE, SYMBOL, IndexVectorProbe
from .audit_intel_icp_jump_cfg import SET_CODE, JumpCfgProbe
from .audit_intel_icp_jump_targets import JumpTargetProbe
from .audit_intel_icp_target_vector import R10, R11, check_address_load
from .audit_intel_inline_heap import IntelHeap, compare_pop_order
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


def build_index_guards(builder, transfer, index, selected):
    builder.put_instruction(SOURCE, OPERANDS, *transfer)
    targets = tuple((row.symbol, slot) for row in selected for slot in row.indices)
    assert len(targets) == len(selected)
    plan = plan_index_promotion(index, targets, (), SOURCE)
    built = builder.run_builder(index, targets, ())
    assert len(built) == len(plan.guards) + 1
    assert builder.shortening_inputs == [0x4FC] * len(plan.guards)
    for guard, (_, (compare, branch)) in zip(plan.guards, built[:-1], strict=True):
        assert compare == (guard.compare_opcode, 0, transfer[2], ((REGISTER, index), (IMMEDIATE, guard.index)))
        assert branch[:3] == ("JCC_1", 0, transfer[2]) and branch[3][1:] == ((IMMEDIATE, 4),)
        kind, expression = branch[3][0]
        assert kind == SYMBOL and builder.get(expression, "B7xQQ") == (2, 0, guard.destination)
    return built


class DecodedJumpGuards:
    target_builder_class = JumpTargetProbe

    def __init__(self, image):
        self.index_builder, self.target_builder = IndexVectorProbe(image), self.target_builder_class(image)
        self.cfg, self.heap = JumpCfgProbe(image), IntelHeap(image)
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def build_target_guards(self, transfer, index, selected, relative, *, scratch=None):
        builder = self.target_builder
        builder.put_instruction(SOURCE, OPERANDS, *transfer)
        source_register = transfer[3][0]
        assert source_register[0] == REGISTER
        if scratch is None:
            scratch = next(register for register in (index, R10, R11) if register != source_register[1])
        assert scratch and scratch != source_register[1]
        targets = tuple((row.symbol, 0) for row in selected)
        builder.index_lookups = 0
        built = builder.run_targets(targets, (), relative, index_register=scratch)
        assert len(built) == len(targets) + 1 and builder.index_lookups == 1
        assert len(builder.annotation_values) == len(targets)
        for target, (_, (load, compare, branch)) in zip(targets, built[:-1], strict=True):
            check_address_load(builder, load, target, (REGISTER, scratch), relative, location=transfer[2])
            assert compare == ("CMP64rr", 0, transfer[2], ((REGISTER, scratch), source_register))
            assert branch[:3] == ("JCC_1", 0, transfer[2]) and branch[3][1:] == ((IMMEDIATE, 4),)
            assert builder.symbol_value(branch[3][0]) == target[0]
        return built

    def replay(self, transfer, index, block_count, targets, ranked, selected, by_target, instructions, _source):
        assert transfer[2] == instructions[-1][2]
        destinations = {rva: i for i, rva in enumerate(dict.fromkeys(targets), 10)}
        target_blocks = tuple(destinations[targets[row.indices[0]]] for row in ranked)
        profiles = tuple(TargetProfile(row.count, row.misses, len(row.indices)) for row in ranked)
        by_block = dict(zip(target_blocks, profiles, strict=True))
        previous = tuple(ProfiledEdge(0, block, by_block[block].count, by_block[block].misses) for block in destinations.values())
        mode = "target" if by_target else "index"
        self.totals["selected_input_cases"] += 1
        for relative in ((False, True) if by_target else (False,)):
            builder = self.target_builder if by_target else self.index_builder
            built = (self.build_target_guards(transfer, index, selected, relative) if by_target else
                     build_index_guards(builder, transfer, index, selected))
            assert tuple(label for label, _ in built) == (0, *builder.labels)
            assert built[-1][1] == (builder.instruction(SOURCE),)
            generated = tuple(range(1, len(built)))
            actual = self.cfg.jump_layout(block_count, profiles, target_blocks, generated, previous, by_target)
            expected = fix_jump_table_promotion_layout(0, block_count, profiles, target_blocks, generated, previous, by_target=by_target)
            assert actual == expected
            assert self.cfg.membership_growths == int(len(previous) > 2)
            counts = {0: actual.source_count, **dict(zip(actual.inserted_blocks, actual.block_counts, strict=True))}
            scheduled = compare_pop_order(self.heap, (0, *actual.inserted_blocks), counts)
            self.totals.update(builds=1, guards=len(generated), fallback_edges=len(actual.fallback_edges),
                               guard_edges=len(actual.guard_edges), heap_pops=len(scheduled),
                               expanded_successor_sets=self.cfg.membership_growths)
            self.totals[mode] += 1
            snapshot = dict(mode=mode, relative=relative, actual_index=index, source_offset=transfer[2], block_count=block_count,
                            original_destinations=destinations, selected=[row.indices for row in selected],
                            guard_opcodes=[tuple(row[0] for row in code) for _, code in built], layout=asdict(actual), scheduled=scheduled)
            self.digest.update(repr(snapshot).encode("ascii"))
            self.witnesses.setdefault(f"{mode}_{relative}_{len(generated)}_{len(destinations)}", snapshot)


def compare(image):
    replay = DecodedJumpGuards(image)
    selection = compare_selection(image, on_selection=replay.replay)["totals"]
    assert replay.totals["index"] == selection["by_index_accepts"]
    assert replay.totals["target"] == 2 * selection["by_target_accepts"]
    return dict(totals=dict(replay.totals), witnesses=replay.witnesses, result_sha256=replay.digest.hexdigest())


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
    _, ranges = observe_instruction_ranges(args.dll, image, SET_CODE)
    result = dict(sha256=digest, ranges=ranges, components=["decoded-jump-selection.json", "icp-index-vector.json", "icp-jump-targets.json", "icp-jump-cfg.json"],
                  fixtures=["actual selected symbol and index groups and decoded index register",
                            "target mode supplied with an available scratch register",
                            "native generated block count and original successor profiles copied into standalone CFG repair"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
