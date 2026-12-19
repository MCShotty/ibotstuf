"""Attach native branch profiles to decoded switch destinations and select promotion guards."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.profile_records import BRANCH, U64_MAX, attach_section
from ibot.reference.promotion import TargetProfile, block_admits_promotion, frequency_prefix
from .audit_intel_decoded_jump_labels import compare as compare_labels
from .audit_intel_decoded_jump_tables import BASE, DESTINATION_OFFSETS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_icp_jump_candidates import TARGET_BLOCKS, Group, JumpCandidateProbe, reference_grouped, reference_ranking
from .audit_intel_icp_jump_validation import FUNCTION, FUNCTION_SIZE, TABLE
from .audit_intel_icp_targets import BLOCK, DATA, TargetSelectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_package_successor_profiles import SuccessorProfileProbe


PROFILES = (
    ("cold_block", 99, (210, 60, 30), True),
    ("minimum_block_count", 100, (210, 60, 30), True),
    ("repeated_hot_destination", 300, (30, 60, 210), True),
    ("tied_counts", 300, (100, 100, 100), True),
    ("rare_targets", 300, (90, 5, 4), True),
    ("neighboring_branch_profile", 300, (30, 60, 210), False),
    ("no_profile_at_site", 300, (0, 0, 0), True),
    ("unknown_block_count", UNKNOWN_COUNT, (210, 60, 30), True),
)


class SwitchSuccessorProfile(SuccessorProfileProbe):
    def seed_block(self, function, offset, trailing):
        block = super().seed_block(function, offset, trailing)
        instruction, = self.get(block, "Q")
        self.put(instruction, "I", 0x7A7)
        return block


def raw_branches(source, weights, exact):
    origin = FUNCTION - BASE
    source = origin + source + (0 if exact else 1)
    records = []
    for offset, count, misses in zip(DESTINATION_OFFSETS, weights, (2, 5, 11), strict=True):
        if count:
            first = count // 3
            rest = count - first
            records.extend(((0, 0, source, origin + offset, first, min(1, first)),
                            (0, 0, source, origin + offset, rest, min(misses, rest))))
    return tuple(records)


class DecodedJumpSelection:
    def __init__(self, image, on_selection=None):
        self.profile = SwitchSuccessorProfile(image)
        self.collector, self.selector = JumpCandidateProbe(image), TargetSelectorProbe(image)
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()
        self.on_selection = on_selection

    def attach(self, source_offset, destinations, records):
        payload = b"".join(BRANCH.pack(*row) for row in records)
        outgoing, incoming, ranges = self.profile.attach(payload, b"", (BASE,), 0, FUNCTION, FUNCTION_SIZE)
        assert (outgoing, incoming, ranges) == attach_section(records, (), (BASE,), 0, FUNCTION, FUNCTION_SIZE)
        actual = self.profile.edges(FUNCTION, source_offset, None, destinations, ((0, 0),) * len(destinations))
        source = outgoing.get(FUNCTION + source_offset, {})
        assert actual == [source.get(FUNCTION + offset, (0, 0)) for offset in destinations]
        return actual

    def select(self, candidates, count, by_target):
        profiles = tuple(TargetProfile(row.count, row.misses, len(row.indices)) for row in candidates)
        total = sum(row.count for row in candidates) & U64_MAX
        selector = self.selector
        selector.put(BLOCK + 0x98, "Q", count)
        gate = selector.run(0x3533D9, (0x353410, 0x35463F), ((UC_X86_REG_RDX, BLOCK), (UC_X86_REG_R13, DATA)))
        assert (gate == 0x353410) == block_admits_promotion(count)
        if gate == 0x35463F:
            return (), "cold_or_unknown_block"
        selector.seed_targets(profiles, total, 0)
        limit = selector.run(0x35342A, (0x3534A7, 0x35445D), ((UC_X86_REG_RAX, TABLE),))
        assert (limit == 0x35445D) == (not total)
        if limit == 0x35445D:
            return (), "no_weighted_targets"
        trial = selector.machine.reg_read(UC_X86_REG_R13)
        assert trial == min(3, len(candidates))
        prefix = self.selector.frequency(profiles, total, trial, 5, 30, by_target)
        assert prefix == frequency_prefix(profiles, total, trial, 5, 30, by_target=by_target)
        return candidates[:prefix.length], "frequency_prefix"

    def replay(self, transfer, labels, edges, index, fetches, source):
        opcode, flags, offset, operands = transfer
        assert opcode == "JMP64r" and all(source == offset for source, _ in edges)
        targets = tuple(target for _, target in edges)
        symbols = dict(zip(targets, labels, strict=True))
        unique = tuple(symbols)
        blocks = TARGET_BLOCKS[:len(unique)]
        table_operand = (IMMEDIATE, (3 << 56) | TABLE)
        assert table_operand in operands
        marker = operands.index((MARKER, 0))
        instruction = 0x7A7, flags, offset, (*operands[:marker + 1], table_operand)
        assert not self.collector.collect_table(labels, (0,), 0, True, False, False, table_address=TABLE, transfer=instruction)
        self.totals.update(bound_tables=1, pic_option_controls=1)
        for sample, count, weights, exact in PROFILES:
            records = raw_branches(offset, weights, exact)
            profile = self.attach(offset, unique, records)
            by_symbol = dict(zip(symbols.values(), profile, strict=True))
            self.collector.seed_profile(tuple(by_symbol), blocks, tuple((block, *pair) for block, pair in zip(blocks, profile, strict=True)))
            ranked = self.collector.collect_table(labels, (0,), 0, True, True, False, table_address=TABLE, transfer=instruction)
            reference = sorted((Group(label, *by_symbol[label], (slot,)) for slot, label in enumerate(labels)), key=lambda row: row.symbol)
            assert ranked == reference_ranking(reference_grouped(reference))
            self.totals.update(profile_replays=1, raw_records=len(records), ranked_destinations=len(ranked),
                               repeated_destination_groups=sum(len(row.indices) > 1 for row in ranked))
            def describe(groups):
                return tuple((targets[g.indices[0]], g.count, g.misses, g.indices) for g in groups)

            for by_target in (False, True):
                selected, reason = self.select(ranked, count, by_target)
                self.totals.update(selection_runs=1, selected_destinations=len(selected), selected_indices=sum(len(g.indices) for g in selected),
                                   by_target_accepts=bool(selected) and by_target, by_index_accepts=bool(selected) and not by_target)
                self.totals[reason] += 1
                snapshot = dict(sample=sample, location=offset, block_count=count, by_target=by_target, reason=reason,
                                ranked=describe(ranked), selected=describe(selected))
                self.digest.update(repr(snapshot).encode("ascii"))
                key = f"{sample}_{len(targets)}_{len(unique)}_{by_target}"
                self.witnesses.setdefault(key, snapshot)
                if selected and self.on_selection is not None:
                    self.on_selection(instruction, index, count, targets, ranked, selected, by_target, (*fetches, transfer), source)


def compare(image, *, on_selection=None):
    selection = DecodedJumpSelection(image, on_selection=on_selection)
    label_cases = compare_labels(image, on_binding=selection.replay)["totals"]
    assert selection.totals["bound_tables"] == label_cases["tables"]
    return dict(totals=dict(selection.totals), witnesses=selection.witnesses, result_sha256=selection.digest.hexdigest())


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
    result = dict(sha256=digest, components=["decoded-jump-labels.json", "package-successor-profiles.json", "icp-jump-candidates.json"],
                  fixtures=["native table label vectors, transfer location and table annotation copied to the candidate context",
                            "synthetic BTF0 samples at decoded branch offsets and independently supplied block Count",
                            "original Count and Miss attachment, sorting, grouping, and native selector spans"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
