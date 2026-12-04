import unittest

from ibot.reference.decoded_profile_counts import (CountBlock, expand_decoded_ranges, lifted_branch_counts,
                                                   lifted_successor_words)
from ibot.reference.llvm_x86_decode import SourceInstruction
from ibot.reference.profile_records import U64_MAX
from ibot.reference.x86_shortening import Instruction


class DecodedProfileCountsTest(unittest.TestCase):
    def test_paired_terminators_accumulate_counts_and_use_the_last_pc_for_misses(self):
        conditional = SourceInstruction(100, 2, Instruction('JCC_1', 0, 100, ((2, 18), (2, 5))), b'', ())
        jump = SourceInstruction(102, 2, Instruction('JMP_1', 0, 102, ((2, 36),)), b'', ())
        rows = (conditional, jump)
        targets = (120, 140)
        profile = {100: {120: (17, 11)}, 102: {140: (8, 2)}}
        self.assertEqual(lifted_successor_words(rows, targets, profile), ((17, 0), (8, 2)))
        profile[102][120] = (4, 3)
        self.assertEqual(lifted_successor_words(rows, targets, profile), ((21, 3), (8, 2)))

    def test_incomplete_ranges_discard_the_whole_path(self):
        blocks = (
            CountBlock(0x100, 0x104, 0x102, (0x104,), 0),
            CountBlock(0x104, 0x108, 0x106, (0x108, 0x110), 1),
            CountBlock(0x108, 0x10C, 0x10A, (), 7),
            CountBlock(0x110, 0x114, 0x112, (), 0),
        )
        branches = {(0x102, 0x104): U64_MAX, (0x106, 0x110): 3}
        ranges = ((0x101, 0x109, 2), (0x101, 0x112, 100), (0x10E, 0x112, 100))
        committed, edges, counts = expand_decoded_ranges(blocks, branches, ranges)
        self.assertEqual(committed, ((0x102, 0x104, 2), (0x106, 0x108, 2)))
        self.assertEqual(edges, ((1,), (2, 3), (), ()))
        self.assertEqual(counts, (1, 5, 7, 3))

    def test_discovery_scores_every_switch_slot_before_deduplicating_targets(self):
        blocks = (CountBlock(1, 3, 2, (3, 4, 4, 5, 5), 13),
                  CountBlock(3, 4, 3, (), 0), CountBlock(4, 5, 4, (), 0), CountBlock(5, 6, 5, (), 0))
        branches = {(2, 3): 4, (2, 4): 4, (2, 5): 5}
        _, edges, counts = expand_decoded_ranges(blocks, branches, ())
        self.assertEqual(edges[0], (4, 4, 4, 5, 5))
        self.assertEqual(counts, (22, 4, 4, 5))

    def test_lifted_counts_repair_each_known_edge_after_incoming_flow(self):
        blocks = (
            CountBlock(1, 2, 1, (2, 3, 4), 0), CountBlock(2, 3, 2, (1, 3), 0),
            CountBlock(3, 4, 3, (), 0), CountBlock(4, 5, 4, (), U64_MAX),
        )
        # Block 1 takes the largest of its incoming and outgoing edges. The seed for
        # block 3 wraps when its two incoming edges are added, then receives their floor.
        weights = ((9, 5, U64_MAX), (12, U64_MAX - 3), (), ())
        self.assertEqual(lifted_branch_counts(blocks, weights, {1: 3, 2: 0, 3: 0, 4: U64_MAX}),
                         {1: 12, 2: U64_MAX - 3, 3: U64_MAX - 3, 4: U64_MAX})
