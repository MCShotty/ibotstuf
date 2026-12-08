import unittest

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_call_promotion import OFFSET_TAG, annotation_value, set_annotation
from ibot.reference.decoded_jump_promotion import (
    JumpTableTarget, pic_frequency_prefixes, rank_jump_table_targets,
    rewrite_jump_table_indices, rewrite_jump_table_target_slots, selected_index_guards,
)
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.indirect_call_module import BoundIndexJump, PromotionTags, SourceCall, promote_module_calls
from ibot.reference.promotion import JUMP_TABLE_SCRATCH_REGISTERS, CallProfileEntry, PromotionOptions, TargetPrefix
from ibot.reference.x86_shortening import Instruction


class MixedModulePromotionTests(unittest.TestCase):
    tags = PromotionTags(0x70, 0x71, 0x72, 0x73, 0x74)
    jump = Instruction("JMP64r", 0, 32, ((1, 51),))
    call = set_annotation(Instruction("CALL64r", 0, 16, ((1, 119),)), tags.call_profile, 5)

    def test_miss_selection_can_reach_a_target_after_the_frequency_cutoff(self):
        source = DecodedFunction(10, (DecodedBlock(10, (self.call,), 100),), (10,), 100)
        entries = (CallProfileEntry(500, 0, 70, 0), CallProfileEntry(501, 0, 20, 8), CallProfileEntry(502, 0, 10, 9))
        for use_misses, length in ((False, 0), (True, 2)):
            with self.subTest(use_mispredicts=use_misses):
                options = PromotionOptions(use_mispredicts=use_misses, minimum_miss_percent=8)
                result = promote_module_calls({1: source}, {5: entries}, self.tags, options=options)
                self.assertEqual(result.targets[SourceCall(1, 10, 0)], entries[:length])
                row, = (r for block in result.functions[1].blocks for r in block.code if r.opcode == 'CALL64r')
                self.assertEqual(annotation_value(row, self.tags.by_target_or_index), None if use_misses else 0)

    def test_miss_selector_preserves_the_register_mode_until_the_target_guard_gate(self):
        edges = (Edge(20, EdgeKind.INDIRECT, 90, 9), Edge(30, EdgeKind.INDIRECT, 10, 0))
        blocks = (DecodedBlock(10, (self.jump,), 100, edges, True), DecodedBlock(20, (), 90), DecodedBlock(30, (), 10))
        fn = DecodedFunction(10, blocks, (10, 20, 30), 100)
        bound = {(1, 32): BoundIndexJump((20, 30), 54)}
        full = set(JUMP_TABLE_SCRATCH_REGISTERS)
        for live, use_misses, guards in ((full, True, 1), (full - {125}, True, 0), (full - {54, 125}, True, 1),
                                         (full | {28}, True, 0), (full - {125}, False, 1)):
            with self.subTest(live=live, use_misses=use_misses):
                options = PromotionOptions(site_percentage=0, minimum_miss_percent=1, use_mispredicts=use_misses,
                                           general_limit=1)
                result = promote_module_calls({1: fn}, {}, self.tags, options=options, index_jumps=bound,
                                              jump_live_out=lambda _fn, _label: live)
                self.assertEqual(len(result.generated.get(SourceCall(1, 10, 0), ())), guards)

    def test_frequency_options_apply_to_calls_and_tables_at_their_respective_cutoffs(self):
        edges = (Edge(20, EdgeKind.INDIRECT, 7, 0), Edge(30, EdgeKind.INDIRECT, 3, 0))
        blocks = (DecodedBlock(10, (self.jump,), 10, edges, True),
                  DecodedBlock(20, (), 7), DecodedBlock(30, (), 3), DecodedBlock(40, (self.call,), 20))
        source = DecodedFunction(10, blocks, (10, 20, 30, 40), 30)
        profiles = {5: (CallProfileEntry(500, 0, 12, 0), CallProfileEntry(501, 0, 8, 0))}
        bound = {(1, 32): BoundIndexJump((20, 30), 54)}
        for minimum, table_guards in ((10, 1), (11, 0)):
            with self.subTest(minimum=minimum):
                options = PromotionOptions(site_percentage=0, minimum_block_count=minimum, general_limit=1,
                                           call_limit=2, call_total_percent=40, call_remaining_percent=60,
                                           jump_table_total_percent=30, jump_table_remaining_percent=70)
                out = promote_module_calls({1: source}, profiles, self.tags, options=options, index_jumps=bound)
                self.assertIsNone(out.selection.budget)
                self.assertEqual(out.targets[SourceCall(1, 40, 0)], profiles[5])
                self.assertEqual(len(out.generated.get(SourceCall(1, 10, 0), ())), table_guards)

    def test_shared_destination_can_spend_the_budget_without_emitting_a_guard(self):
        table = {(1, 32): BoundIndexJump((20, 20), 54)}
        for count, should_promote in ((100, False), (101, True)):
            with self.subTest(call_count=count):
                traffic = 10000 - count
                blocks = (DecodedBlock(10, (self.jump,), traffic, (Edge(20, EdgeKind.INDIRECT, traffic, 0),)),
                          DecodedBlock(20, (), traffic), DecodedBlock(30, (self.call,), count))
                source = DecodedFunction(10, blocks, (10, 20, 30), 10000)
                out = promote_module_calls({1: source}, {5: (CallProfileEntry(500, 0, count, 0),)},
                                           self.tags, index_jumps=table)
                self.assertEqual(out.selection.budget, 9900)
                self.assertEqual(SourceCall(1, 30, 0) in out.generated, should_promote)
                self.assertNotIn(SourceCall(1, 10, 0), out.generated)

    def test_promoted_call_moves_the_following_table_to_its_continuation(self):
        fetch = Instruction("MOVSX64rm32", 0, 24, ())
        edges = (Edge(20, EdgeKind.INDIRECT, 70, 0), Edge(30, EdgeKind.INDIRECT, 30, 0))
        blocks = (DecodedBlock(10, (self.call, fetch, self.jump), 100, edges, True),
                  DecodedBlock(20, (), 70), DecodedBlock(30, (), 30))
        source = DecodedFunction(10, blocks, (10, 20, 30), 100)
        out = promote_module_calls({1: source}, {5: (CallProfileEntry(500, 0, 100, 0),)}, self.tags,
                                   percentage=50, index_jumps={(1, 32): BoundIndexJump((20, 30), 54, (24,))})
        self.assertEqual(len(out.selection.marked), 2)
        continuation = out.generated[SourceCall(1, 10, 0)][-1]
        guards = out.generated[SourceCall(1, 10, 2)]
        self.assertEqual(len(guards), 2)
        result = {b.label: b for b in out.functions[1].blocks}
        self.assertEqual([r.opcode for r in result[continuation].code], ["CMP64ri8", "JCC_1"])
        self.assertEqual([r.opcode for r in result[guards[-1]].code], ["MOVSX64rm32", "JMP64r"])


class JumpIndexRewriteTests(unittest.TestCase):
    def test_miss_selection_finishes_the_shared_index_group_that_reaches_the_requested_count(self):
        ranked = (JumpTableTarget(10, (0, 7), 51, 1), JumpTableTarget(20, (1,), 25, 5),
                  JumpTableTarget(30, (2,), 12, 12))
        for threshold, expected in ((0, (0, 0)), (1, (1, 2)), (6, (1, 2)), (7, (2, 3)), (19, (0, 0))):
            with self.subTest(threshold=threshold):
                options = PromotionOptions(use_mispredicts=True, minimum_miss_percent=threshold)
                self.assertEqual(selected_index_guards(ranked, 100, options), expected)

    def setUp(self):
        jump = set_annotation(Instruction("JMP64r", 3, 19, ((1, 51),)), OFFSET_TAG, 27)
        rows = (set_annotation(Instruction("LEA64r", 0, 10, ()), OFFSET_TAG, 3), Instruction("MOV32rr", 0, 12, ()),
                Instruction("MOVSX64rm32", 0, 14, ()), Instruction("ADD64rr", 0, 17, ()), jump)
        edges = (Edge(30, EdgeKind.INDIRECT, 2, 0), Edge(20, EdgeKind.INDIRECT, 8, 2))
        blocks = (DecodedBlock(10, rows, 10, edges, True), DecodedBlock(20, (), 8), DecodedBlock(30, (), 2))
        self.source = DecodedFunction(10, blocks, (10, 30, 20), 10)
        self.ranked = (JumpTableTarget(20, (0, 2), 8, 2), JumpTableTarget(30, (1,), 2, 0))

    def test_delays_only_selected_fetch_rows_and_preserves_fallback_edge_order(self):
        moved = rewrite_jump_table_indices(self.source, 10, self.ranked, 1, (40, 50),
                                           index_register=54, fetch_rows=(0, 2, 3))
        self.assertEqual([b.label for b in moved.blocks], [10, 40, 50, 20, 30])
        self.assertEqual(moved.layout, (10, 40, 50, 30, 20))
        first, second, fallback = moved.blocks[:3]
        self.assertEqual(first.code[0], self.source.blocks[0].code[1])
        self.assertEqual([b.count for b in (first, second, fallback)], [10, 6, 2])
        for guard, index in ((first, 0), (second, 2)):
            compare, branch = guard.code[-2:]
            self.assertEqual((compare.opcode, compare.operands[:2], compare.location), ("CMP64ri8", ((1, 54), (2, index)), 19))
            self.assertEqual((branch.opcode, branch.operands[:2]), ("JCC_1", ((5, 20), (2, 4))))
            self.assertEqual(guard.successors[0], Edge(20, EdgeKind.TAKEN, 4, 1))
            self.assertFalse(guard.dynamic_branch)
        self.assertTrue(fallback.dynamic_branch)
        self.assertEqual([r.location for r in fallback.code], [10, 14, 17, 19])
        self.assertEqual([annotation_value(r, OFFSET_TAG) for r in fallback.code], [3, None, None, 27])
        self.assertEqual(fallback.successors, (Edge(30, EdgeKind.INDIRECT, 2, 0), Edge(20, EdgeKind.INDIRECT, 0, 0)))

    def test_unencodable_case_leaves_the_original_graph_intact(self):
        ranked = (JumpTableTarget(20, (1 << 31,), 8, 0), self.ranked[1])
        self.assertIs(rewrite_jump_table_indices(self.source, 10, ranked, 1, (40,), index_register=54), self.source)

    def test_shared_label_keeps_one_profile_and_indices_keep_their_table_positions(self):
        profiles = {20: (40, 9), 30: (40, 0), 40: (40, 1)}
        ranked = rank_jump_table_targets((20, 30, 99, 20, 40), profiles)
        self.assertEqual(ranked, [JumpTableTarget(40, (4,), 40, 1), JumpTableTarget(30, (1,), 40, 0),
                                  JumpTableTarget(20, (0, 3), 40, 9)])

    def test_qualifying_shared_target_restarts_at_the_first_target(self):
        single = JumpTableTarget(10, (1,), 50, 4)
        shared = JumpTableTarget(20, (0, 7), 14, 3)
        cold = JumpTableTarget(30, (2,), 9, 2)
        self.assertEqual(pic_frequency_prefixes((single, shared, cold), 100), (TargetPrefix(1, 4),))
        at_cutoff = (single, shared._replace(count=15), cold)
        self.assertEqual(pic_frequency_prefixes(at_cutoff, 100), (TargetPrefix(1, 4), TargetPrefix(2, 7)))
        self.assertEqual(pic_frequency_prefixes(at_cutoff, 100, override=1), (TargetPrefix(1, 4),))

    def test_target_slot_compares_the_loaded_address_once_for_all_indices(self):
        moved = rewrite_jump_table_target_slots(self.source, 10, self.ranked, (60,), (40,))
        guard, fallback = moved.blocks[:2]
        self.assertEqual(guard.code[:-2], self.source.blocks[0].code[:-1])
        compare = guard.code[-2]
        self.assertEqual(compare.opcode, "CMP64rm")
        self.assertEqual(compare.operands[:6], ((1, 51), (1, 58), (2, 1), (1, 0), (5, 60), (1, 0)))
        self.assertEqual(guard.successors, (Edge(20, EdgeKind.TAKEN, 8, 2), Edge(40, EdgeKind.FALLTHROUGH, 2, 0)))
        self.assertEqual(fallback.code, self.source.blocks[0].code[-1:])
        self.assertEqual(fallback.successors, (Edge(30, EdgeKind.INDIRECT, 2, 0), Edge(20, EdgeKind.INDIRECT, 0, 0)))
