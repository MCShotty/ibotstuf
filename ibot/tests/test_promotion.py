import unittest

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import (
    IndexGuard, IndexPromotion, ProfiledEdge, TargetPrefix, TargetProfile, TargetWeights, block_admits_promotion,
    fix_call_promotion_layout, fix_jump_table_promotion_layout, frequency_prefix, immediate_promotion_operands, mispredict_prefix,
    jump_table_options_allow_promotion, plan_index_promotion, scale_target_profiles, select_jump_table_register,
    trial_target_count,
)


class IndexPromotionTests(unittest.TestCase):
    def test_preserves_case_order_and_filters_fetches_by_source_identity(self):
        targets = ((20, -128), (20, -128), (30, 128))
        self.assertEqual(
            plan_index_promotion(121, targets, (2, 1, 3, 1, 2), 1),
            IndexPromotion(
                (IndexGuard(20, -128, "CMP64ri8"), IndexGuard(20, -128, "CMP64ri8"),
                 IndexGuard(30, 128, "CMP64ri32")),
                (2, 3, 2, 1),
            ),
        )

    def test_an_invalid_case_discards_the_whole_plan(self):
        for value in (-((1 << 31) + 1), 1 << 31):
            with self.subTest(value=value):
                self.assertIsNone(plan_index_promotion(121, ((20, 0), (30, value)), (2,), 1))

    def test_empty_index_vector_builds_the_fallback_when_the_register_is_present(self):
        self.assertEqual(plan_index_promotion(121, (), (2, 1), 1), IndexPromotion((), (2, 1)))
        self.assertIsNone(plan_index_promotion(0, (), (2, 1), 1))


class ImmediatePromotionTests(unittest.TestCase):
    def test_numeric_comparisons_require_a_sign_extended_32_bit_value(self):
        endpoints = ((0, -(1 << 31)), (0, (1 << 31) - 1))
        self.assertEqual(immediate_promotion_operands(endpoints), endpoints)
        for value in (-(1 << 31) - 1, 1 << 31, (1 << 32) - 1):
            with self.subTest(value=value):
                self.assertIsNone(immediate_promotion_operands((*endpoints, (0, value))))

    def test_symbolic_operand_ignores_the_numeric_transfer_address(self):
        self.assertEqual(immediate_promotion_operands(((20, 1 << 35),)), ((20, 0),))

    def test_paired_method_targets_supply_the_comparison_expression(self):
        targets = ((20, 1 << 34), (0, -(1 << 34)))
        methods = ((30, -4096), (40, 1 << 32))
        self.assertEqual(immediate_promotion_operands(targets, methods), methods)


class JumpTableRegisterTests(unittest.TestCase):
    def test_reuses_the_original_index_and_retains_the_mode(self):
        for mode in (False, True):
            self.assertEqual(select_jump_table_register(121, (), (), (51, 121), by_target=mode), (121, mode))

    def test_skips_operand_and_live_registers_in_class_order(self):
        self.assertEqual(
            select_jump_table_register(121, (51, 121), (54,), (51, 54, 292, 53), by_target=False),
            (292, True),
        )

    def test_exhaustion_clears_the_mode_and_register(self):
        self.assertEqual(select_jump_table_register(121, (51,), (54, 121), (51, 54, 121), by_target=True), (0, False))

    def test_target_mode_needs_both_options_when_selection_exhausts_registers(self):
        for target in (False, True):
            for memory in (False, True):
                options = dict(allow_by_target=target, allow_by_memory=memory)
                self.assertTrue(jump_table_options_allow_promotion(by_target=False, scratch_register=54, **options))
                self.assertEqual(jump_table_options_allow_promotion(by_target=True, scratch_register=54, **options), target)
                self.assertEqual(jump_table_options_allow_promotion(by_target=True, scratch_register=0, **options),
                                 target and memory)


class PromotionTargetTests(unittest.TestCase):
    def test_block_minimum_and_limit(self):
        self.assertFalse(block_admits_promotion(UNKNOWN_COUNT))
        self.assertFalse(block_admits_promotion(99))
        self.assertTrue(block_admits_promotion(100))
        self.assertTrue(block_admits_promotion(UNKNOWN_COUNT, 0))
        self.assertEqual(trial_target_count(5), 3)
        self.assertEqual(trial_target_count(5, override=4), 4)
        self.assertEqual(trial_target_count(5, general_limit=0), 5)

    def test_frequency_uses_total_and_remaining_with_inclusive_cutoffs(self):
        equal_remaining = tuple(TargetProfile(count, 1) for count in (50, 30, 20))
        self.assertEqual(frequency_prefix(equal_remaining, 100, 3, 30, 50), TargetPrefix(2, 2))
        below_remaining = tuple(TargetProfile(count, 1) for count in (40, 35, 25))
        self.assertEqual(frequency_prefix(below_remaining, 100, 3, 30, 50), TargetPrefix(0, 0))
        below_total = tuple(TargetProfile(count, 1) for count in (80, 12, 8))
        self.assertEqual(frequency_prefix(below_total, 100, 3, 30, 50), TargetPrefix(1, 1))

    def test_index_loop_stops_at_first_record_with_multiple_indices(self):
        targets = (TargetProfile(40, 3, 1), TargetProfile(30, 6, 2), TargetProfile(30, 1, 1))
        self.assertEqual(frequency_prefix(targets, 100, 3, 5, 30), TargetPrefix(3, 10))
        self.assertEqual(
            frequency_prefix(targets, 100, 3, 5, 30, by_target=False), TargetPrefix(1, 3),
        )

    def test_mispredict_path_stops_at_threshold_and_rejects_undercoverage(self):
        targets = (TargetProfile(60, 7), TargetProfile(30, 3), TargetProfile(10, 0))
        self.assertEqual(mispredict_prefix(targets, 100, 3, 10), TargetPrefix(2, 10))
        self.assertEqual(mispredict_prefix(targets, 100, 1, 10), TargetPrefix(0, 0))
        self.assertEqual(mispredict_prefix(targets, 100, 3, 0), TargetPrefix(0, 0))

    def test_index_weights_round_raw_up_and_scaled_down(self):
        targets = (TargetProfile(10, 5, 3), TargetProfile(21, 2))
        self.assertEqual(scale_target_profiles(80, targets, by_target=False), (
            TargetWeights(4, 2, 8, 4), TargetWeights(4, 2, 8, 4),
            TargetWeights(4, 2, 8, 4), TargetWeights(21, 2, 54, 5),
        ))

    def test_call_continuation_gets_full_source_count_and_moves_after_first_direct_call(self):
        targets = (TargetProfile(60, 20), TargetProfile(30, 10), TargetProfile(10, 2))
        result = fix_call_promotion_layout(0, 101, targets, (1, 2, 3, 4, 5))
        self.assertEqual(result.inserted_blocks, (1, 5, 2, 3, 4))
        self.assertEqual(result.block_counts, (60, 101, 41, 30, 11))
        self.assertEqual(result.continuation, 5)
        self.assertEqual(result.added_edges, (
            ProfiledEdge(0, 2, 41, 0), ProfiledEdge(0, 1, 60, 20),
            ProfiledEdge(1, 5, 60, 0), ProfiledEdge(2, 4, 11, 0),
            ProfiledEdge(2, 3, 30, 10), ProfiledEdge(3, 5, 30, 0),
            ProfiledEdge(4, 5, 11, 0),
        ))

    def test_tail_call_has_only_guards_direct_calls_and_indirect_fallback(self):
        targets = (TargetProfile(80, 6), TargetProfile(20, 1))
        result = fix_call_promotion_layout(0, 50, targets, (1, 2), tail=True)
        self.assertEqual(result.inserted_blocks, (1, 2))
        self.assertEqual(result.block_counts, (40, 10))
        self.assertIsNone(result.continuation)
        self.assertEqual(result.added_edges, (ProfiledEdge(0, 2, 10, 0), ProfiledEdge(0, 1, 40, 3)))

    def test_jump_table_subtracts_repeated_raw_shares_from_first_matching_edge(self):
        targets = (TargetProfile(10, 5, 3), TargetProfile(21, 2))
        previous = (ProfiledEdge(0, 10, 11, 7), ProfiledEdge(0, 10, 40, 9))
        observed = fix_jump_table_promotion_layout(
            0, 80, targets, (10, 10), (1, 2, 3), previous, by_target=False,
        )
        self.assertEqual(observed.block_counts, (72, 64, 56))
        self.assertEqual(observed.guard_edges[:2], (
            ProfiledEdge(0, 10, 8, 4), ProfiledEdge(0, 1, 72, 0),
        ))
        self.assertEqual(observed.fallback_edges, (
            ProfiledEdge(3, 10, 0, 1), ProfiledEdge(3, 10, 40, 9),
        ))

    def test_jump_table_replaces_unknown_block_count_with_known_zero(self):
        observed = fix_jump_table_promotion_layout(
            0, UNKNOWN_COUNT, (TargetProfile(4, 2),), (10,), (1,),
            (ProfiledEdge(0, 10, 4, 2),),
        )
        self.assertEqual(observed.source_count, 0)
        self.assertEqual(observed.block_counts, (0,))
        self.assertEqual(observed.fallback_edges, (ProfiledEdge(1, 10, 0, 0),))
