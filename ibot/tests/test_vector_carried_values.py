import unittest

from ibot.reference.vector_carried_values import check_carried_values
from ibot.reference.vector_induction import InductionFunction
from ibot.reference.vector_lift_uses import register_use_graph
from ibot.reference.vector_lift_values import BlockValues, CallDefinition, Value, function_value
from ibot.reference.vector_loop_filter import filter_selected_loop


class VectorCarriedValuesTest(unittest.TestCase):
    def test_merge_needs_a_local_definition_and_a_local_terminal_user(self):
        caller, helper = 10, 20
        seed = Value("entry", -1, 0)
        fallback = CallDefinition(1, 2, 51)
        imported = function_value(helper, Value("instruction", 1, 0))
        carried, foreign, equal = (Value("merge", 1, r) for r in (51, 52, 53))
        merges = {51: (seed, fallback), 52: (imported, seed), 53: (fallback, fallback)}
        loop = BlockValues((), (), merges, {3: (foreign, equal)}, False)
        exit_block = BlockValues((), (), {}, {0: (carried,)}, False)
        blocks = {1: loop, 2: exit_block}
        model = {caller: InductionFunction(blocks, (), ())}
        root = function_value(caller, carried)
        other = function_value(caller, foreign)

        def check(counters=()):
            uses = register_use_graph({caller: (blocks, ())})
            self.assertTrue(uses.values[function_value(caller, fallback)].attached)
            return check_carried_values(caller, (1,), model, uses, counters)

        result = check()
        self.assertIsNone(result.rejected)
        self.assertEqual(result.queries, (("definitions", other), ("definitions", root), ("uses", root)))
        loop.reads[4] = (carried,)
        self.assertEqual(check().rejected, root)
        exempt = check({root})
        self.assertIsNone(exempt.rejected)
        self.assertEqual(exempt.queries, (("definitions", other),))

    def test_first_rejection_stops_before_counter_discovery(self):
        uses = register_use_graph({})
        result = filter_selected_loop(1, (2,), {}, uses, invariant_bases=False, opcode_ids={}, indices={},
                                      comparisons=(), bodies={}, calls={})
        self.assertEqual(result.returns, (("memory_bases", 0),))
        self.assertFalse(result.survives)
        self.assertIsNone(result.counters)
