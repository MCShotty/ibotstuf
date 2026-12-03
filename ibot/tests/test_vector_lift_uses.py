import unittest

from ibot.reference.vector_call_outputs import CallOutputDecision
from ibot.reference.vector_exit_values import ExitPhi, function_exit_values
from ibot.reference.vector_lift_operands import LiftedOperands
from ibot.reference.vector_lift_uses import register_use_graph
from ibot.reference.vector_lift_values import Value, function_value, initial_value_graph, resolved_call
from ibot.reference.vector_uses import terminal_consumers


class LiftedRegisterUseTest(unittest.TestCase):
    def test_two_callee_exits_forward_their_uses_into_the_caller(self):
        write = LiftedOperands(51, 51, (), ())
        helper = initial_value_graph((0, 1, 2), ((), (0,), (0,)), {0}, 388, {0: (), 1: [(0, write)], 2: [(0, write)]})
        outputs = function_exit_values(tuple(helper), {0: (1, 2), 1: (), 2: ()}, {b: v.exit for b, v in helper.items()})
        self.assertIsInstance(outputs[51], ExitPhi)
        imported = resolved_call(10, outputs, helper[0].entry)
        read, call = LiftedOperands(8, 8, (), (51, 51)), LiftedOperands(0, 0, (), ())
        bodies = {0: [(0, call), (1, read), (2, call)], 1: [(0, read)]}
        caller = initial_value_graph((0, 1), ((), (0,)), {0}, 388, bodies, calls={(0, 0): imported, (0, 2): imported})
        graph = register_use_graph({10: (helper, outputs), 20: (caller, caller[1].exit)})
        expected = {function_value(20, Value("instruction", 0, 1)), function_value(20, Value("instruction", 1, 0))}
        for block in (1, 2):
            producing_move = function_value(10, Value("instruction", block, 0))
            self.assertEqual(terminal_consumers(producing_move, graph.values), expected)
        self.assertEqual(graph.call_outputs((10, 10), caller=20, loop_blocks={0}), CallOutputDecision(False, ()))
        self.assertEqual(graph.call_outputs((10, 10), caller=20, loop_blocks={0, 1}), CallOutputDecision(True, (1, 1)))

    def test_internal_use_of_nonreturn_register_rejects_its_calls(self):
        body = [(0, LiftedOperands(2, 2, (), ())), (1, LiftedOperands(3, 3, (), (2,)))]
        helper = initial_value_graph((0,), ((),), {0}, 388, {0: body})
        caller = initial_value_graph((0,), ((),), {0}, 388, {0: [(0, LiftedOperands(0, 0, (), ()))]})
        graph = register_use_graph({10: (helper, helper[0].exit), 20: (caller, caller[0].exit)})
        self.assertEqual(graph.call_outputs((10,), caller=20, loop_blocks={0}), CallOutputDecision(False, ()))
