import unittest

from ibot.reference.vector_call_outputs import CallOutputDecision, Consumer, check_call_outputs


class VectorCallOutputsTest(unittest.TestCase):
    def test_shared_definitions_and_visitation_order(self):
        first = {51: 100, 54: 101, 247: 102}
        second = {51: 200, 54: 201, 247: 202}
        inside = Consumer(10, 1)
        uses = {100: [inside, inside], 101: [inside], 202: [inside]}
        arguments = dict(caller=10, loop_blocks={1})
        self.assertEqual(check_call_outputs([1, 2, 1], {1: first, 2: second}, uses, **arguments),
                         CallOutputDecision(True, (2, 1, 2)))
        uses[102] = [Consumer(20, 0)]  # A second caller consumes the same callee definition.
        self.assertEqual(check_call_outputs([2, 1, 1], {1: first, 2: second}, uses, **arguments),
                         CallOutputDecision(False, (1, 3)))

    def test_outside_use_and_nonreturn_value_stop_before_count(self):
        returns = {51: 100, 54: 101}
        outside = {100: [Consumer(10, 2)]}
        self.assertEqual(check_call_outputs([1], {1: returns}, outside, caller=10, loop_blocks={1}),
                         CallOutputDecision(False, ()))
        helper_use = {110: [Consumer(1, 0)]}
        self.assertEqual(check_call_outputs([1], {1: {**returns, 53: 110}}, helper_use, caller=10, loop_blocks={1}),
                         CallOutputDecision(False, ()))
        self.assertEqual(check_call_outputs([1], {1: returns}, {}, caller=10, loop_blocks={1}),
                         CallOutputDecision(True, (0,)))


if __name__ == "__main__":
    unittest.main()
