import unittest

from ibot.reference.vector_counter_uses import check_counter_uses, exit_comparisons
from ibot.reference.vector_induction import InductionFunction
from ibot.reference.vector_lift_operands import LiftedOperands
from ibot.reference.vector_lift_uses import register_use_graph
from ibot.reference.vector_lift_values import Value, function_value, initial_value_graph, recover_value_graph
from ibot.reference.x86_shortening import Instruction


class VectorCounterUseTest(unittest.TestCase):
    def test_exit_scan_finds_the_nearest_earlier_compare_for_each_outside_edge(self):
        codes = ("CMP32rr", "CMP64rr", "TEST64rr", "JCC_1")
        rows = [(), [Instruction(op, 0, i, ()) for i, op in enumerate(codes)], [Instruction("CMP32rr", 0, 0, ())]]
        function = InductionFunction({}, rows, ())
        edges = ((1,), (2, 3, 4), (4,))
        opcodes = {"CMP32rr": 0x4E6, "CMP64rr": 0x509, "TEST64rr": 6000, "JCC_1": 2000}
        found = exit_comparisons(10, (1, 2), edges, function, {(1, 3)}, opcodes)
        self.assertEqual(found, (function_value(10, Value("instruction", 1, 1)),) * 2)

    def test_any_recognized_update_is_an_allowed_counter_user(self):
        def row(name, *operands):
            return Instruction(name, 0, 0, operands)
        a, b = (1, 51), (1, 54)
        rows = [(row("XOR64rr", a, a, a), row("XOR64rr", b, b, b)),
                (row("MOV64rm"), row("ADD64rm", b, b, a, (2, 1), (1, 0), (2, 0), (1, 0)),
                 row("INC64r", a, a), row("CMP64rr")), ()]
        ops = {0: [(0, LiftedOperands(51, 51, (), (51, 51))), (1, LiftedOperands(54, 54, (), (54, 54)))],
               1: [(0, LiftedOperands(8, 8, (), (51,))), (1, LiftedOperands(54, 54, (), (54, 51))),
                   (2, LiftedOperands(51, 51, (), (51,))), (3, LiftedOperands(0, 0, (28,), (51,)))], 2: []}
        parents = ((), (0, 1), (1,))
        first = initial_value_graph((0, 1, 2), parents, {0}, 60, ops)
        blocks, _ = recover_value_graph(first, parents, {0}, ops)
        functions = {10: InductionFunction(blocks, rows, ())}
        uses = register_use_graph({10: (blocks, blocks[2].exit)})
        def value(kind, i):
            return function_value(10, Value(kind, 1, i))
        def check(indices):
            return check_counter_uses(10, (1,), functions, uses, {"ADD64rm": 0x250}, indices, (value("instruction", 3),))
        accepted = check({value("instruction", 0): value("merge", 51)})
        self.assertEqual(accepted.counters, {value("merge", 51), value("merge", 54)})
        self.assertEqual(accepted.updates, {value("instruction", 1), value("instruction", 2)})
        rejected = check({})
        self.assertEqual((rejected.reason, rejected.counters, rejected.updates), ("counter_read", set(), set()))
