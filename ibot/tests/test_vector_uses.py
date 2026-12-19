import unittest

from ibot.reference.vector_uses import ValueUses, terminal_consumers


class VectorUsesTest(unittest.TestCase):
    def test_forwarding_diamond_cycle_and_duplicate_operand(self):
        values = {0: ValueUses((1, 2)), 1: ValueUses((2, 3, 3), forwarding=True, attached=False),
                  2: ValueUses((1, 3, 4), forwarding=True, ignored_use=True), 3: ValueUses((5,)),
                  4: ValueUses(ignored_use=True), 5: ValueUses()}
        self.assertEqual(terminal_consumers(0, values), {3})
        self.assertEqual(terminal_consumers(3, values), {5})

    def test_self_use_terminal_and_forwarding_only_cycle(self):
        values = {0: ValueUses((0,)), 1: ValueUses((2,), forwarding=True),
                  2: ValueUses((1, 3), forwarding=True), 3: ValueUses(attached=False)}
        self.assertEqual(terminal_consumers(0, values), {0})
        self.assertEqual(terminal_consumers(1, values), set())


if __name__ == "__main__":
    unittest.main()
