import unittest

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.late_vector_screen import DEVECTOR, REVECTOR, loop_checks, loop_peak
from ibot.reference.x86_shortening import Instruction


class LateVectorScreenTests(unittest.TestCase):
    def test_backedge_from_a_new_block_after_dom_tree_construction(self):
        row = Instruction('NOOP', 0, 0, ())

        def block(label, count, targets):
            edges = tuple(Edge(target, EdgeKind.JUMP, 1) for target in targets)
            return DecodedBlock(label, (row,), count, edges)

        blocks = (block(10, 9, (20,)), block(20, 9, (30,)), block(30, 9, (20, 40)), block(40, 1, ()))
        fn = DecodedFunction(10, blocks, (10, 20, 30, 40), 9)
        fresh = loop_checks({100: fn})
        check = (100, 1, 2, 0, 9, 'sample_threshold')
        self.assertEqual(fresh[DEVECTOR], {check: 2})
        self.assertEqual(fresh[REVECTOR], {check: 1})
        early_parents = {100: {10: None, 20: 10, 40: 20}}
        cached = loop_checks({100: fn}, early_parents)
        self.assertEqual(cached, {DEVECTOR: {}, REVECTOR: {}})

    def test_running_peak_compares_full_input_then_retains_its_low_word(self):
        self.assertEqual(loop_peak((30_000, 1 << 32 | 7, 20)), 20)
        self.assertEqual(loop_peak((1 << 32 | 7, 30_000)), 30_000)
