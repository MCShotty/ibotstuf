import unittest

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_call_promotion import OFFSET_TAG, annotation_value, set_annotation
from ibot.reference.decoded_jump_promotion import JumpTableTarget, rewrite_jump_table_indices
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.x86_shortening import Instruction


class JumpIndexRewriteTests(unittest.TestCase):
    def setUp(self):
        jump = set_annotation(Instruction("JMP64r", 3, 19, ((1, 51),)), OFFSET_TAG, 27)
        rows = (Instruction("LEA64r", 0, 10, ()), Instruction("MOV32rr", 0, 12, ()),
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
        self.assertEqual([annotation_value(r, OFFSET_TAG) for r in fallback.code], [27] * 4)
        self.assertEqual(fallback.successors, (Edge(30, EdgeKind.INDIRECT, 2, 0), Edge(20, EdgeKind.INDIRECT, 0, 0)))

    def test_unencodable_case_leaves_the_original_graph_intact(self):
        ranked = (JumpTableTarget(20, (1 << 31,), 8, 0), self.ranked[1])
        self.assertIs(rewrite_jump_table_indices(self.source, 10, ranked, 1, (40,), index_register=54), self.source)
