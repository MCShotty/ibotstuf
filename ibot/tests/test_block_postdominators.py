import unittest
from dataclasses import replace

from ibot.reference.control_flow import Block, Edge, EdgeKind
from ibot.reference.loop_analysis import block_postdominators


class BlockPostdominatorTests(unittest.TestCase):
    def test_separate_returns_and_a_shared_predecessor(self):
        blocks = (
            Block(0, successors=(Edge(1, EdgeKind.TAKEN), Edge(2, EdgeKind.FALLTHROUGH))),
            Block(1, successors=(Edge(2, EdgeKind.JUMP),)),
            Block(2, successors=(Edge(3, EdgeKind.TAKEN), Edge(4, EdgeKind.FALLTHROUGH))),
            Block(3),
            Block(4),
        )
        self.assertEqual(block_postdominators(blocks), {0: 2, 1: 2, 2: None, 3: None, 4: None})

    def test_closed_component_root_follows_owned_order(self):
        split = (Edge(1, EdgeKind.TAKEN), Edge(2, EdgeKind.FALLTHROUGH))
        back = (Edge(3, EdgeKind.JUMP),)
        blocks = (Block(0, successors=split), Block(1, successors=back),
                  Block(2, successors=back), Block(3, successors=split))
        reversed_edges = tuple(replace(b, successors=b.successors[::-1]) for b in blocks)
        for a, b, c, d in (blocks, reversed_edges):
            self.assertEqual(block_postdominators((a, b, c, d)), {0: 1, 1: None, 2: 3, 3: 1})
            self.assertEqual(block_postdominators((a, c, b, d)), {0: 2, 1: 3, 2: None, 3: 2})
