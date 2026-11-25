import unittest

from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph, normalize


def observable_paths(graph):
    """Collect the ordered instruction effects of the acyclic test graph."""
    blocks = {block.label: block for block in graph.blocks}

    def visit(label):
        block = blocks[label]
        body = tuple(mnemonic for mnemonic in block.mnemonics if mnemonic != "nop")
        if not block.successors:
            return [body]
        return [
            body + suffix
            for edge in block.successors
            for suffix in visit(edge.target)
        ]

    return visit(graph.entry)


class ControlFlowNormalizationTests(unittest.TestCase):
    def test_forwarding_preserves_branch_outcomes_and_samples(self):
        entry = Block(
            19,
            ("cmp",),
            (
                Edge(40, EdgeKind.TAKEN, 12),
                Edge(23, EdgeKind.FALLTHROUGH, 0),
                Edge(51, EdgeKind.EXCEPTION, None),
            ),
        )
        removed_nop = Block(40, ("nop", "nop"), (Edge(71, EdgeKind.JUMP, 10),))
        removed_empty = Block(71, (), (Edge(9, EdgeKind.FALLTHROUGH),))
        removed_parallel = Block(23, ("nop",), (Edge(9, EdgeKind.JUMP, 0),))
        hot_tail = Block(9, ("call", "add", "ret"))
        handler = Block(51, ("xor", "ret"))
        graph = Graph(
            19, (hot_tail, entry, removed_nop, removed_empty, handler, removed_parallel)
        )

        result = normalize(graph)

        self.assertEqual(observable_paths(graph), observable_paths(result.graph))
        self.assertEqual(tuple(block.label for block in result.graph.blocks), (9, 19, 51))
        self.assertEqual(
            result.graph.blocks[1].successors,
            (
                Edge(9, EdgeKind.TAKEN, 12),
                Edge(9, EdgeKind.FALLTHROUGH, 0),
                Edge(51, EdgeKind.EXCEPTION, None),
            ),
        )
        self.assertEqual(
            [(item.original, item.destination) for item in result.forwarded],
            [(removed_nop, 9), (removed_empty, 9), (removed_parallel, 9)],
        )
        self.assertEqual(graph.blocks[1], entry)
        self.assertFalse(normalize(result.graph).forwarded)

    def test_transparent_anchors_and_distinct_instructions_survive(self):
        graph = Graph(
            1,
            (
                Block(1, ("nop",), (Edge(6, EdgeKind.JUMP),)),
                Block(2, ("nop",), (Edge(6, EdgeKind.JUMP),)),
                Block(3, (), (Edge(6, EdgeKind.FALLTHROUGH),)),
                Block(4, ("nop",), (Edge(6, EdgeKind.JUMP),)),
                Block(5, ("endbr64",), (Edge(6, EdgeKind.JUMP),)),
                Block(6, ("ret",)),
                Block(7, ("call",), (Edge(3, EdgeKind.EXCEPTION),)),
                Block(8, (), (Edge(4, EdgeKind.INDIRECT),)),
                Block(9, ("pause",), (Edge(6, EdgeKind.JUMP),)),
            ),
            anchors=frozenset({2}),
        )

        result = normalize(graph)

        self.assertEqual(result.graph, graph)
        self.assertFalse(result.forwarded)

    def test_cycle_remains_and_independent_chain_is_forwarded(self):
        graph = Graph(
            1,
            (
                Block(1, ("cmp",), (Edge(2, EdgeKind.TAKEN), Edge(5, EdgeKind.FALLTHROUGH))),
                Block(2, ("nop",), (Edge(3, EdgeKind.FALLTHROUGH),)),
                Block(3, (), (Edge(4, EdgeKind.JUMP),)),
                Block(4, ("nop",), (Edge(3, EdgeKind.JUMP),)),
                Block(5, (), (Edge(6, EdgeKind.JUMP),)),
                Block(6, ("ret",)),
            ),
        )

        result = normalize(graph)

        self.assertEqual([item.original.label for item in result.forwarded], [5])
        self.assertEqual(result.graph.blocks[1:4], graph.blocks[1:4])
        self.assertEqual(
            result.graph.blocks[0].successors,
            (Edge(2, EdgeKind.TAKEN), Edge(6, EdgeKind.FALLTHROUGH)),
        )

    def test_dangling_edge_is_reported(self):
        with self.assertRaisesRegex(ValueError, "block 1 targets missing block 2"):
            Graph(1, (Block(1, (), (Edge(2, EdgeKind.FALLTHROUGH),)),))


if __name__ == "__main__":
    unittest.main()
