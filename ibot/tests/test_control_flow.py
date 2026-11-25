import unittest
from dataclasses import replace

from ibot.reference.control_flow import (
    UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph, normalize, remove_nops,
    repair_duplicate_branches,
)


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
    def test_nop_removal_and_normalization_are_separate(self):
        graph = Graph(1, (
            Block(1, ("pause", "nop", "endbr64"), (Edge(2, EdgeKind.JUMP, 17, 3),)),
            Block(2, ("nop",), (Edge(3, EdgeKind.FALLTHROUGH),)),
            Block(3, ("ret",)),
        ))
        self.assertEqual(normalize(graph).graph, graph)
        preserved = replace(graph, preserve_nops=True)
        self.assertEqual(remove_nops(preserved), preserved)

        stripped = remove_nops(graph)
        self.assertEqual(stripped.blocks[0].mnemonics, ("pause", "endbr64"))
        self.assertEqual(stripped.blocks[0].successors, graph.blocks[0].successors)
        self.assertEqual(stripped.blocks[1].mnemonics, ())
        forwarded = normalize(stripped).graph.blocks[0].successors
        self.assertEqual(forwarded, (Edge(3, EdgeKind.JUMP, 17, 3),))

    def test_forwarding_preserves_branch_outcomes_and_profile_words(self):
        entry = Block(
            19,
            ("cmp",),
            (
                Edge(40, EdgeKind.TAKEN, 12, 4),
                Edge(23, EdgeKind.FALLTHROUGH, 0, UNKNOWN_COUNT),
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

        stripped = remove_nops(graph)
        result = normalize(stripped)

        self.assertEqual(observable_paths(graph), observable_paths(result.graph))
        self.assertEqual(tuple(block.label for block in result.graph.blocks), (9, 19, 51))
        self.assertEqual(
            result.graph.blocks[1].successors,
            (
                Edge(9, EdgeKind.TAKEN, 12, 4),
                Edge(9, EdgeKind.FALLTHROUGH, 0, UNKNOWN_COUNT),
                Edge(51, EdgeKind.EXCEPTION, None),
            ),
        )
        self.assertEqual(
            [(item.original, item.destination) for item in result.forwarded],
            [(replace(removed_nop, mnemonics=()), 9), (removed_empty, 9),
             (replace(removed_parallel, mnemonics=()), 9)],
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

        stripped = remove_nops(graph)
        result = normalize(stripped)

        self.assertEqual(result.graph, stripped)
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

        stripped = remove_nops(graph)
        result = normalize(stripped)

        self.assertEqual([item.original.label for item in result.forwarded], [2, 5])
        self.assertEqual(result.graph.blocks[1:3], stripped.blocks[2:4])
        self.assertEqual(
            result.graph.blocks[0].successors,
            (Edge(3, EdgeKind.TAKEN), Edge(6, EdgeKind.FALLTHROUGH)),
        )

    def test_guarded_predecessor_stops_forwarding_in_arrival_order(self):
        direct = Block(1, ("call",), (Edge(2, EdgeKind.JUMP, 41, 8),))
        indirect = Block(4, (), (Edge(2, EdgeKind.INDIRECT, 13, 2),))
        forwarding = Block(2, (), (Edge(3, EdgeKind.JUMP),))
        tail = Block(3, ("ret",))

        graph = Graph(1, (direct, indirect, forwarding, tail))
        result = normalize(graph)
        self.assertEqual(result.graph.blocks[0].successors, (Edge(3, EdgeKind.JUMP, 41, 8),))
        self.assertEqual(result.graph.blocks[1:3], (indirect, forwarding))
        self.assertFalse(result.forwarded)

        graph = Graph(1, (indirect, direct, forwarding, tail))
        self.assertEqual(normalize(graph).graph, graph)

    def test_referenced_dangling_block_is_kept(self):
        reachable = Block(2)
        orphan = Block(3)
        graph = Graph(1, (Block(1, ("call",), (Edge(2, EdgeKind.FALLTHROUGH),)), reachable, orphan))
        result = normalize(graph)
        self.assertEqual(result.graph.blocks, graph.blocks[:2])
        self.assertEqual(result.pruned_dangling, (orphan,))

    def test_forwarding_can_create_a_duplicate_that_needs_repair(self):
        entry = Block(1, ("cmp",), (
            Edge(2, EdgeKind.TAKEN, 7, 2),
            Edge(3, EdgeKind.FALLTHROUGH, 13, 4),
        ))
        forwarding = Block(2, (), (Edge(3, EdgeKind.JUMP, 70, 20),))
        graph = Graph(1, (entry, forwarding, Block(3, ("ret",))))

        repaired = normalize(graph)
        self.assertEqual(repaired.graph.blocks[0].successors, (Edge(3, EdgeKind.JUMP, 20, 0),))
        self.assertEqual([row.original.label for row in repaired.forwarded], [2])

        marked = replace(graph, blocks=(replace(entry, dynamic_branch=True), *graph.blocks[1:]))
        self.assertEqual(normalize(marked).graph.blocks[0].successors, (
            Edge(3, EdgeKind.TAKEN, 7, 2), Edge(3, EdgeKind.FALLTHROUGH, 13, 4),
        ))

    def test_duplicate_count_uses_64_bits_and_preserves_unknowns(self):
        for left, right, total in (
            (0, 9, 9),
            (1 << 63, 5, (1 << 63) + 5),
            (UNKNOWN_COUNT - 1, 4, 2),
            (UNKNOWN_COUNT, 3, UNKNOWN_COUNT),
            (3, UNKNOWN_COUNT, UNKNOWN_COUNT),
            (None, 3, None),
        ):
            with self.subTest(left=left, right=right):
                graph = Graph(1, (
                    Block(1, ("cmp",), (
                        Edge(2, EdgeKind.TAKEN, left, 7),
                        Edge(2, EdgeKind.FALLTHROUGH, right, UNKNOWN_COUNT),
                    )),
                    Block(2, ("ret",)),
                ))
                self.assertEqual(
                    repair_duplicate_branches(graph).blocks[0].successors,
                    (Edge(2, EdgeKind.JUMP, total, 0),),
                )

    def test_dangling_edge_is_reported(self):
        with self.assertRaisesRegex(ValueError, "block 1 targets missing block 2"):
            Graph(1, (Block(1, (), (Edge(2, EdgeKind.FALLTHROUGH),)),))


if __name__ == "__main__":
    unittest.main()
