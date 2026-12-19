import unittest
from dataclasses import replace

from ibot.reference.control_flow import UNKNOWN_COUNT, Edge, EdgeKind
from ibot.reference.decoded_call_promotion import set_annotation
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_region_rewrite import apply_region_rewrites, rewrite_decoded_region_head
from ibot.reference.mispredict import DEFAULT_OPTIONS
from ibot.reference.x86_shortening import Instruction


def conditional(label, taken, fallthrough, count):
    code = (Instruction('JCC_1', 0, 0, ((5, taken), (2, 5))),)
    return DecodedBlock(label, code, count, (Edge(taken, EdgeKind.TAKEN), Edge(fallthrough, EdgeKind.FALLTHROUGH)))


class DecodedRegionRewriteTest(unittest.TestCase):
    def test_overlapping_regions_rewrite_before_compacting(self):
        entry = conditional(0, 9, 4, 90)
        outer = conditional(9, 11, 3, UNKNOWN_COUNT)
        inner = conditional(3, 11, 2, 30)
        outside = DecodedBlock(4, (), 20, (Edge(2, EdgeKind.JUMP, 20, 4),))
        shared = DecodedBlock(2, (), 50, (Edge(11, EdgeKind.JUMP, 50, 0),))
        join = DecodedBlock(11, (), 90)
        fn = DecodedFunction(0, (entry, outer, inner, outside, shared, join), (0, 3, 2, 4, 11, 9), 90)

        lowered = (Instruction('NOOP', 0, 0, ()),)
        first = rewrite_decoded_region_head(outer, join.label, lowered, 0)
        second = rewrite_decoded_region_head(inner, join.label, lowered, 0)
        self.assertEqual(first.code, lowered)
        self.assertEqual(first.successors, (Edge(11, EdgeKind.JUMP, 0, 0),))
        self.assertEqual(second.successors, (Edge(11, EdgeKind.JUMP, 30, 0),))
        rewrites = {3: second, 9: first}
        result = apply_region_rewrites(fn, rewrites)
        self.assertEqual(result.installed_heads, (9, 3))
        self.assertEqual(result.regions_seen, 2)
        self.assertTrue(result.selected_function)
        self.assertEqual(result.function.blocks, (entry, first, outside, shared, join))
        self.assertEqual(result.function.layout, (0, 2, 4, 11, 9))

        options = replace(DEFAULT_OPTIONS, region_start=5)
        result = apply_region_rewrites(fn, rewrites, regions_seen=4, options=options)
        self.assertEqual(result.installed_heads, (3,))
        self.assertEqual(result.regions_seen, 6)
        self.assertEqual(result.function.blocks, (entry, outer, second, outside, shared, join))

    def test_selected_dry_run_uses_reachability_roots(self):
        entry = conditional(0, 1, 2, 90)
        arm = DecodedBlock(1, (), 30, (Edge(2, EdgeKind.JUMP),))
        anchored = DecodedBlock(3, (), 0, (Edge(4, EdgeKind.JUMP),))
        thrower = DecodedBlock(5, (), 0, (Edge(6, EdgeKind.EXCEPTION),))
        switch = DecodedBlock(7, (), 0, (Edge(8, EdgeKind.INDIRECT),), dynamic_branch=True)
        table_jump = set_annotation(Instruction('JMP64r', 0, 0, ((1, 51),)), 3, 88)
        table = DecodedBlock(9, (table_jump,), 0, dynamic_branch=True)
        cycle = (DecodedBlock(10, (), 0, (Edge(11, EdgeKind.JUMP),)),
                 DecodedBlock(11, (), 0, (Edge(10, EdgeKind.JUMP),)))
        blocks = (entry, arm, DecodedBlock(2, (), 0), anchored, DecodedBlock(4, (), 0),
                  thrower, DecodedBlock(6, (), 0), switch, DecodedBlock(8, (), 0), table, *cycle)
        fn = DecodedFunction(0, blocks, tuple(range(12)), 90, frozenset({3}))
        rewrites = {0: rewrite_decoded_region_head(entry, 2, (), 0)}

        self.assertIs(apply_region_rewrites(fn, {}).function, fn)
        skipped = apply_region_rewrites(fn, rewrites, options=replace(DEFAULT_OPTIONS, region_start=1))
        self.assertIs(skipped.function, fn)
        self.assertEqual(skipped.regions_seen, 1)
        self.assertFalse(skipped.selected_function)

        dry = apply_region_rewrites(fn, rewrites, options=replace(DEFAULT_OPTIONS, dry_run=True))
        self.assertTrue(dry.selected_function)
        self.assertEqual(dry.regions_seen, 1)
        self.assertEqual(dry.installed_heads, ())
        self.assertEqual(dry.function.blocks, blocks[:-len(cycle)])
        self.assertEqual(dry.function.layout, tuple(range(10)))
