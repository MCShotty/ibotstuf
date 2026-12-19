import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_block_layout import block_order_method, decoded_block_alignments, place_profiled_blocks, repair_fallthroughs
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, normalize_decoded_function
from ibot.reference.decoded_split import apply_decoded_split, measure_decoded_fragments
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.x86_shortening import Instruction


class DecodedBlockLayoutTest(unittest.TestCase):
    def test_late_normalization_keeps_jump_to_adjacent_cold_fragment(self):
        move = Instruction("MOV32rr", 0, 0, ((1, 22), (1, 24)))
        ret = Instruction("RET64", 0, 0, ())
        blocks = (DecodedBlock(10, (move,), 3, (Edge(20, EdgeKind.FALLTHROUGH, 3, 0),)),
                  DecodedBlock(20, (), 3, (Edge(30, EdgeKind.FALLTHROUGH, 3, 0),)),
                  DecodedBlock(30, (ret,), 3))
        source = DecodedFunction(10, blocks, (10, 20, 30), 3)
        for last_fragment in (0, 1):
            with self.subTest(last_fragment=last_fragment):
                normalized = normalize_decoded_function(source, fragments={10: 0, 20: 0, 30: last_fragment})
                self.assertEqual(normalized.layout, (10, 30))
                first = normalized.blocks[0]
                if last_fragment:
                    self.assertEqual(first.code, (move, Instruction("JMP_1", 0, 0, ((5, 30),))))
                    self.assertEqual(first.successors, (Edge(30, EdgeKind.JUMP, 3, 0),))
                else:
                    self.assertEqual(first.code, (move,))
                    self.assertEqual(first.successors, (Edge(30, EdgeKind.FALLTHROUGH, 3, 0),))

    def test_alignment_uses_the_edge_from_the_physical_predecessor(self):
        op = Instruction("MOV64rr", 0, 0, ())
        entry = DecodedBlock(1, (op,), 10, (Edge(2, EdgeKind.JUMP, 10, 0),))
        first = DecodedBlock(2, (op,), 20, (Edge(3, EdgeKind.JUMP, 20, 0),))
        hot = DecodedBlock(3, (op, op), 150)
        fn = DecodedFunction(1, (hot, first, entry), (1, 2, 3), 10)
        self.assertEqual(decoded_block_alignments(fn, lambda _: 3), {})
        moved = replace(fn, layout=(1, 3, 2))
        self.assertEqual(decoded_block_alignments(moved, lambda _: 3), {3: (16, 6)})
        self.assertEqual(decoded_block_alignments(moved, lambda _: 3, has_cfg=False), {})

    def test_split_measurement_widens_external_jumps_and_resolves_local_symbols(self):
        def jump(target):
            return Instruction("JMP_1", 0, 0, ((5, target),))

        blocks = (DecodedBlock(10, (jump(300),), 7, (Edge(30, EdgeKind.JUMP, 7, 0),)),
                  DecodedBlock(20, (jump(999),), 0), DecodedBlock(30, (Instruction("RET64", 0, 0, ()),), 7))
        function = DecodedFunction(10, blocks, (10, 20, 30), 7)
        symbols = {10: 100, 20: 200, 30: 300}
        trial = measure_decoded_fragments(function, (0, 0, 1), lambda row: 1, symbols=symbols)
        self.assertEqual((trial.hot, trial.cold, trial.ranges), (10, 1, ((0, 5), (5, 10), (0, 1))))
        self.assertEqual(tuple((b.source, b.target, b.width) for b in trial.branches), ((10, 30, 4), (20, 999, 4)))

    def test_forwarded_empty_block_updates_explicit_local_branch(self):
        branch = Instruction("JCC_1", 9, 137, ((5, 20), (2, 5), (6, 0)))
        jump = Instruction("JMP_1", 0, 0, ((5, 30),))
        ret = Instruction("RET64", 0, 0, ())
        edges = (Edge(20, EdgeKind.TAKEN, 6, 1), Edge(30, EdgeKind.FALLTHROUGH, 4, 0))
        blocks = (DecodedBlock(10, (branch, jump), 10, edges),
                  DecodedBlock(20, (), 6, (Edge(40, EdgeKind.FALLTHROUGH, 6, 0),)),
                  DecodedBlock(30, (ret,), 4), DecodedBlock(40, (ret,), 6))
        original = DecodedFunction(10, blocks, (10, 20, 30, 40), 10)
        normalized = normalize_decoded_function(original)
        instruction, = normalized.blocks[0].code
        self.assertEqual(instruction, branch._replace(operands=((5, 40), *branch.operands[1:])))
        self.assertEqual(normalized.blocks[0].successors, (replace(edges[0], target=40), edges[1]))
        self.assertEqual(normalized.layout, (10, 30, 40))

    def test_split_rollback_preserves_last_trial_branches_and_unmeasured_function(self):
        move = Instruction("MOV64rr", 0, 0, ())
        ret = Instruction("RET64", 0, 0, ())
        entry = DecodedBlock(10, (move,), 10, (Edge(20, EdgeKind.FALLTHROUGH, 0, 0),))
        cold = DecodedBlock(20, (ret,), 0)
        function = DecodedFunction(10, (entry, cold), (10, 20), 10)
        result = apply_decoded_split(function, lambda _: 1, splittable={20}, threshold=1000)
        self.assertEqual(result.measured_fragments, ((0, 0), (0, 1)))
        self.assertFalse(result.plan.retained)
        self.assertEqual(result.plan.fragments, (0, 0))
        self.assertEqual(result.function.blocks[0].code, (move, Instruction("JMP_1", 0, 0, ((5, 20),))))

        unmeasured = replace(result.function, count=UNKNOWN_COUNT)
        skipped = apply_decoded_split(unmeasured, lambda _: 1, splittable={20})
        self.assertIs(skipped.function, unmeasured)
        self.assertEqual(skipped.measured_fragments, ())

    def test_solver_and_repair_use_physical_order_and_preserve_owned_edges(self):
        mov = Instruction("MOV64rr", 0, 82, ())
        ret = Instruction("RET64", 0, 17, ())
        labels = (8, 56, 3, 90)
        blocks = [DecodedBlock(a, (mov,), count, (Edge(b, EdgeKind.FALLTHROUGH, count, 9),))
                  for a, b, count in zip(labels[:-1], labels[1:], (0, 0, 99), strict=True)]
        blocks.append(DecodedBlock(90, (ret,), 0))
        source = DecodedFunction(8, tuple(reversed(blocks)), labels, 70)
        placed = place_profiled_blocks(source, lambda row: InlineInstruction(1))
        self.assertEqual(placed.layout, (8, 3, 90, 56))
        self.assertEqual(placed.blocks, source.blocks)
        symbols = {8: 2000, 56: 170, 3: 5010, 90: 19}
        repaired = repair_fallthroughs(placed, symbols)
        self.assertEqual(tuple(b.successors for b in repaired.blocks), tuple(b.successors for b in source.blocks))
        jumps = {b.label: b.code[-1].operands for b in repaired.blocks if b.code[-1].opcode == "JMP_1"}
        self.assertEqual(jumps, {8: ((5, 170),), 56: ((5, 5010),)})
        self.assertEqual(repair_fallthroughs(replace(repaired, layout=labels), symbols), source)
        missing = replace(source, count=UNKNOWN_COUNT)
        self.assertIs(place_profiled_blocks(missing, lambda row: InlineInstruction(1)), missing)
        for skipped in (replace(source, translatable=False), replace(source, state=1), replace(source, excluded=True)):
            self.assertIsNone(block_order_method(skipped))
            self.assertIs(place_profiled_blocks(skipped, lambda row: InlineInstruction(1)), skipped)
        self.assertEqual(block_order_method(source, minimum_count=70), 'precise')
        self.assertIsNone(block_order_method(source, minimum_count=71))

    def test_the_small_solver_accepts_a_single_profiled_block(self):
        function = DecodedFunction(0, (DecodedBlock(0, (), 0),), (0,), 0)
        self.assertEqual(block_order_method(function), 'precise')
        self.assertIs(place_profiled_blocks(function, lambda row: InlineInstruction(0)), function)
