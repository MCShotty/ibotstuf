import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_mispredict import (ScreeningFailure, measured_region_size, region_decisions,
                                              screen_function_regions)
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.mispredict import build_nested_regions
from ibot.reference.vector_lift_operands import OperandDescriptor
from ibot.reference.x86_shortening import Instruction


class RegionSizeTests(unittest.TestCase):
    def test_long_single_arm_reaches_the_exit_before_size_rejection(self):
        end = 4096
        successors = {i: (i + 1,) for i in range(1, end)}
        successors.update({0: (end, 1), end: ()})
        result = build_nested_regions(0, successors, {0: end}, {0: 0}, frozenset())
        self.assertTrue(result.admitted)
        self.assertEqual(len(dict(result.members)[0]), end - 1)

    def test_pending_shared_block_counts_twice_only_in_one_arm_order(self):
        successors = {0: (1, 4), 1: (2, 3), 2: (3,), 3: (4,), 4: ()}
        counts = {0: 4, 1: 3, 2: 4, 3: 3, 4: 5}
        self.assertEqual(measured_region_size(0, 4, successors, counts), (13, 4))
        successors[1] = (3, 2)
        self.assertEqual(measured_region_size(0, 4, successors, counts), (10, 3))

    def test_trailing_jump_declines_the_nested_head_before_screening_its_arm(self):
        outer = Instruction('JCC_4', 0, 0, ((5, 2), (2, 5)))
        inner = Instruction('JCC_4', 0, 0, ((5, 2), (2, 4)))
        jump = Instruction('JMP_1', 0, 0, ((5, 3),))
        shift = Instruction('SHL32rCL', 0, 0, ((1, 51), (1, 51)))
        join = (Edge(4, EdgeKind.JUMP),)
        blocks = (DecodedBlock(0, (outer,), 100, (Edge(2, EdgeKind.TAKEN), Edge(1, EdgeKind.FALLTHROUGH))),
                  DecodedBlock(1, (inner, jump), 50, (Edge(2, EdgeKind.TAKEN), Edge(3, EdgeKind.FALLTHROUGH))),
                  DecodedBlock(2, (), 75, join), DecodedBlock(3, (shift,), 25, join), DecodedBlock(4, (), 100))
        fn = DecodedFunction(0, blocks, (0, 1, 2, 3, 4), 100)
        plain = OperandDescriptor(0, (), ())
        descriptors = {outer.opcode: plain, jump.opcode: plain, shift.opcode: OperandDescriptor(1, (10,), (28,))}
        flags = {outer.opcode: 1 << 10, jump.opcode: 1 << 10, shift.opcode: 0}
        tables = ({51: 51}, None, descriptors, None, None, flags, {})

        self.assertEqual(list(region_decisions(fn, (0,), tables)), [(0, None, None)])
        terminal_jcc = replace(fn, blocks=(blocks[0], replace(blocks[1], code=(inner,)), *blocks[2:]))
        self.assertEqual(list(region_decisions(terminal_jcc, (0,), tables)),
                         [(0, (3, 0, 'SHL32rCL', 'implicit read'), None)])

    def test_overlapping_heads_reuse_both_screening_caches(self):
        join_label = 90

        def conditional(label, arm):
            jump = Instruction('JCC_4', 0, 0, ((5, join_label), (2, 4)))
            return DecodedBlock(label, (jump,), 100,
                                (Edge(join_label, EdgeKind.TAKEN), Edge(arm, EdgeKind.FALLTHROUGH)))

        nop = Instruction('NOOP', 0, 0, ())
        shift = Instruction('SHL32rCL', 0, 0, ((1, 51), (1, 51)))
        join = (Edge(join_label, EdgeKind.JUMP),)
        blocks = (conditional(10, 20), conditional(20, 30), conditional(25, 30),
                  DecodedBlock(30, (nop, shift, nop), 100, join),
                  conditional(40, 50), conditional(50, 60), DecodedBlock(60, (nop,), 100, join),
                  conditional(70, 80), conditional(80, 80), DecodedBlock(join_label, (), 100))
        function = DecodedFunction(10, blocks, tuple(block.label for block in blocks), 100)
        plain = OperandDescriptor(0, (), ())
        descriptors = {'JCC_4': plain, 'NOOP': plain, shift.opcode: OperandDescriptor(1, (10,), (28,))}
        flags = {'JCC_4': 1 << 10, 'NOOP': 0, shift.opcode: 0}
        tables = ({51: 51}, None, descriptors, None, None, flags, {})

        rejected = (30, 1, shift.opcode, 'implicit read')
        rows = list(screen_function_regions(function, (10, 20, 25, 40, 50, 70, 80), tables))
        self.assertEqual([(r.head, r.failure, r.size) for r in rows], [
            (10, ScreeningFailure('instruction', rejected), None),
            (20, ScreeningFailure('cached_head', rejected, 20), None),
            (25, ScreeningFailure('cached_block', rejected), None),
            (40, None, (2, 2)),
            (50, None, (1, 1)),
            (70, ScreeningFailure('structural', head_label=80), None),
            (80, ScreeningFailure('cached_head', head_label=80), None),
        ])
        self.assertEqual(rows[0].checks, ((20, 0, 'JCC_4', None), (30, 0, 'NOOP', None), rejected))
        self.assertEqual(rows[1].events, (('entry', 20, None, 1), ('cached_head', 20, False, 1),
                                          ('entry_return', 20, False, 1)))
        self.assertEqual(rows[2].events, (('entry', 25, None, 1), ('join', 25, 90, 1),
                                          ('cached_block', 30, False, 1), ('entry_return', 25, False, 1)))
        self.assertEqual(rows[4].events, (('entry', 50, None, 1), ('cached_head', 50, True, 1),
                                          ('join', 50, 90, 1), ('entry_return', 50, True, 1)))
        self.assertTrue(all(not rows[i].checks for i in (1, 2, 4, 6)))

        fresh, = screen_function_regions(function, (20,), tables)
        self.assertEqual(fresh.failure, ScreeningFailure('instruction', rejected))
        self.assertEqual(fresh.checks, ((30, 0, 'NOOP', None), rejected))
