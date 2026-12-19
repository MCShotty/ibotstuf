import unittest

from ibot.reference.control_flow import UNKNOWN_COUNT, Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.ntstore import NtStoreLoop, select_ntstore_loops
from ibot.reference.x86_shortening import Instruction


OPCODES = {
    "VMOVDQUmr": 0x2E8E, "VMOVDQUrm": 0x2E8F, "VMOVDQUrr_REV": 0x2E91,
    "JCC_1": 0x797, "TEST64ri32": 0x1318, "ADD64mr": 0x260, "NOOP": 0xB04, "MOVDQUmr": 0xA34,
}
FLAGS = {opcode: 0x400 if opcode == "JCC_1" else 0 for opcode in OPCODES}
STORE = Instruction("VMOVDQUmr", 0, 0, ((1, 54),))
LOAD = Instruction("VMOVDQUrm", 0, 0, ((1, 148),))
COPY = LOAD._replace(opcode="VMOVDQUrr_REV")
BRANCH = Instruction("JCC_1", 0, 0, ())


def function(links, bodies, body_count, *, count=1, quality=1.0):
    blocks = tuple(DecodedBlock(i, bodies.get(i, ()), body_count if i in bodies else 1,
                                tuple(Edge(t, EdgeKind.JUMP, 1) for t in targets))
                   for i, targets in enumerate(links))
    return DecodedFunction(0, blocks, tuple(range(len(links))), count, profile_quality=quality)


class NtStoreSelectionTests(unittest.TestCase):
    def test_preorder_visits_children_after_rejecting_multiblock_parent(self):
        links = ((1,), (2,), (3,), (3, 4), (5,), (5, 6), (1, 7), (), (8,))
        bodies = dict.fromkeys((1, 3, 5, 8), (STORE, STORE, BRANCH))
        plan = select_ntstore_loops(function(links, bodies, 100_000, count=UNKNOWN_COUNT, quality=0.5), OPCODES, FLAGS)
        self.assertEqual(plan.attempted, (1, 3, 5))
        self.assertEqual(tuple(loop.header for loop in plan.selected), (3, 5))
        self.assertEqual(plan.analysis.roots[0].counts, (UNKNOWN_COUNT,) * 3)

    def test_header_count_uses_unsigned_inclusive_comparison(self):
        for count, threshold, admitted in ((99_999, 100_000, False), (100_000, 100_000, True),
                                           (0, 0, True), (UNKNOWN_COUNT, 0xFFFFFFFF, True)):
            with self.subTest(count=count, threshold=threshold):
                source = function(((1,), (1, 2), ()), {1: (STORE, STORE, BRANCH)}, count, count=0)
                plan = select_ntstore_loops(source, OPCODES, FLAGS, threshold)
                self.assertEqual(plan.attempted, (1,))
                expected = (NtStoreLoop(1, 54, ((0, "VMOVNTDQmr"), (1, "VMOVNTDQmr"))),) if admitted else ()
                self.assertEqual(plan.selected, expected)

    def test_guard_uses_last_move_and_only_stores_get_new_opcodes(self):
        test = BRANCH._replace(opcode="TEST64ri32")
        add = BRANCH._replace(opcode="ADD64mr")
        for rows, expected in (
            ((STORE, test, add, LOAD, BRANCH), (NtStoreLoop(1, 148, ((0, "VMOVNTDQmr"),)),)),
            ((LOAD, COPY, BRANCH), (NtStoreLoop(1, 148, ()),)),
            ((STORE, test, add, BRANCH), ()),
            ((STORE, STORE._replace(opcode="MOVDQUmr"), STORE, BRANCH), ()),
            ((STORE, BRANCH._replace(opcode="NOOP"), STORE, BRANCH), ()),
        ):
            with self.subTest(opcodes=tuple(row.opcode for row in rows)):
                source = function(((1,), (1, 2), ()), {1: rows}, 100_000)
                self.assertEqual(select_ntstore_loops(source, OPCODES, FLAGS).selected, expected)
