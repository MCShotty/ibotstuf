import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_ntstore import apply_decoded_ntstore
from ibot.reference.decoded_split import SplitBranch, measure_decoded_fragments
from ibot.reference.x86_shortening import Instruction


OPCODES = {'VMOVDQUmr': 0x2E8E, 'VMOVDQUYrm': 0x2E8B, 'VMOVDQUrr_REV': 0x2E91, 'JCC_1': 0x797}
FLAGS = dict.fromkeys(OPCODES, 0) | {'JCC_1': 0x600}


def store(displacement):
    return Instruction('VMOVDQUmr', 0, 20 + displacement,
                       ((1, 119), (2, 1), (1, 0), (2, displacement), (1, 0), (1, 135)))


def loop(moves, count):
    entry = DecodedBlock(10, (), 31_003, (Edge(20, EdgeKind.FALLTHROUGH, 31_003, 7),))
    branch = Instruction('JCC_1', 0, 40, ((5, 20), (2, 5), (6, 0), (2, (6 << 56) + 30)))
    body = DecodedBlock(20, (*moves, branch), count,
                        (Edge(20, EdgeKind.TAKEN, UNKNOWN_COUNT, 9), (Edge(40, EdgeKind.FALLTHROUGH, 301, 11))))
    leave = DecodedBlock(40, (Instruction('RET64', 0, 50, ()),), 301)
    return DecodedFunction(10, (entry, body, leave), (10, 20, 40), entry.count)


class DecodedNtStoreTests(unittest.TestCase):
    def test_guard_fallback_and_profiles_follow_the_native_loop(self):
        source = loop((store(0), store(16)), 100_000)
        result = apply_decoded_ntstore({10: source}, OPCODES, FLAGS)
        change, = result.rewrites
        guard, streaming, temporal, leave = result.functions[10].blocks
        self.assertEqual(result.functions[10].layout, (10, 20, change.fallback, 40))
        self.assertEqual(guard.code, (Instruction('TEST64ri32', 0, 0, ((1, 119), (2, 31))),
                                      Instruction('JCC_1', 0, 0, ((5, temporal.label), (2, 5)))))
        self.assertEqual(guard.successors, (Edge(temporal.label, EdgeKind.TAKEN, 3_100, 0),
                                            Edge(streaming.label, EdgeKind.FALLTHROUGH, 27_902, 0)))
        self.assertEqual(streaming.successors, source.blocks[1].successors)
        self.assertEqual(streaming.code[:2], tuple(row._replace(opcode='VMOVNTDQmr') for row in source.blocks[1].code[:2]))
        self.assertEqual(streaming.code[-1], Instruction('JMP_1', 0, 0, ((5, leave.label),)))
        self.assertEqual(temporal.count, 10_000)
        self.assertEqual(temporal.code[:2], source.blocks[1].code[:2])
        self.assertEqual(temporal.code[2].operands, ((5, temporal.label), *source.blocks[1].code[2].operands[1:]))
        self.assertEqual(temporal.successors, (Edge(temporal.label, EdgeKind.TAKEN, int(UNKNOWN_COUNT * 0.1), 0),
                                               Edge(leave.label, EdgeKind.FALLTHROUGH, 301, 0)))

    def test_loads_and_copies_can_supply_a_selector_without_any_store_rewrites(self):
        moves = (Instruction('VMOVDQUYrm', 0, 20, ((1, 192), *store(0).operands[:-1])),
                 Instruction('VMOVDQUrr_REV', 0, 28, ((1, 135), (1, 135))))
        original = loop(moves, 99_999)
        below = apply_decoded_ntstore({10: original}, OPCODES, FLAGS)
        self.assertIs(below.functions[10], original)
        self.assertEqual(below.rewrites, ())
        at = apply_decoded_ntstore({10: original}, OPCODES, FLAGS, threshold=99_999)
        change, = at.rewrites
        self.assertEqual((change.register, change.stores), (135, 0))
        guard, streaming, temporal, _ = at.functions[10].blocks
        self.assertEqual(guard.code[-2].operands[0], (1, 135))
        self.assertEqual(streaming.code[:2], temporal.code[:2])

    def test_native_predecessor_order_can_differ_from_owned_order(self):
        source = loop((store(0), store(16)), 100_000)
        entry, body, leave = source.blocks
        second = DecodedBlock(15, (), 21, (Edge(body.label, EdgeKind.FALLTHROUGH, 21, 1),))
        fork = DecodedBlock(5, (), 30, (Edge(entry.label, EdgeKind.TAKEN, 9, 0),
                                      Edge(second.label, EdgeKind.FALLTHROUGH, 21, 0)))
        source = replace(source, entry=fork.label, blocks=(fork, entry, second, body, leave), layout=(5, 10, 15, 20, 40))
        default = apply_decoded_ntstore({5: source}, OPCODES, FLAGS)
        self.assertEqual(default.rewrites[0].preheader, second.label)
        ordered = apply_decoded_ntstore({5: source}, OPCODES, FLAGS,
                                        predecessor_order={5: {body.label: (second.label, body.label, entry.label)}})
        self.assertEqual(ordered.rewrites[0].preheader, entry.label)

    def test_fragment_measurement_tracks_fixed_bytes_between_guard_branches(self):
        guard = DecodedBlock(10, (Instruction('JCC_1', 0, 0, ((5, 40), (2, 5))),
                                  Instruction('TEST64ri32', 0, 0, ((1, 119), (2, 31))),
                                  Instruction('JCC_1', 0, 0, ((5, 30), (2, 4)))), 1,
                             tuple(Edge(target, EdgeKind.JUMP, 1, 0) for target in (40, 20, 30)))
        body = DecodedBlock(20, (Instruction('NOOP', 0, 0, ()),) * 128, 1)
        fallback = DecodedBlock(30, (Instruction('RET64', 0, 0, ()),), 1)
        leave = replace(fallback, label=40)
        function = DecodedFunction(10, (guard, body, fallback, leave), (10, 20, 30, 40), 1)
        measured = measure_decoded_fragments(function, (0, 0, 0, 0), lambda row: 7 if row.opcode == 'TEST64ri32' else 1)
        self.assertEqual(measured.ranges, ((0, 19), (19, 147), (147, 148), (148, 149)))
        self.assertEqual(measured.branches, (SplitBranch(10, 40, 0, 5, 4), SplitBranch(10, 30, 13, 4, 4)))
