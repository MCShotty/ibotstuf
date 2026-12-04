import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_cmpxchg import apply_direct_retry_loops
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.x86_shortening import Instruction


def retry_loop():
    entry = DecodedBlock(10, (), 96, (Edge(20, EdgeKind.FALLTHROUGH, 96, 1),))
    # Use an indexed memory operand to distinguish its scale, registers and displacement.
    memory = ((1, 54), (2, 4), (1, 55), (2, 40), (1, 0))
    body = DecodedBlock(20, (Instruction('XOR32rr', 0, 20, ((1, 22),) * 3),
                             Instruction('LOCK_PREFIX', 0, 22, ()),
                             Instruction('CMPXCHG64rm', 0, 23, (*memory, (1, 119))),
                             Instruction('JCC_1', 0, 28, ((5, 20), (2, 5)))), 240,
                        (Edge(20, EdgeKind.TAKEN, 144, 13), Edge(30, EdgeKind.FALLTHROUGH, 96, 5)))
    leave = DecodedBlock(30, (Instruction('RET64', 0, 30, ()),), 96)
    return DecodedFunction(10, (entry, body, leave), (10, 20, 30), 96)


class DecodedCompareExchangeTests(unittest.TestCase):
    def test_both_generated_blocks_keep_edge_samples_and_misses(self):
        fn = retry_loop()
        fragments = {10: {10: 0, 20: 3, 30: 0}}
        result, changes = apply_direct_retry_loops({10: fn}, {50: 10}, fragments, threshold=144)
        _, header, peek, retry, count = changes[0]
        self.assertEqual((header, count), (20, 144))
        entry, old, leave, guard, locked = result[10].blocks
        self.assertEqual(leave, fn.blocks[2])
        self.assertEqual(old.code, (*fn.blocks[1].code, Instruction('JMP_1', 0, 0, ((5, leave.label),))))
        self.assertEqual(entry.successors, (Edge(peek, EdgeKind.JUMP, 96, 1),))
        self.assertEqual(guard.code[1], Instruction('CMP64mi32', 0, 0, (*old.code[2].operands[:5], (2, 0))))
        self.assertEqual(guard.successors, (Edge(peek, EdgeKind.TAKEN, 144, 13),
                                          Edge(retry, EdgeKind.FALLTHROUGH, 96, 5)))
        self.assertEqual(locked.successors, (Edge(peek, EdgeKind.TAKEN, 144, 13),
                                           Edge(leave.label, EdgeKind.FALLTHROUGH, 96, 5)))
        self.assertEqual((guard.count, locked.count), (UNKNOWN_COUNT, UNKNOWN_COUNT))
        self.assertEqual((fragments[10][peek], fragments[10][retry]), (3, 3))

    def test_positive_minimum_requires_known_loop_backedges(self):
        fn = retry_loop()
        for original, threshold, accepted in ((fn, 145, False), (replace(fn, profile_quality=0.5), 1, False),
                                               (replace(fn, profile_quality=0.5), 0, True)):
            with self.subTest(quality=original.profile_quality, threshold=threshold):
                result, changes = apply_direct_retry_loops({10: original}, {}, {10: dict.fromkeys(fn.layout, 0)}, threshold)
                self.assertEqual(bool(changes), accepted)
                if accepted:
                    self.assertEqual(changes[0][-1], UNKNOWN_COUNT)
                else:
                    self.assertIs(result[10], original)
