import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_block_layout import place_profiled_blocks, repair_fallthroughs
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.x86_shortening import Instruction


class DecodedBlockLayoutTest(unittest.TestCase):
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
