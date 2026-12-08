import unittest

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_liveness import EFLAGS, RSP, SSP, primary_register_summaries, raw_block_live_out, register_transfer
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.inline_module import DirectTarget
from ibot.reference.vector_lift_operands import OperandDescriptor
from ibot.reference.x86_shortening import Instruction


class DecodedCallLivenessTest(unittest.TestCase):
    def test_raw_switch_live_out_propagates_successor_reads_around_a_loop(self):
        aliases = tuple(frozenset({i}) for i in range(64))
        desc = {'MOV64rr': OperandDescriptor(1, (), ()), 'JMP64r': OperandDescriptor(0, (), ())}
        jump = Instruction('JMP64r', 0, 10, ((1, 51),))
        copy = Instruction('MOV64rr', 0, 20, ((1, 55), (1, 54)))
        blocks = (DecodedBlock(10, (jump,), 100, (Edge(20, EdgeKind.INDIRECT),)),
                  DecodedBlock(20, (copy,), 100, (Edge(10, EdgeKind.TAKEN), Edge(30, EdgeKind.FALLTHROUGH))),
                  DecodedBlock(30, (), 10))
        fn = DecodedFunction(10, blocks, (10, 20, 30), 100)
        masks = raw_block_live_out(fn, desc, aliases, aliases, {}, dict.fromkeys(desc, 0))
        exits = ((1 << len(aliases)) - 1) & ~(1 << EFLAGS)
        self.assertEqual(masks, {10: exits & ~(1 << 55), 20: exits, 30: exits})

    def test_call_uses_the_resolved_callees_transitive_primary_mask(self):
        aliases = tuple(frozenset({i}) for i in range(192))
        call_desc = OperandDescriptor(0, (RSP, SSP), ())
        mov_desc = OperandDescriptor(1, (), ())
        desc = {'CALL64pcrel32': call_desc, 'MOV64rr': mov_desc}
        flags = {'CALL64pcrel32': 1 << 7, 'MOV64rr': 0}
        call = Instruction('CALL64pcrel32', 0, 0, ((5, 90),))
        forward = Instruction('CALL64pcrel32', 0, 0, ((5, 91),))
        define = Instruction('MOV64rr', 0, 0, ((1, 126), (1, 51)))
        functions = {i: DecodedFunction(0, (DecodedBlock(0, (row,), 50),), (0,), 50)
                     for i, row in ((10, call), (20, forward), (30, define))}
        primary = primary_register_summaries(functions, {90: DirectTarget(20), 91: DirectTarget(30)},
                                             desc, aliases, flags)
        self.assertEqual(primary, {10: {126}, 20: {126}, 30: {126}})
        killed, generated = register_transfer(call, call_desc, aliases, aliases, call_summary=primary[20])
        self.assertEqual(killed, {126})
        self.assertEqual(generated, {RSP, SSP, 126})
        killed, generated = register_transfer(call, call_desc, aliases, aliases, call_summary=frozenset())
        self.assertEqual((killed, generated), (set(), {RSP, SSP}))
        _, generated = register_transfer(call, call_desc, aliases, aliases, call_summary=frozenset({126, EFLAGS}))
        self.assertEqual(generated, {RSP, SSP, 126})
