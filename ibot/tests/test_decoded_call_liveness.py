import unittest

from ibot.reference.decoded_liveness import EFLAGS, RSP, SSP, primary_register_summaries, register_transfer
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.inline_module import DirectTarget
from ibot.reference.vector_lift_operands import OperandDescriptor
from ibot.reference.x86_shortening import Instruction


class DecodedCallLivenessTest(unittest.TestCase):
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
