import unittest

from ibot.reference.decoded_call_promotion import RIP, set_annotation
from ibot.reference.vector_callee_selection import CALL, MAY_LOAD, MAY_STORE, RETURN, screen_callee
from ibot.reference.x86_shortening import Instruction


class VectorCalleeSelectionTest(unittest.TestCase):
    def setUp(self):
        self.flags = {"MOV32rm": MAY_LOAD, "OR8mi": MAY_LOAD | MAY_STORE, "LEA64r": 0,
                      "CALL64r": CALL, "RET64": RETURN, "JMP_4": 0}
        address = ((1, RIP), (2, 1), (1, 0), (2, 4), (1, 0))
        self.load = Instruction("MOV32rm", 0, 8, ((1, 4), *address))
        self.ret = Instruction("RET64", 0, 20, ())
        self.jump = Instruction("JMP_4", 0, 18, ((2, 0),))
        self.pointer = self.load._replace(location=10, operands=((1, 4), (1, 51), *address[1:]))

    def scan(self, body, previous=(11, 22)):
        return screen_callee((body,), ((),), ((),), self.flags, {8: 1000}, previous=previous)

    def test_calls_and_both_tail_annotations_precede_the_memory_scan(self):
        for row in (Instruction("CALL64r", 0, 18, ((1, 4),)), set_annotation(self.jump, 4, 0),
                    set_annotation(self.jump, 5, 0)):
            self.assertEqual(self.scan((self.pointer, row)), ("call", (11, 22), 18))

    def test_repeated_resolved_loads_and_rejection_prefix(self):
        lea = self.pointer._replace(opcode="LEA64r")
        self.assertTrue(self.scan((lea, *(self.load,) * 16, self.ret)).admitted)
        self.assertEqual(self.scan((self.load, self.pointer, self.ret)), ("non_rip_load", (1000,), 10))
        update = self.pointer._replace(opcode="OR8mi")
        self.assertEqual(self.scan((self.load, update)), ("store", (1000,), 10))
        self.assertEqual(self.scan((self.load,)), ("missing_return", (1000,), None))

    def test_reachable_cycle_clears_constants_before_any_load(self):
        blocks = ((self.load,), (self.jump,), (self.ret,))
        scan = screen_callee(blocks, ((1,), (1, 2), ()), ((), (0, 1), (1,)), self.flags, {8: 1000}, previous=(10,))
        self.assertEqual(scan, ("cycle", (), None))
