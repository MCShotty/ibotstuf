import unittest

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.prefetch import PrefetchPolicy, apply_decoded_prefetch, prefetch_block_address
from ibot.reference.x86_shortening import Instruction


def hint(name, displacement):
    return Instruction(name, 0, 0, ((1, 1), (2, 1), (1, 0), (2, displacement), (1, 0)))


class DecodedPrefetchTests(unittest.TestCase):
    def test_policy_cursor_uses_function_address_owned_block_and_reverse_instruction_order(self):
        early0, early1 = hint('PREFETCHT0', 10), hint('PREFETCHT1', 20)
        middle, skipped, last = hint('PREFETCHT2', 30), hint('PREFETCHT0', 40), hint('PREFETCHNTA', 50)
        earlier = DecodedFunction(0x100, (DecodedBlock(0x110, (early0, early1), 3),
                                          DecodedBlock(0x100, (middle,), 2)), (0x100, 0x110), 3)
        later = DecodedFunction(0x200, (DecodedBlock(0x200, (skipped,), 5),
                                        DecodedBlock(0x210, (last,), 6)), (0x200, 0x210), 5)
        functions = {0x200: later, 0x100: earlier}
        offsets = {0x100: 0, 0x110: 0x10, 0x200: 0, 0x210: 0x10}
        selected = tuple(prefetch_block_address(rva, offset) for rva, offset in ((0x200, 0x10), (0x100, 0), (0x100, 0x10)))
        policy = PrefetchPolicy(('false', 'true', 'keep', 'false'), (-9, 0, 0, 128), selected)

        result = apply_decoded_prefetch(functions, offsets, policy)

        self.assertEqual(tuple(result.functions), (0x200, 0x100))
        self.assertEqual(result.functions[0x100].layout, earlier.layout)
        self.assertEqual(tuple(b.code for b in result.functions[0x100].blocks), ((hint('PREFETCHT1', -9),), (middle,)))
        self.assertEqual(tuple(b.code for b in result.functions[0x200].blocks), ((skipped,), (hint('PREFETCHNTA', 128),)))
        self.assertEqual(result[1:], (2, 1, 4))
        self.assertEqual(earlier.blocks[0].code, (early0, early1))
