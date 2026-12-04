import unittest

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_serialize import replace_static_fences
from ibot.reference.x86_shortening import Instruction


class StaticFencesTest(unittest.TestCase):
    def test_replacement_uses_the_first_owned_block_and_discards_only_its_fence_metadata(self):
        old = Instruction('MFENCE', 7, 120, ())
        pause = Instruction('PAUSE', 0, 115, ())
        entry = DecodedBlock(100, (pause, old, old), 11, ())
        second = DecodedBlock(130, (old,), 4, ())
        function = DecodedFunction(100, (entry, second), (130, 100), 11)
        updated, sites = replace_static_fences({100: function})
        self.assertEqual(sites, ((100, 100, 1),))
        self.assertEqual(updated[100].blocks[0].code, (pause, Instruction('SERIALIZE', 0, 0, ()), old))
        self.assertEqual(updated[100].blocks[1], second)
        self.assertEqual(function.blocks[0].code, (pause, old, old))

    def test_native_mixed_ties_above_the_insertion_sort_cutoff(self):
        functions = {}
        for index in range(1, 34):
            address = index * 4096
            block = DecodedBlock(address, (Instruction('MFENCE', 0, address, ()),), index % 3, ())
            functions[address] = DecodedFunction(address, (block,), (address,), index % 3)
        _, sites = replace_static_fences(functions)
        self.assertEqual([owner // 4096 for owner, _, _ in sites], [33, 30, 3, 12, 27])
