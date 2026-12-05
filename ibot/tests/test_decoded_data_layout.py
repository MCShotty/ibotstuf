import unittest

from ibot.reference.compiler_sections import CompilerSection
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_call_promotion import RIP
from ibot.reference.decoded_data_layout import pack_scalar_reads
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.x86_shortening import Instruction


def load(opcode, symbol):
    return Instruction(opcode, 0, 0, ((1, 22), (1, RIP), (2, 1), (1, 0), (5, symbol), (1, 0)))


class ScalarDataLayoutTests(unittest.TestCase):
    def test_rank_uses_samples_per_byte_then_size_and_original_address(self):
        first = DecodedBlock(200, (load('MOV32rm', 2), load('MOV32rm', 1)), 10)
        second = DecodedBlock(220, (load('MOV64rm', 3),), (1 << 32) + 13)
        cold = DecodedBlock(240, (load('MOV32rm', 4), load('MOV32rm', 5)), UNKNOWN_COUNT)
        fn = DecodedFunction(200, (first, second, cold), (200, 220, 240), 23)
        targets = {i: ('source', r) for i, r in enumerate((0x1010, 0x1014, 0x1020, 0x1030, 0x3000), 1)}
        areas = [CompilerSection.code('.rdata', 0x1000, 0x100)]
        widths = {'MOV32rm': 4, 'MOV64rm': 8}
        blob = bytes(range(0x100))
        result = pack_scalar_reads({200: fn}, targets, areas, widths, lambda rva, n: blob[rva-0x1000:rva-0x1000+n])
        self.assertEqual(result.counts, {0x1010: 10, 0x1014: 10, 0x1020: 13, 0x1030: 0})
        self.assertEqual(result.offsets, {0x1010: 0, 0x1014: 4, 0x1020: 8})
        self.assertEqual(result.data, blob[16:24] + blob[32:40])
        self.assertEqual(result.sites[200, 2, 1], (0x3000, '<absolute>', 0))
