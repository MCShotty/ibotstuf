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

    def test_address_only_object_and_later_sized_read(self):
        block = DecodedBlock(20, (load('LEA64r', 1), load('LEA64r', 2), load('MOV32rm', 2),
                                  load('MOV32rm', 3), load('LEA64r', 3), load('MOV64rm', 3)), 7)
        fn = DecodedFunction(20, (block,), (20,), 7)
        targets = {index: ('source', 0x1000 + 4 * index) for index in (1, 2, 3)}
        widths = {'LEA64r': 0, 'MOV32rm': 4, 'MOV64rm': 8}
        reads = []

        def read(rva, size):
            reads.append((rva, size))
            return bytes([rva & 0xff]) * size

        packed = pack_scalar_reads({20: fn}, targets, [CompilerSection.code('.rdata', 0x1000, 64)], widths, read)
        self.assertEqual(packed.counts, {0x1004: 7, 0x1008: 14, 0x100c: 21})
        self.assertEqual(packed.sizes, {0x1004: 0, 0x1008: 4, 0x100c: 4})
        self.assertEqual(list(packed.offsets.items()), [(0x1004, 0), (0x100c, 0), (0x1008, 4)])
        self.assertEqual(reads, [(0x100c, 4), (0x1008, 4)])
        self.assertEqual(packed.data, bytes([12]) * 4 + bytes([8]) * 4)
