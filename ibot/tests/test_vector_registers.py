import hashlib
import json
from pathlib import Path
import struct
import unittest

from ibot.reference.vector_registers import X86VectorRegisterAllocator, register_alias_for_bits


class VectorRegisterAllocatorTest(unittest.TestCase):
    def test_width_selects_the_lowest_matching_overlap_and_keeps_unmatched_registers(self):
        aliases = {3: {1, 2, 3}, 2: {2, 3}}
        widths = (0, 1, 1, 8)
        self.assertEqual(register_alias_for_bits(3, 15, aliases, widths), 1)
        self.assertEqual(register_alias_for_bits(2, 8, aliases, widths), 2)
        self.assertEqual(register_alias_for_bits(3, 32, aliases, widths), 3)
        self.assertEqual(register_alias_for_bits(0x10190, 32, aliases, widths), 400)

    def test_type_kind_tags_share_a_module_sequence(self):
        allocator = X86VectorRegisterAllocator()
        self.assertEqual([allocator.allocate(kind) for kind in (13, 2, 2, 13)], [400, 405, 409, 412])
        self.assertEqual(allocator.next_ordinal, 4)
        self.assertEqual(X86VectorRegisterAllocator().allocate(2), 401)

    def test_module_sequence_reproduces_original_counter_and_bound(self):
        evidence = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125" / "vectorizer-temporary-allocation.json"
        for row in json.loads(evidence.read_text())["results"]:
            with self.subTest(prior=row["prior_native_allocations"], taken=row["source_exit_taken"]):
                allocator = X86VectorRegisterAllocator()
                registers = [allocator.allocate(13 if i % 2 == 0 else 2) for i in range(row["prior_native_allocations"])]
                data = b"".join(struct.pack("<H", register) for register in registers)
                self.assertEqual(hashlib.sha256(data).hexdigest(), row["prior_ids_sha256"])
                self.assertEqual((allocator.allocate(13), allocator.allocate(13)), (row["counter"], row["bound"]))
                self.assertEqual(allocator.next_ordinal, row["final_ordinal"])
