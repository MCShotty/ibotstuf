import unittest

from ibot.reference.vector_opcodes import admits_packed_opcode, lookup_packed_opcode


class PackedOpcodesTest(unittest.TestCase):
    def test_alternate_table_selects_a_register_source(self):
        self.assertTrue(admits_packed_opcode("VMOVSSrm"))
        self.assertEqual(lookup_packed_opcode("VMOVSSrm", 32, 256), "VMOVDQUYrm")
        self.assertEqual(lookup_packed_opcode("VMOVSSrm", 32, 256, alternate=True), "VMOVDQUYrr")
        self.assertIsNone(lookup_packed_opcode("VADDSSrm_Int", 32, 256))
        self.assertEqual(lookup_packed_opcode("VADDSSrm_Int", 32, 256, alternate=True), "VADDPSYrr")

    def test_membership_and_lookup_are_independent(self):
        self.assertFalse(admits_packed_opcode("VCVTSI2SSrr_Int"))
        self.assertEqual(lookup_packed_opcode("VCVTSI2SSrr_Int", 32, 256), "VCVTDQ2PSYrr")
        self.assertFalse(admits_packed_opcode("MOV8mr"))
        self.assertEqual(lookup_packed_opcode("MOV8mr", 8, 64, alternate=True), "VMOVPQI2QImr")
        self.assertIsNone(lookup_packed_opcode("MOV8mr", 32, 256))
        self.assertIsNone(lookup_packed_opcode("VCVTTSS2SIrr_Int", 32, 128))
        self.assertEqual(lookup_packed_opcode("VANDPSrr", 32, 256), "VPANDYrr")
