import struct
import unittest

from ibot.reference.amd64_direct_references import direct_reference_candidates


class Amd64DirectReferencesTest(unittest.TestCase):
    def test_opcode_and_displacement_at_section_boundaries(self):
        origin = 0x800000
        code = bytearray(b'\x90' * 0x120)
        code[:2] = bytes.fromhex('eb7f')
        code[0xFE:0x100] = bytes.fromhex('e280')
        code[0x100:0x107] = b'\x66\x0f\x84' + struct.pack('<i', -0x87)
        code[-2:] = b'\x0f\x8f'  # Truncated near branch.
        rows = direct_reference_candidates(code, origin, [(origin + 0x80, origin + 0x82)])
        self.assertEqual(rows, ((origin, origin + 2, origin + 0x81),
                                (origin + 0xFE, origin + 0x100, origin + 0x80),
                                (origin + 0x101, origin + 0x107, origin + 0x80)))
        self.assertFalse(direct_reference_candidates(code, origin, [(origin + 0x82, origin + 0x83)]))
        self.assertFalse(direct_reference_candidates(code, origin, []))
