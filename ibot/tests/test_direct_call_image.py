import unittest

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_direct_call_image
from ibot.reference.inline_module import DirectTarget
from ibot.reference.x86_shortening import Instruction


def function(target=None):
    code = (Instruction("RET64", 0, 80, ()),)
    if target is not None:
        code = (Instruction("CALL64pcrel32", 0, 74, ((5, target), (6, 0), (2, 82 << 56))), *code)
    return DecodedFunction(13, (DecodedBlock(13, code, 18),), (13,), 18)


def encode_fixed(row):
    assert row.opcode == "RET64"
    return b"\xc3"


class DirectCallImageTest(unittest.TestCase):
    def test_forward_and_backward_calls_use_section_relative_field_offsets(self):
        functions = {19: function(99), 385: function(99), 82: function()}
        image = emit_direct_call_image(functions, (385, 82, 19), {99: DirectTarget(82)}, encode_fixed)
        self.assertEqual(image.extents, {385: (0, 6), 82: (16, 17), 19: (32, 38)})
        self.assertEqual(image.relocations, ((1, 1, 1, 16, 0, 1, 4), (1, 1, 1, 16, 32, 33, 4)))
        self.assertEqual(image.code[:6], bytes.fromhex("e8 0b000000 c3"))
        self.assertEqual(image.code[32:], bytes.fromhex("e8 ebffffff c3"))
        self.assertEqual(image.unrelocated[32:], bytes.fromhex("e8 00000000 c3"))

    def test_secondary_entry_is_never_silently_linked_to_function_start(self):
        functions = {2: function(35), 7: function()}
        with self.assertRaisesRegex(ValueError, "primary entry"):
            emit_direct_call_image(functions, (2, 7), {35: DirectTarget(7, 1)}, encode_fixed)
