import unittest

from ibot.reference.decoded_call_promotion import RIP
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_direct_call_image, emit_guarded_call_image
from ibot.reference.inline_module import DirectTarget
from ibot.reference.split_call_image import RelativeTableBlocks, emit_guarded_split_call_image
from ibot.reference.translation_metadata import apply_runtime_relocations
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
    def test_unbound_table_slot_survives_function_layout(self):
        table = RelativeTableBlocks(0x2000, ((10, 13), None, (10, 13)))
        built = emit_guarded_split_call_image(
            {10: function()}, (10,), {}, encode_fixed, fragments={10: {13: 0}},
            block_symbols={10: {13: 101}}, block_alignments={}, source_rvas={}, relative_tables={88: table},
        )
        self.assertEqual(built.image.relocations, ((6, 1, 1, 0, 8, 8, 8), (6, 1, 1, 0, 16, 16, 8)))
        self.assertEqual(built.image.code[8:], bytes.fromhex("f8ffffff 00000000 f8ffffff"))

    def test_table_slots_follow_split_blocks_and_a_relative_field_before_an_immediate(self):
        ret = function().blocks[0].code[0]
        memory = ((1, RIP), (2, 1), (1, 0), (5, 88), (1, 0))
        compare = Instruction("CMP8mi", 0, 0, (*memory, (2, 1)))
        call = Instruction("CALL64pcrel32", 0, 7, ((5, 90),))
        caller = DecodedFunction(1, (DecodedBlock(1, (compare, call), 9), DecodedBlock(2, (ret,), 0)), (1, 2), 9)

        def encode(row):
            if row.opcode == "CMP8mi":
                self.assertEqual(row.operands[3], (2, 0))
                return bytes.fromhex("803d0000000001")
            return encode_fixed(row)

        table = RelativeTableBlocks(0x1080, ((10, 2), (20, 13), (10, 2)))
        built = emit_guarded_split_call_image({10: caller, 20: function()}, (10, 20), {90: DirectTarget(20)}, encode,
                                             fragments={10: {1: 0, 2: 1}, 20: {13: 0}},
                                             block_symbols={10: {1: 101, 2: 102}, 20: {13: 113}}, block_alignments={},
                                             source_rvas={}, relative_tables={88: table, 89: table})
        self.assertEqual(built.original_relocations, ())
        self.assertEqual(built.image.extents, {(10, 0): (0, 12), (20, 0): (12, 13), (10, 1): (13, 14)})
        self.assertEqual(built.image.relocations, ((1, 1, 1, 16, 0, 2, 5), (1, 1, 1, 12, 7, 8, 4),
                                                  (6, 1, 1, 13, 16, 16, 16), (6, 1, 1, 12, 20, 20, 16),
                                                  (6, 1, 1, 13, 24, 24, 16)))
        self.assertEqual(built.image.code, bytes.fromhex("803d0900000001 e800000000 c3c3 6690 fdffffff fcffffff fdffffff"))

    def test_split_writer_binds_a_copied_data_load_and_a_tail_across_the_intervening_function(self):
        local = Instruction("JMP_1", 0, 0, ((5, 22),))
        target = Instruction("JMP_1", 0, 0, ((5, 99), (6, 0), (2, 4 << 56)))
        load = Instruction("LEA64r", 0, 99, ((1, 1), (1, RIP), (2, 1), (1, 0), (5, 66), (1, 0)))
        caller = DecodedFunction(1, (DecodedBlock(1, (local,), 5), DecodedBlock(2, (load, target), 0)), (1, 2), 5)

        def encode(row):
            if row.opcode == "LEA64r":
                self.assertEqual(row.operands[4], (2, 0))
                return bytes.fromhex("488d0500000000")
            return encode_fixed(row)

        linked = emit_guarded_split_call_image({10: caller, 20: function()}, (10, 20), {99: DirectTarget(20)}, encode,
                                              fragments={10: {1: 0, 2: 1}, 20: {13: 0}},
                                              block_symbols={10: {1: 11, 2: 22}, 20: {13: 11}},
                                              block_alignments={}, source_rvas={66: 0x2000})
        self.assertEqual(linked.image.extents, {(10, 0): (0, 2), (20, 0): (2, 3), (10, 1): (3, 12)})
        self.assertEqual(linked.image.code, bytes.fromhex("eb01 c3 488d0500000000 ebf6"))
        self.assertEqual(linked.original_relocations, ((1, 0, 1, 0x2000, 3, 6, 4),))

    def test_local_condition_then_tail_jump_to_original_code(self):
        condition = Instruction("JCC_1", 0, 0, ((5, 99), (2, 4)))
        tail = Instruction("JMP_4", 0, 0, ((5, 91), (6, 0), (2, 4 << 56)))
        ret = Instruction("RET64", 0, 0, ())

        def emit(jump):
            blocks = (DecodedBlock(0, (condition, jump), 2), DecodedBlock(1, (ret,), 1))
            fn = DecodedFunction(0, blocks, (0, 1), 2)
            return emit_guarded_call_image({1: fn}, (1,), {}, encode_fixed,
                                           block_symbols={1: {0: 97, 1: 99}}, source_rvas={91: 0x4000},
                                           original_address_tag=None)

        result = emit(tail)
        self.assertEqual(result.image.code, bytes.fromhex("74 05 e9 00000000 c3"))
        self.assertEqual(result.image.relocations, ((3, 1, 1, 7, 0, 1, 1),))
        self.assertEqual(result.original_relocations, ((1, 0, 1, 0x4000, 2, 3, 4),))
        with self.assertRaisesRegex(ValueError, "branch destination"):
            emit(tail._replace(operands=tail.operands[:1]))

    def test_short_tail_to_registered_secondary_entry_and_before_section(self):
        tail = Instruction("JMP_4", 0, 0, ((5, 91), (6, 0), (2, 4 << 56)))
        caller = DecodedFunction(0, (DecodedBlock(0, (tail,), 1),), (0,), 1)
        ret = function().blocks[0].code
        callee = DecodedFunction(14, (DecodedBlock(14, ret, 1), DecodedBlock(15, ret, 1)), (14, 15), 1)
        args = dict(alignment=1, source_rvas={91: 0x1e0}, original_address_tag=None, translated_rva=0x200)
        local = emit_guarded_call_image({1: caller, 2: callee}, (1, 2), {91: DirectTarget(2, 1)}, encode_fixed,
                                        secondary_entries={91: 15}, **args)
        self.assertEqual(local.image.code, bytes.fromhex("eb01 c3 c3"))
        self.assertEqual(local.image.relocations, ((3, 1, 1, 3, 0, 1, 1),))
        with self.assertRaisesRegex(ValueError, "section-relative relocation range"):
            emit_guarded_call_image({1: caller}, (1,), {}, encode_fixed, **args)

    def test_scalar_rip_load_relocation_names_the_original_literal(self):
        operands = ((1, 135), (1, 58), (2, 1), (1, 0), (5, 91), (1, 0))
        load = Instruction("MOVSDrm", 0, 12, operands)
        ret = Instruction("RET64", 0, 20, ())

        def encode(row):
            if row == ret:
                return b"\xc3"
            self.assertEqual(row.operands[4], (2, 0))
            return bytes.fromhex("f20f100500000000")

        def build(row):
            fn = DecodedFunction(2, (DecodedBlock(2, (row, ret), 7),), (2,), 7)
            return emit_guarded_call_image({1: fn}, (1,), {}, encode, source_rvas={91: 0x4140}, original_address_tag=None)

        self.assertEqual(build(load).original_relocations, ((1, 0, 1, 0x4140, 0, 4, 4),))
        with self.assertRaisesRegex(ValueError, "original-address load"):
            build(load._replace(operands=(operands[0], (1, 51), *operands[2:])))

    def test_rip_fixup_preserves_immediate_after_a_memory_first_operand(self):
        memory = ((1, RIP), (2, 1), (1, 0), (5, 77), (1, 0))
        for opcode, literal, prefix in (("TEST8mi", b"\x02", "f605"), ("MOV64mi32", bytes(4), "48c705")):
            with self.subTest(opcode=opcode):
                row = Instruction(opcode, 0, 42, (*memory, (2, int.from_bytes(literal, "little"))))
                fn = DecodedFunction(1, (DecodedBlock(1, (row,), 1),), (1,), 1)
                opcode_bytes = bytes.fromhex(prefix)
                blank = opcode_bytes + bytes(4) + literal

                def encode(inst):
                    self.assertEqual(inst.operands, (*memory[:3], (2, 0), *row.operands[4:]))
                    return blank

                built = emit_guarded_call_image({1: fn}, (1,), {}, encode,
                                                source_rvas={77: 0x1340}, original_address_tag=None)
                self.assertEqual(built.original_relocations, ((1, 0, 1, 0x1340, 0, len(opcode_bytes), 4 + len(literal)),))
                for translated in (0x1000, 0x2000):
                    code = bytearray(built.image.code)
                    self.assertTrue(apply_runtime_relocations(code, (), built.original_relocations, 0, translated))
                    disp = (0x1340 - translated - len(blank)).to_bytes(4, "little", signed=True)
                    self.assertEqual(code, opcode_bytes + disp + literal)

    def test_presence_of_original_address_tag_controls_absolute_guard_fixup(self):
        tag = 0x74
        load = Instruction("MOV64ri", 0, 29, ((1, 0x79), (5, 17), (6, 0)))
        blank = bytes.fromhex("49ba") + bytes(8)

        def emit(row):
            fn = DecodedFunction(3, (DecodedBlock(3, (row,), 1),), (3,), 1)
            return emit_guarded_call_image({18: fn}, (18,), {}, lambda _: blank,
                                           source_rvas={17: 0x2200}, original_address_tag=tag)

        for value in (0, 1):
            tagged = load._replace(operands=(*load.operands, (2, (tag << 56) | value)))
            self.assertEqual(emit(tagged).original_relocations, ((0, 0, 1, 0x2200, 0, 2, 0),))
        with self.assertRaisesRegex(ValueError, "original-address load"):
            emit(load)

    def test_near_conditional_and_short_jump_share_a_block(self):
        conditional = Instruction("JCC_1", 0, 0, ((5, 303), (2, 4)))
        jump = Instruction("JMP_1", 0, 0, ((5, 202),))
        nop = Instruction("NOOP", 0, 0, ())
        ret = Instruction("RET64", 0, 0, ())
        blocks = (DecodedBlock(1, (conditional, jump), 8), DecodedBlock(2, (nop,) * 128 + (ret,), 4),
                  DecodedBlock(3, (ret,), 4))
        fn = DecodedFunction(1, blocks, (1, 2, 3), 8)
        image = emit_direct_call_image({9: fn}, (9,), {}, lambda r: b"\x90" if r == nop else b"\xc3",
                                       block_symbols={9: {1: 101, 2: 202, 3: 303}})
        self.assertEqual(image.code[:8], bytes.fromhex("0f84 83000000 eb00"))
        self.assertEqual(image.relocations, ((1, 1, 1, 137, 0, 2, 4), (3, 1, 1, 8, 6, 7, 1)))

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
        with self.assertRaisesRegex(ValueError, "secondary entry"):
            emit_direct_call_image(functions, (2, 7), {35: DirectTarget(7, 1)}, encode_fixed)

    def test_secondary_symbols_with_the_same_ordinal_bind_to_their_own_blocks(self):
        ret = function().blocks[0]
        blocks = tuple(DecodedBlock(i, ret.code, ret.count) for i in (10, 20, 30))
        callee = DecodedFunction(10, blocks, (10, 30, 20), 18)
        functions = {1: function(35), 2: function(36), 7: callee}
        entries = {35: DirectTarget(7, 1), 36: DirectTarget(7, 1)}
        image = emit_direct_call_image(functions, (7, 1, 2), entries, encode_fixed, alignment=1,
                                       secondary_entries={35: 20, 36: 30})
        self.assertEqual([r[3] for r in image.relocations], [2, 1])
        with self.assertRaisesRegex(ValueError, "absent from its function layout"):
            emit_direct_call_image(functions, (7, 1, 2), entries, encode_fixed, secondary_entries={35: 20, 36: 40})

    def test_jump_width_uses_block_start_even_for_a_short_reachable_target(self):
        jump = Instruction("JMP_1", 0, 0, ((5, 700),))
        nop = Instruction("NOOP", 0, 0, ())
        ret = Instruction("RET64", 0, 0, ())
        symbols = {40: {3: 510, 1: 590, 9: 700}}
        for count, expected_jump in ((124, bytes.fromhex("eb 01")), (125, bytes.fromhex("e9 01000000"))):
            blocks = (DecodedBlock(3, (nop,) * count + (jump,), 4), DecodedBlock(1, (ret,), 0),
                      DecodedBlock(9, (ret,), 4))
            functions = {40: DecodedFunction(3, blocks, (3, 1, 9), 4)}
            image = emit_direct_call_image(functions, (40,), {}, lambda row: b"\x90" if row == nop else b"\xc3",
                                           block_symbols=symbols)
            self.assertEqual(image.code[count:-2], expected_jump)
            record, = image.relocations
            self.assertEqual(record[3:], (len(image.code) - 1, count, count + 1, len(expected_jump) - 1))
