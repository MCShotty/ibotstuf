import unittest

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_function_order import decoded_call_graph_inputs, dispatch_ordered_inlining, order_decoded_functions
from ibot.reference.decoded_call_promotion import set_annotation
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.indirect_call_module import PromotionTags, dispatch_promoted_inlining
from ibot.reference.inline_module import DirectTarget, direct_call_target
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.promotion import CallProfileEntry
from ibot.reference.x86_shortening import Instruction


def instruction(name, *operands):
    return Instruction(name, 0, 0, operands)


def descriptor(row):
    return InlineInstruction({"CALL64pcrel32": 5, "RET64": 1, "NOOP": 1}[row.opcode],
                             calls=row.opcode == "CALL64pcrel32", returns=row.opcode == "RET64")


def function(count, *instructions):
    block = DecodedBlock(30, instructions, count)
    return DecodedFunction(30, (block,), (30,), count)


class DecodedFunctionOrderTest(unittest.TestCase):
    def test_only_a_tagged_register_jump_contributes_its_resolved_tail_profile(self):
        register_jump = instruction("JMP32r", (1, 51))
        tail = set_annotation(register_jump, 4, 1)
        profiles = (CallProfileEntry(0, 0x1000, 17, 0), CallProfileEntry(9, 0, 65, 0))
        functions = {10: function(96, instruction("NOOP"), tail), 20: function(96, register_jump),
                     30: function(65, instruction("RET64"))}
        inputs = decoded_call_graph_inputs(functions, {9: DirectTarget(30)}, lambda row: InlineInstruction(1),
                                           indirect_profiles=lambda row: profiles if row.opcode == "JMP32r" else ())
        self.assertEqual(inputs.node_addresses, (10, 30, 20))
        self.assertEqual(inputs.calls, ((0, 1, 65, 1),))

    def test_writer_excludes_the_hottest_function_after_it_receives_first_place(self):
        ret = instruction("RET64")
        functions = {100: function(1, ret), 200: function(5, ret), 700: function(50, ret)}
        excluded = {700}
        ordered = dispatch_ordered_inlining(functions, {}, descriptor, excluded_from_output=excluded)
        self.assertEqual(ordered.ordering.placement.indices, {700: 0, 200: 1, 100: 2})
        self.assertEqual(ordered.ordering.emission.entries, ((0, 700), (1, 200), (2, 100)))
        self.assertEqual(ordered.emit_order, (200, 100))
        observed = []
        dispatch_promoted_inlining(functions, {}, descriptor, {}, PromotionTags(1, 2, 3, 4, 5),
                                   excluded_from_output=excluded, on_function_order=observed.append)
        self.assertEqual(observed, [ordered.ordering])
        disabled = dispatch_ordered_inlining(functions, {}, descriptor, {"FunctionReorder": 0},
                                            excluded_from_output=excluded)
        self.assertEqual(disabled.emit_order, (100, 200))

    def test_inliner_keeps_the_return_when_a_tail_jump_enters_a_stack_using_leaf(self):
        symbols = {12: DirectTarget(424)}
        ret, load = instruction("RET64"), instruction("MOV64rm")
        leaf = function(11, load, ret)

        def describe(row):
            return InlineInstruction(1, returns=row == ret, accesses_stack_pointer=row == load)

        for opcode in ("JMP_1", "JMP_4"):
            jump = instruction(opcode, (5, 12))
            tagged = instruction(opcode, (5, 12), (6, 0), (2, 4 << 56))
            for site in (jump, tagged, instruction("CALL64pcrel32", (5, 12))):
                source = {100: function(7, site), 424: leaf}
                result = dispatch_ordered_inlining(source, symbols, describe).module.inlining
                code = result.functions[100].blocks[0].code
                if site == tagged:
                    self.assertEqual(code, (load, ret))
                    self.assertEqual(result.functions[424].count, 4)
                    self.assertEqual(result.clones[0].charged_count, 7)
                else:
                    self.assertEqual(code, (site,))
                    self.assertEqual(result.functions[424].count, 11)

    def test_tagged_tail_jumps_contribute_their_block_counts_to_function_order(self):
        symbols = {12: DirectTarget(424)}
        for opcode, size in (("JMP_1", 2), ("JMP_4", 5)):
            jump = instruction(opcode, (5, 12))
            tail = instruction(opcode, (5, 12), (6, 0), (2, 4 << 56))
            blocks = (DecodedBlock(7, (jump,), 11), DecodedBlock(8, (tail,), 4))
            root = DecodedFunction(7, blocks, (7, 8), 15)
            source = {100: root, 424: function(4, instruction("RET64"))}
            result = order_decoded_functions(source, symbols, lambda row: InlineInstruction(1 if row.opcode == "RET64" else size))
            arc, = result.graph.arcs
            self.assertEqual((arc.weight, arc.average_offset, arc.probability), (4, size, 1.0))
            self.assertIsNone(direct_call_target(tail, symbols))

    def test_offsets_follow_physical_code_and_unknown_block_weight_is_one(self):
        call = instruction("CALL64pcrel32", (5, 12))
        ret = instruction("RET64")
        last = DecodedBlock(17, (call, ret), 3)
        first = DecodedBlock(91, (instruction("NOOP"), call), UNKNOWN_COUNT)
        root = DecodedFunction(91, (last, first), (91, 17), 5)
        source = {424: function(4, ret), 200: function(UNKNOWN_COUNT, ret), 100: root}
        result = order_decoded_functions(source, {12: DirectTarget(424)}, descriptor)
        self.assertEqual(result.node_addresses, (100, 424))
        arc, = result.graph.arcs
        self.assertEqual((arc.weight, arc.average_offset), (4, (1 + 3 * 6) / 4))
        self.assertEqual(result.graph.nodes, ((12, 5), (1, 4)))
        self.assertIsNone(result.placement.indices[200])
        self.assertEqual(result.emission.emitted[-1], 200)

    def test_function_order_consumes_live_entry_counts_and_surviving_calls(self):
        call, ret = instruction("CALL64pcrel32", (5, 12)), instruction("RET64")
        source = {100: function(8, call, ret), 700: function(6, ret)}
        symbols = {12: DirectTarget(700)}
        on = dispatch_ordered_inlining(source, symbols, descriptor)
        off = dispatch_ordered_inlining(source, symbols, descriptor, {"DoInline": 0})
        self.assertEqual(on.ordering.graph.nodes, ((1, 8), (1, 0)))
        self.assertEqual(on.ordering.graph.arcs, ())
        self.assertEqual(off.ordering.graph.nodes, ((6, 8), (1, 6)))
        self.assertEqual(off.ordering.graph.arcs[0].weight, 8)
        disabled = dispatch_ordered_inlining(source, symbols, descriptor, {"FunctionReorder": 0})
        self.assertIsNone(disabled.ordering)
        self.assertEqual(disabled.module.functions, on.module.functions)
        self.assertEqual(disabled.emit_order, (100, 700))
