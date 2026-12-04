import unittest
from dataclasses import replace

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, X86_NOPS, remove_decoded_nops
from ibot.reference.inline_module import DirectTarget, dispatch_decoded_inlining, inline_decoded_calls, is_tail_call
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.x86_shortening import Instruction


def row(opcode, *operands, location=0):
    return Instruction(opcode, 0, location, operands)


def describe(instruction):
    call = instruction.opcode == "CALL64pcrel32"
    return InlineInstruction(5 if call else 1, calls=call, returns=instruction.opcode == "RET64")


def leaf(*code):
    return DecodedFunction(8, (DecodedBlock(8, code, 5),), (8,), 5)


class DispatchedInliningTest(unittest.TestCase):
    def test_only_native_nop_family_is_removed(self):
        kept = (row("PAUSE"), row("ENDBR64"), row("RET64"))
        function = leaf(row("NOOPW"), *kept, *(row(name) for name in sorted(X86_NOPS)))
        self.assertEqual(remove_decoded_nops(function).blocks[0].code, kept)
        retained = replace(function, preserve_nops=True)
        self.assertIs(remove_decoded_nops(retained), retained)

    def test_nop_removal_and_cfg_cleanup_use_different_function_flags(self):
        blocks = (DecodedBlock(0, (row("MOV64rr"),), 8, (Edge(1, EdgeKind.FALLTHROUGH, 8, 0),)),
                  DecodedBlock(1, (row("NOOP"),), 8, (Edge(2, EdgeKind.FALLTHROUGH, 8, 0),)),
                  DecodedBlock(2, (row("RET64"),), 8))
        fn = DecodedFunction(0, blocks, (0, 1, 2), 8)
        for excluded in (replace(fn, translatable=False), replace(fn, state=1), replace(fn, excluded=True)):
            with self.subTest(excluded=excluded):
                phases = []
                def observe(site, functions):
                    if site.name in ("RemoveNops", "NormalizeCFG"):
                        phases.append(functions[1])

                dispatch_decoded_inlining({1: excluded}, {}, describe, on_pass=observe)
                self.assertEqual(len(phases), 3)
                for result in phases:
                    self.assertEqual(result.layout, (0, 1, 2))
                    self.assertEqual(result.blocks[1].code, ())
                    self.assertEqual(result.blocks[0].successors, blocks[0].successors)

    def test_late_cleanup_forwards_an_inlined_return_and_keeps_edge_profile(self):
        call = row("CALL64pcrel32", (5, 77), location=904)
        edge = Edge(32, EdgeKind.FALLTHROUGH, 71, 3)
        blocks = (DecodedBlock(19, (row("RET64"),), 6),
                  DecodedBlock(9, (row("MOV64rr"),), 71, (edge,)),
                  DecodedBlock(32, (call,), 6, (Edge(19, EdgeKind.FALLTHROUGH, 6, 1),)))
        source = {700: leaf(row("NOOP"), row("RET64")), 301: DecodedFunction(9, blocks, (9, 32, 19), 71)}
        run = dispatch_decoded_inlining(source, {77: DirectTarget(700)}, describe)
        caller = run.functions[301]
        self.assertEqual(caller.layout, (9, 19))
        self.assertEqual(tuple(b.label for b in caller.blocks), (19, 9))
        self.assertEqual(caller.blocks[1].successors, (replace(edge, target=19),))
        self.assertEqual(run.functions[700].count, 0)
        self.assertEqual(run.inlining.clones, ((301, 32, 904, 700, 6, -5),))
        self.assertEqual(source[301].blocks[-1].code, (call,))
        self.assertEqual(source[700].count, 5)

    def test_disabled_inlining_cold_blocks_and_secondary_targets_keep_the_call(self):
        call = row("CALL64pcrel32", (5, 91))
        for count, ordinal, settings in ((0, 0, {}), (UNKNOWN_COUNT, 0, {}), (1, 2, {}), (1, 0, {"DoInline": 0})):
            caller = leaf(call, row("RET64"))
            caller = replace(caller, blocks=(replace(caller.blocks[0], count=count),))
            source = {100: caller, 590: leaf(row("RET64"))}
            run = dispatch_decoded_inlining(source, {91: DirectTarget(590, ordinal)}, describe, settings)
            self.assertEqual(run.functions, source)
            if settings:
                self.assertIsNone(run.inlining)

    def test_wrapper_tail_jump_becomes_a_call_inside_an_ordinary_caller(self):
        def descriptor(instruction):
            tail = is_tail_call(instruction)
            return describe(instruction)._replace(tail=tail, calls=tail or instruction.opcode == 'CALL64pcrel32')

        ret = row('RET64')
        source = {10: leaf(row('CALL64pcrel32', (5, 20)), ret)}
        for tag in (4, 5):
            jump = row('JMP_4', (5, 78), (6, 0), (2, tag << 56 | 1))
            source[20] = leaf(row('MOV32rr'), jump)
            run = dispatch_decoded_inlining(source, {20: DirectTarget(20)}, descriptor)
            self.assertEqual(len(run.inlining.clones), 1)
            self.assertEqual(run.functions[10].blocks[0].code, (
                row('MOV32rr'), row('CALL64pcrel32', (5, 78), (6, 0)), ret))

    def test_single_indirect_jump_and_callee_only_admission(self):
        call = row('CALL64pcrel32', (5, 20))
        host = leaf(call, row('RET64'))
        trampoline = leaf(row('JMP64r', (1, 51)))
        symbols = {20: DirectTarget(20)}
        self.assertFalse(inline_decoded_calls({10: host, 20: trampoline}, symbols, describe).clones)
        enabled = inline_decoded_calls({10: host, 20: trampoline}, symbols, describe, ignore_trampolines=False)
        self.assertEqual(enabled.functions[10].blocks[0].code, (*trampoline.blocks[0].code, row('RET64')))
        skipped = inline_decoded_calls({10: host, 20: replace(trampoline, inline_candidate_allowed=False)},
                                       symbols, describe, ignore_trampolines=False)
        self.assertIn(20, skipped.order)
        self.assertFalse(skipped.clones)

    def test_refreshing_a_nested_callee_changes_outer_call_eligibility(self):
        def direct(key):
            return row("CALL64pcrel32", (5, key))

        source = {11: leaf(direct(72), row("RET64")), 72: leaf(direct(203), row("RET64")),
                  203: leaf(row("ADD64rr"), row("RET64"))}
        symbols = {address: DirectTarget(address) for address in source}
        first = dispatch_decoded_inlining(source, symbols, describe)
        last = dispatch_decoded_inlining(source, symbols, describe, top_down=True)
        self.assertEqual(first.functions[11].blocks[0].code, source[11].blocks[0].code)
        self.assertEqual(last.functions[11].blocks[0].code, (row("ADD64rr"), row("RET64")))
        self.assertEqual(last.inlining.order, (203, 72, 11))

    def test_non_leaf_option_and_implicit_stack_use_are_independent(self):
        host = leaf(row("CALL64pcrel32", (5, 20)), row("RET64"))
        callee = leaf(row("CALL64r", (1, 60)), row("RET64"))
        for non_leaf in (False, True):
            for stack_use in (False, True):
                with self.subTest(non_leaf=non_leaf, stack_use=stack_use):
                    def operand_info(instruction):
                        if instruction.opcode == "CALL64r":
                            return InlineInstruction(3, calls=True, accesses_stack_pointer=stack_use)
                        return describe(instruction)

                    result = dispatch_decoded_inlining({10: host, 20: callee}, {20: DirectTarget(20)},
                                                       operand_info, inline_non_leaf=non_leaf)
                    self.assertEqual(bool(result.inlining.clones), non_leaf and not stack_use)
