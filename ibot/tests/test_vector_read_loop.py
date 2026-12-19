from dataclasses import replace
import unittest

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.vector_lift_operands import LiftedOperands
from ibot.reference.vector_lift_values import Value
from ibot.reference.vector_read_loop import (ReadLoopAllocation, assign_float_read, lower_float_read, plan_float_read,
                                           plan_integer_stack_alignment, plan_read_stack_alignment, read_loop_invariants)
from ibot.reference.vector_registers import X86VectorRegisterAllocator
from ibot.reference.x86_shortening import Instruction


def instruction(name, *operands):
    return Instruction(name, 0, 0, operands)


class VectorReadLoopTest(unittest.TestCase):
    def setUp(self):
        self.regs = {"RAX": 1, "RDX": 2, "EDX": 3, "RSP": 30}
        self.allocation = ReadLoopAllocation(4, 5, 6, 3, 1, 7, (4, 2, 6))
        index, bound = (1, 1), (1, 9)
        self.entry = DecodedBlock(3, (instruction("XOR64rr", index, index, index),), 20,
                                  (Edge(8, EdgeKind.FALLTHROUGH, 20, 0),))
        self.rows = (instruction("VMOVSSrm", (1, 8), (1, 10), (2, 4), index, (2, 0), (1, 0)),
                     instruction("ADD64ri8", index, index, (2, 1)), instruction("CMP64rr", index, bound),
                     instruction("JCC_1", (5, 8), (2, 5)))
        self.edges = Edge(8, EdgeKind.TAKEN, 40, 0), Edge(2, EdgeKind.FALLTHROUGH, 20, 0)
        self.end = DecodedBlock(2, (instruction("RET64"),), 20)

    def function(self, rows):
        loop = DecodedBlock(8, rows, 60, self.edges)
        return DecodedFunction(3, (self.entry, loop, self.end), (3, 8, 2), 20)

    def test_guard_restores_and_scalar_tail(self):
        source = self.function(self.rows)
        lowered = lower_float_read(source, 3, 8, self.regs, self.allocation)
        self.assertEqual(source.blocks[1].code, self.rows)
        self.assertEqual(lowered.layout, (3, 8, 2, 9, 10, 11, 12, 13, 14))
        blocks = {b.label: b for b in lowered.blocks}
        guard = blocks[3].code
        self.assertEqual(guard[-3].operands, ((1, 9), (2, 8)))
        self.assertEqual(guard[-2].operands, ((5, 12), (2, 6)))
        self.assertEqual(blocks[14].code[0].operands, ((1, 7), *self.rows[0].operands[1:]))
        self.assertEqual(tuple(b.count for b in lowered.blocks[-6:]), (20, UNKNOWN_COUNT, 20, UNKNOWN_COUNT, 20, 20))
        self.assertEqual([row.operands for row in blocks[10].code if row.opcode == "POP64r"],
                         [((1, 6),), ((1, 2),), ((1, 4),)])
        self.assertEqual(blocks[11].successors[0].target, 8)
        self.assertEqual(blocks[10].successors[0].target, 2)

    def test_virtual_graph_before_and_after_assignment(self):
        registers = {**self.regs, "XMM6": 8, "YMM6": 7}
        allocator = X86VectorRegisterAllocator(19)
        plan = plan_float_read(self.function(self.rows), 3, 8, registers, allocator=allocator)
        self.assertEqual(plan.temporaries, (476, 480, 484, 488, 492, 496))
        self.assertEqual(allocator.next_ordinal, 25)
        join, tail, setup, packed = plan.function.blocks[-4:]
        self.assertEqual(join.successors[0].samples, 1)
        self.assertEqual(tail.code, ())
        self.assertEqual(setup.code[2], instruction("MOV32ri", (1, registers["RDX"]), (2, 0)))
        self.assertEqual(packed.code[0].operands, ((1, 7), (1, 10), (2, 4), (1, 496), (2, 0), (1, 0)))
        self.assertEqual(packed.code[-1].operands, ((5, packed.label), (2, 4)))
        self.assertEqual(packed.successors[0].target, join.label)
        result = assign_float_read(plan, registers, self.allocation)
        self.assertEqual(result, lower_float_read(self.function(self.rows), 3, 8, registers, self.allocation))
        with self.assertRaisesRegex(ValueError, "YMM destination"):
            assign_float_read(plan, registers, replace(self.allocation, packed_result=10))

    def test_mixed_frame_counts_saved_bytes_and_uses_exact_register_ids_for_scratch(self):
        rax, rbx, eax, ymm6 = 1, 2, 3, 4
        widths = {rax: 8, rbx: 8, eax: 4, ymm6: 32}
        self.assertEqual(plan_read_stack_alignment((rax, rbx), (ymm6, eax), widths), (rax, 12))
        self.assertEqual(plan_read_stack_alignment((rax, rbx), (ymm6, rax), widths), (rbx, 8))

    def test_integer_stack_frame_places_padding_between_saves_and_the_body(self):
        registers = {**self.regs, "XMM6": 8, "YMM6": 7}
        plan = plan_float_read(self.function(self.rows), 3, 8, registers)
        sp = (1, registers["RSP"])
        candidates = (6, 4, 9, 2, 1)
        for saved, scratch, pad in (((), 1, 0), ((1,), 2, 8), ((1, 2, 6, 9), 4, 0)):
            with self.subTest(saved=saved):
                alignment = plan_integer_stack_alignment(candidates, saved)
                self.assertEqual(alignment, (scratch, pad))
                graph = assign_float_read(plan, registers, replace(self.allocation, saved=saved),
                                          replay_original_saves=True, repair_branches=False,
                                          stack_alignment=alignment, low32={4: 5})
                _, done, tail, bypass, setup, _ = graph.blocks[-6:]
                self.assertEqual(bypass.code[0], instruction("PUSH64r", (1, scratch)))
                self.assertEqual(bypass.code[5], instruction("MOV64rm", (1, scratch), (1, scratch), (2, 1),
                                                             (1, 0), (2, -8), (1, 0)))
                reserve = (instruction("SUB64ri8", sp, sp, (2, pad)),) if pad else ()
                release = (instruction("ADD64ri8", sp, sp, (2, pad)),) if pad else ()
                self.assertEqual(bypass.code[6:], (*[instruction("PUSH64r", (1, r)) for r in saved], *reserve))
                self.assertEqual(setup.code[:len(bypass.code)], bypass.code)
                self.assertEqual(setup.code[len(bypass.code)], instruction("PUSH64r", (1, registers["RAX"])))
                restore = (*release, *[instruction("POP64r", (1, r)) for r in reversed(saved)],
                           instruction("MOV64rm", sp, sp, (2, 1), (1, 0), (2, 0), (1, 0)))
                self.assertEqual(done.code, restore)
                self.assertEqual(tail.code, restore)

    def test_packed_arithmetic_uses_loaded_lanes_and_keeps_the_tied_fma_input(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12, "MXCSR": 20}
        x, y = (1, 8), (1, 11)
        add = instruction("VADDSSrr_Int", y, x, x)
        fma = instruction("VFMADD213SSr_Int", y, y, x, x)
        body = (self.rows[0], add, fma, *self.rows[1:])
        packed = plan_float_read(self.function(body), 3, 8, regs).function.blocks[-1]
        self.assertEqual(packed.code[1:3], (instruction("VADDPSYrr", (1, 12), (1, 7), (1, 7), (1, 20)),
                                            instruction("VFMADD213PSYr", (1, 12), (1, 12), (1, 7), (1, 7), (1, 20))))
        with self.assertRaisesRegex(ValueError, "outside the indexed loop"):
            plan_float_read(self.function((self.rows[0], fma, *self.rows[1:])), 3, 8, regs)

    def test_different_step_is_outside_this_recipe(self):
        increment = self.rows[1]._replace(operands=(*self.rows[1].operands[:2], (2, 2)))
        source = self.function((self.rows[0], increment, *self.rows[2:]))
        with self.assertRaisesRegex(ValueError, "unit-stride"):
            lower_float_read(source, 3, 8, self.regs, self.allocation)

    def test_logical_operations_have_three_vector_operands(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12}
        x, y = (1, 8), (1, 11)
        ops = (instruction("VANDPSrr", y, x, x), instruction("VORPSrr", y, y, x), instruction("VXORPSrr", x, x, y))
        source = self.function((self.rows[0], *ops, *self.rows[1:]))
        packed = plan_float_read(source, 3, 8, regs).function.blocks[-1]
        self.assertEqual(packed.code[1:4], (instruction("VPANDYrr", (1, 12), (1, 7), (1, 7)),
                                            instruction("VPORYrr", (1, 12), (1, 12), (1, 7)),
                                            instruction("VXORPSYrr", (1, 7), (1, 7), (1, 12))))

    def test_two_uses_share_the_broadcast_of_the_reaching_register(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12, "XMM2": 14, "YMM2": 15, "MXCSR": 20}
        roots = list(range(31))
        roots[8], roots[11], roots[14] = 7, 12, 15
        entry = [Value("entry", -1, r) for r in roots]
        entry[7], entry[12], entry[15] = Value("merge", 8, 7), Value("instruction", 3, 1), Value("instruction", 8, 2)
        definitions = {3: [(1, LiftedOperands(12, 12, (), ()))]}
        sources = read_loop_invariants(8, entry, definitions, regs, roots)
        self.assertEqual(sources, {11: 12})
        x, weight, acc = (1, 8), (1, 11), (1, 14)
        ops = (instruction("VMULSSrr_Int", acc, x, weight), instruction("VADDSSrr_Int", acc, acc, weight))
        plan = plan_float_read(self.function((self.rows[0], *ops, *self.rows[1:])), 3, 8, regs, invariant_sources=sources)
        setup, packed = plan.function.blocks[-2:]
        self.assertEqual([row for row in setup.code if row.opcode == "VBROADCASTSSYrr"],
                         [instruction("VBROADCASTSSYrr", (1, 12), (1, 12))])
        self.assertEqual(packed.code[1:3], (instruction("VMULPSYrr", (1, 15), (1, 7), (1, 12), (1, 20)),
                                            instruction("VADDPSYrr", (1, 15), (1, 15), (1, 12), (1, 20))))

    def test_indexed_memory_uses_the_packed_index_and_a_fixed_address_gets_a_broadcast(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12}
        x, y = (1, 8), (1, 11)
        indexed = ((1, 10), (2, 4), (1, 1), (2, 4), (1, 0))
        fixed = ((1, 10), (2, 1), (1, 0), (2, 12), (1, 0))
        rows = (self.rows[0], instruction("VMULSSrm_Int", y, x, *indexed),
                instruction("VFMADD231SSm_Int", y, y, x, *fixed), *self.rows[1:])
        plan = plan_float_read(self.function(rows), 3, 8, regs)
        self.assertEqual(plan.broadcasts, (425,))
        packed = plan.function.blocks[-1].code
        self.assertEqual(packed[1], instruction("VMULPSYrm", (1, 12), (1, 7), *indexed[:2],
                                                (1, plan.temporaries.packed_index), *indexed[3:]))
        self.assertEqual(packed[2], instruction("VBROADCASTSSYrm", (1, 425), *fixed))
        allocated = assign_float_read(plan, regs, replace(self.allocation, broadcast_registers=(51,)))
        self.assertEqual(allocated.blocks[-1].code[3], instruction("VFMADD231PSYr", (1, 12), (1, 12), (1, 7), (1, 51)))

    def test_integer_adds_share_one_setup_constant_across_bit_transfers(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12, "R11D": 21}
        scalar = (1, 21)
        add = instruction("ADD32ri8", scalar, scalar, (2, 3))
        rows = (self.rows[0], instruction("VMOVPDI2DIrr", scalar, (1, 8)), add, add,
                instruction("VMOVDI2PDIrr", (1, 11), scalar), *self.rows[1:])
        plan = plan_float_read(self.function(rows), 3, 8, regs)
        self.assertEqual(plan.arithmetic_temporaries, (425, 429, 432, 437, 441))
        setup, packed = plan.function.blocks[-2:]
        self.assertEqual(setup.code[-3:], (instruction("MOV32ri", (1, 432), (2, 3)),
                                           instruction("VMOVDI2PDIrr", (1, 429), (1, 432)),
                                           instruction("VBROADCASTSSYrr", (1, 429), (1, 429))))
        self.assertEqual(packed.code[1:5], (instruction("VMOVDQUYrr", (1, 425), (1, 7)),
                                            instruction("VPADDDYrr", (1, 437), (1, 425), (1, 429)),
                                            instruction("VPADDDYrr", (1, 441), (1, 437), (1, 429)),
                                            instruction("VMOVDQUYrr", (1, 12), (1, 441))))

    def test_round_uses_the_scalar_value_when_its_merge_register_differs(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "ZMM0": 20, "XMM1": 11, "YMM1": 12, "ZMM1": 21, "MXCSR": 24}
        add = instruction("VADDSSrr_Int", (1, 11), (1, 8), (1, 8))
        rounded = instruction("VROUNDSSri_Int", (1, 11), (1, 8), (1, 11), (2, 1))
        source = self.function((self.rows[0], add, rounded, *self.rows[1:]))
        corrected = plan_float_read(source, 3, 8, regs)
        original = plan_float_read(source, 3, 8, regs, replay_original_round_source=True)
        self.assertEqual(corrected.function.blocks[-1].code[2], instruction("VROUNDPSYri", (1, 425), (1, 21), (2, 1)))
        self.assertEqual(original.function.blocks[-1].code[2], instruction("VROUNDPSYri", (1, 425), (1, 20), (2, 1)))

    def test_float_to_int_keeps_truncation_or_replays_the_original_rounding_opcode(self):
        regs = {**self.regs, "XMM0": 8, "YMM0": 7, "XMM1": 11, "YMM1": 12, "R11D": 21, "MXCSR": 24}
        convert = instruction("VCVTTSS2SIrr_Int", (1, 21), (1, 8))
        move = instruction("VMOVDI2PDIrr", (1, 11), (1, 21))
        source = self.function((self.rows[0], convert, move, *self.rows[1:]))
        for replay, opcode in ((False, "VCVTTPS2DQYrr"), (True, "VCVTPS2DQYrr")):
            plan = plan_float_read(source, 3, 8, regs, replay_original_float_to_int=replay)
            self.assertEqual(plan.function.blocks[-1].code[1:3],
                             (instruction(opcode, (1, 425), (1, 7), (1, 24)), instruction("VMOVDQUYrr", (1, 12), (1, 425))))

    def test_simd_preservation_reserves_a_full_vector_and_restores_in_reverse_order(self):
        regs = {**self.regs, "YMM1": 12, "YMM2": 13}
        allocation = replace(self.allocation, saved=(2, 12, 13))
        lowered = lower_float_read(self.function(self.rows), 3, 8, regs, allocation, replay_original_saves=True)
        sp = (1, regs["RSP"])
        memory = (sp, (2, 1), (1, 0), (2, 0), (1, 0))
        reserve = instruction("SUB64ri32", sp, sp, (2, 32))
        release = instruction("ADD64ri32", sp, sp, (2, 32))
        saved = (instruction("PUSH64r", (1, 2)), reserve, instruction("VMOVDQUYmr", *memory, (1, 12)),
                 reserve, instruction("VMOVDQUYmr", *memory, (1, 13)))
        restored = (instruction("VMOVDQUYrm", (1, 13), *memory), release, instruction("VMOVDQUYrm", (1, 12), *memory),
                    release, instruction("POP64r", (1, 2)))
        self.assertEqual(lowered.blocks[-3].code[:-1], saved)
        self.assertEqual(lowered.blocks[-2].code[:len(saved)], saved)
        self.assertEqual(lowered.blocks[-5].code[:len(restored)], restored)
        self.assertEqual(lowered.blocks[-4].code[:len(restored)], restored)

    def test_division_temporaries_can_have_separate_assignments(self):
        allocation = replace(self.allocation, divisor=11, remainder=12)
        result = lower_float_read(self.function(self.rows), 3, 8, self.regs, allocation)
        setup = result.blocks[-2].code
        self.assertIn(instruction("DIV64r", (1, 11)), setup)
        self.assertIn(instruction("MOV64rr", (1, 12), (1, self.regs["RDX"])), setup)
        self.assertIn(instruction("SUB64rr", (1, 4), (1, 4), (1, 12)), setup)
        self.assertIn(instruction("IMUL64rri32", (1, 6), (1, 4), (2, 1)), setup)

    def test_restore_keeps_the_committed_index_and_consumes_one_stack_slot(self):
        allocation = replace(self.allocation, saved=(4, 1, 6))
        source = self.function(self.rows)
        corrected = lower_float_read(source, 3, 8, self.regs, allocation)
        original = lower_float_read(source, 3, 8, self.regs, allocation, replay_original_saves=True)
        sp = (1, self.regs["RSP"])
        skip = instruction("LEA64r", sp, sp, (2, 1), (1, 0), (2, 8), (1, 0))
        for fixed, vendor in zip(corrected.blocks[-5:-3], original.blocks[-5:-3], strict=True):
            self.assertEqual(fixed.code, tuple(skip if row == instruction("POP64r", (1, 1)) else row for row in vendor.code))
            self.assertEqual(fixed.code.count(skip), 1)
