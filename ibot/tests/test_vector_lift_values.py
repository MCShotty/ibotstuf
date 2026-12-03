import unittest

from ibot.reference.vector_exit_values import ExitPhi, exported_registers, function_exit_values
from ibot.reference.vector_lift_operands import LiftedOperands
from ibot.reference.vector_lift_values import (
    BlockValues, CalleeValue, CallDefinition, Value, initial_value_graph, recover_value_graph, reset_inherited_registers,
    resolved_call, unresolved_call,
)


class VectorLiftValueTest(unittest.TestCase):
    def test_refresh_keeps_local_uses_when_the_loop_carries_the_same_producer(self):
        seeds = tuple(Value("entry", -1, i) for i in range(3))
        producer = Value("instruction", 1, 1)
        merge = Value("merge", 0, 2)
        registers = (seeds[0], producer, merge)
        read = LiftedOperands(0, 0, (), (1, 2))
        body = [(0, read), (1, LiftedOperands(1, 1, (), ())), (2, read)]
        state = BlockValues(registers, registers, {}, {0: (producer, merge), 1: (), 2: (producer, merge)}, False)
        reset = reset_inherited_registers({1: state}, {1: body}, {}, seeds)[1]
        self.assertEqual(reset.entry, (seeds[0], seeds[1], merge))
        self.assertEqual(reset.exit, registers)
        self.assertEqual(reset.reads, {0: (seeds[1], merge), 1: (), 2: (producer, merge)})

    def test_repeated_calls_import_the_same_callee_definition(self):
        empty = LiftedOperands(0, 0, (), ())
        entry = tuple(Value("entry", -1, i) for i in range(388))
        outputs = list(entry)
        outputs[247] = Value("instruction", 0, 2)
        effect = resolved_call(0x1000, outputs, entry)
        bodies = {0: [(0, empty), (1, LiftedOperands(247, 247, (), (247,))), (2, empty)]}
        state = initial_value_graph((0,), ((),), {0}, 388, bodies, calls={(0, 0): effect, (0, 2): effect})[0]
        shared = CalleeValue(0x1000, outputs[247])
        self.assertEqual(state.snapshots[0], entry)
        self.assertEqual(state.reads[1], (shared,))
        self.assertEqual(state.snapshots[2][247], Value("instruction", 0, 1))
        self.assertEqual(state.exit[247], shared)
        self.assertEqual(resolved_call(0x2000, state.exit, entry).outputs[247], shared)

    def test_unknown_calls_create_fresh_local_definitions_at_each_call(self):
        sites = {(0, i): unresolved_call(0, i) for i in (0, 1)}
        body = {0: [(i, LiftedOperands(0, 0, (), ())) for i in (0, 1)]}
        state = initial_value_graph((0,), ((),), {0}, 388, body, calls=sites)[0]
        self.assertEqual(set(sites[0, 0].outputs), {51, 54, 56, 247, 248})
        for r in sites[0, 0].outputs:
            self.assertEqual(state.snapshots[1][r], CallDefinition(0, 0, r))
            self.assertEqual(state.exit[r], CallDefinition(0, 1, r))

    def test_deferred_join_distinguishes_imported_results_from_local_definitions(self):
        rax = 51
        call = LiftedOperands(0, 0, (), ())
        write = LiftedOperands(rax, rax, (), ())
        read = LiftedOperands(2, 2, (), (rax,))
        order, parents = (0, 1, 3, 4, 2), ((), (0,), (0,), (1, 2), (3,))
        seeds = tuple(Value("entry", -1, r) for r in range(388))
        outputs = list(seeds)
        outputs[rax] = Value("instruction", 0, 0)
        imported = resolved_call(0x200, outputs, seeds)
        fallback = unresolved_call(3, 0)
        merge = Value("merge", 3, rax)
        for effect, overwrite, downstream in ((imported, False, merge), (fallback, False, fallback.outputs[rax]),
                                               (imported, True, Value("instruction", 3, 2))):
            with self.subTest(effect=effect, overwrite=overwrite):
                joined = [(0, call), (1, read)]
                if overwrite:
                    joined.append((2, write))
                bodies = {0: (), 1: [(0, write)], 2: [(0, write)], 3: joined, 4: [(0, read)]}
                calls = {(3, 0): effect}
                first = initial_value_graph(order, parents, {0}, 388, bodies, calls=calls)
                graph, _ = recover_value_graph(first, parents, {0}, bodies, calls=calls)
                self.assertEqual(graph[3].entry[rax], merge)
                self.assertEqual(graph[3].reads[1], (effect.outputs[rax],))
                self.assertEqual(graph[3].exit[rax], downstream)
                self.assertEqual(graph[4].reads[0], (downstream,))
                self.assertEqual(graph[3].snapshots[0][rax], Value("instruction", 1, 0))

    def test_merge_requires_two_definitions_and_preserves_predecessor_order(self):
        write = LiftedOperands(1, 1, (), ())
        use = LiftedOperands(2, 2, (), (1, 1))
        bodies = {0: (), 1: [(0, write)], 2: [(0, write)], 3: [(0, use)]}
        parents = ((), (0,), (0,), (2, 0, 1, 2))
        blocks = initial_value_graph(range(4), parents, {0}, 3, bodies)
        self.assertEqual(blocks[3].merges[1], (Value("instruction", 2, 0), Value("entry", -1, 1),
                                              Value("instruction", 1, 0), Value("instruction", 2, 0)))
        self.assertEqual(blocks[3].reads[0], (Value("merge", 3, 1),) * 2)
        bodies[1] = ()
        self.assertEqual(initial_value_graph(range(4), parents, {0}, 3, bodies)[3].merges, {})

    def test_first_visit_to_loop_uses_available_predecessor(self):
        add = LiftedOperands(1, 1, (2,), (1, 2))
        blocks = initial_value_graph((0, 1), ((), (0, 1)), {0}, 3, {0: (), 1: [(0, add)]})
        self.assertTrue(blocks[1].deferred)
        self.assertEqual(blocks[1].reads[0], (Value("entry", -1, 1), Value("entry", -1, 2)))
        self.assertEqual(blocks[1].exit[1:], (Value("instruction", 1, 0),) * 2)

    def test_deferred_pass_through_triggers_refresh_of_other_live_inputs(self):
        write = lambda r: LiftedOperands(r, r, (), ())
        use = LiftedOperands(3, 3, (), (1, 2))
        parents = ((), (0,), (0,), (1, 2), (3,))
        bodies = {0: (), 1: [(0, write(2))], 2: [(0, write(1)), (1, write(2))], 3: [], 4: [(0, use)]}
        order = (0, 1, 3, 4, 2)
        first = initial_value_graph(order, parents, {0}, 4, bodies)
        final, sweeps = recover_value_graph(first, parents, {0}, bodies)
        self.assertEqual(final[4].reads[0], (Value("instruction", 2, 0), Value("merge", 3, 2)))
        self.assertGreater(len(sweeps), 1)
        bodies[3].append((0, write(2)))
        first = initial_value_graph(order, parents, {0}, 4, bodies)
        final, sweeps = recover_value_graph(first, parents, {0}, bodies)
        self.assertEqual(final[4].reads[0], (Value("entry", -1, 1), Value("instruction", 3, 0)))
        self.assertEqual(sweeps, ((),))

    def test_exit_merge_with_one_definition_exports_only_eligible_registers(self):
        entry = tuple(Value("entry", -1, r) for r in range(3))
        definition = Value("instruction", 1, 0)
        states = {0: entry, 1: (entry[0], definition, definition), 2: entry}
        outputs = function_exit_values((0, 2, 1), {0: (1, 2), 1: (), 2: ()}, states)
        self.assertEqual(outputs[1], ExitPhi(1, ((2, entry[1]), (1, definition))))
        self.assertEqual(exported_registers(outputs, entry, {0, 1}), (1,))
