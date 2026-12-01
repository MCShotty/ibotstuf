import unittest
from dataclasses import replace

from ibot.reference.false_dependencies import DEFAULT_OPTIONS, DependencyDefinition, DependencyState, DependencyUse
from ibot.reference.scalar_dependency_rewrite import ScalarDependencyRegion, choose_scalar_rewrite
from ibot.reference.x86_shortening import Instruction


class ScalarCandidateTests(unittest.TestCase):
    def region(self, sources):
        # Each caller conversion reads a value written by a callee multiply on the previous iteration.
        count = len(sources)
        destinations = (136, 139, 141)[:count]
        merges = (137, 138, 140)[:count]
        parents = list(range(388))
        for i in (*destinations, *merges):
            parents[i] = i + 112
        blocks = {1: tuple(range(10, 10 + count)), 2: tuple(range(20, 20 + count))}
        rows, uses, incoming = {}, {}, {}
        writers = {parents[m]: DependencyDefinition((2, 20 + i)) for i, m in enumerate(merges)}
        for i, (dest, merge) in enumerate(zip(destinations, merges)):
            mul_source = destinations[sources[i]]
            for block, pc, opcode, operands, read in (
                (1, 10 + i, "VCVTSI2SSrr", (dest, merge, 22), merge),
                (2, 20 + i, "VMULSSrr", (merge, mul_source, mul_source), mul_source),
            ):
                rows[pc] = Instruction(opcode, 0, pc, tuple((1, r) for r in operands))
                uses[pc] = DependencyUse((block, pc), (parents[read],))
                definitions = writers if block == 1 else {parents[read]: DependencyDefinition((1, 10 + sources[i]))}
                incoming[pc] = DependencyState(block, definitions, {})
        roots = tuple((b, pc) for b in blocks for pc in blocks[b])
        region = ScalarDependencyRegion(10, 999, blocks, rows, uses, incoming, roots, tuple((0, parents[m]) for m in merges))
        return region, dict(superregisters=parents, legacy_xmm=frozenset((*destinations, *merges)), xmm15=150)

    def test_one_of_two_equal_independent_cycles(self):
        region, regs = self.region((0, 1))
        choice = choose_scalar_rewrite(region, **regs)
        self.assertEqual(choice.baseline.path, ((2, 21), (1, 11)))
        self.assertEqual([score.path for _, score in choice.trials], [((2, 20), (1, 10))])
        self.assertEqual(choice.edit.position, (1, 11))
        self.assertEqual(choice.edit.restore.operands, ((1, 139), (1, 138), (1, 139)))
        self.assertEqual(choice.edit.replacement.operands[1], (1, 150))

    def test_scan_continues_on_the_original_cycle_after_a_rejected_trial(self):
        region, regs = self.region((1, 0, 2))
        strict = choose_scalar_rewrite(region, **regs, options=replace(DEFAULT_OPTIONS, min_chain_reduction=100))
        self.assertEqual(len(strict.baseline.path), 4)
        self.assertIsNone(strict.edit)
        self.assertEqual([pos for pos, _ in strict.trials], [(1, 10), (1, 11)])
        self.assertEqual([score.path for _, score in strict.trials], [((2, 22), (1, 12))] * 2)
        relaxed = choose_scalar_rewrite(region, **regs)
        self.assertEqual(relaxed.edit.position, (1, 10))
        self.assertEqual(relaxed.edit.restore_index, 3)

    def test_incomplete_baseline_returns_before_candidate_search(self):
        region, regs = self.region((1, 0))
        result = choose_scalar_rewrite(region, **regs, options=replace(DEFAULT_OPTIONS, max_iterations=1))
        self.assertFalse(result.baseline.complete)
        self.assertEqual(result.trials, ())
        self.assertIsNone(result.edit)
