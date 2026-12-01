import unittest

from ibot.reference.dependency_resource_order import dependency_resource_buckets, dependency_resource_hash


class DependencyResourceTests(unittest.TestCase):
    def test_register_number_changes_cycle_order(self):
        r9, r10, zmm2, zmm3 = ((0, reg) for reg in (120, 121, 249, 250))
        for vector, slots in ((zmm2, [(28, r10), (33, r9), (56, zmm2)]),
                              (zmm3, [(9, zmm3), (28, r10), (33, r9)])):
            with self.subTest(vector=vector):
                buckets = dependency_resource_buckets([r9, vector, r9, r10])
                self.assertEqual([(i, key) for i, key in enumerate(buckets) if key is not None], slots)

    def test_colliding_stack_offsets_retain_their_32_bit_identity(self):
        keys = [(1, -8), (1, 65528), (1, -65544)]
        hashes = [dependency_resource_hash(*key) for key in keys]
        self.assertEqual(hashes, [hashes[0]] * 3)
        buckets = dependency_resource_buckets([*keys, (1, 2**32 - 8)])
        self.assertEqual([buckets[(hashes[0] + step) % 64] for step in (0, 1, 3)], keys)
        self.assertEqual(sum(key is not None for key in buckets), 3)

    def test_only_a_distinct_key_triggers_growth(self):
        self.assertEqual(dependency_resource_buckets([]), ())
        for threshold, capacity in ((48, 64), (96, 128), (192, 256)):
            with self.subTest(threshold=threshold):
                keys = [(0, reg) for reg in range(threshold - 1)]
                full = dependency_resource_buckets(keys)
                self.assertEqual(len(full), capacity)
                self.assertEqual(dependency_resource_buckets([*keys, (0, 65536)]), full)
                self.assertEqual(len(dependency_resource_buckets([*keys, (0, threshold - 1)])), 2 * capacity)
