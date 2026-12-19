"""Run Intel's VPlan broadcast through its own LLVM context, constant folder and IR instruction lists."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.vector_plan_operands import plan_vector_broadcast
from .audit_intel_module_callsite_selection import ARENA, CALL_SP, GPRS, NativeSiteScan
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_mask_operand import GET_VALUE, MATERIALIZE


BUMP_ALLOC, CREATE_CONTEXT, CREATE_VECTOR_TYPE = 0x281ff0, 0x5a05a0, 0x4c27d0
CONSTANT_INT, FOLD_CAST, FOLD_EXTRACT = 0x489810, 0x27cd70, 0x27ccb0
INSERT, SHUFFLE = 0x27d160, 0x5362a0
SCALARS = {"i1": (1, 0x4c1390), "i8": (8, 0x4c13a0), "i16": (16, 0x4c13b0),
           "i32": (32, 0x4c13c0), "i64": (64, 0x4c13d0), "float": (32, 0x4c12f0),
           "double": (64, 0x4c1300)}
WIDTHS = tuple((n, False) for n in (1, 2, 3, 4, 8, 16, 17, 32)) + tuple((n, True) for n in (1, 2, 4, 8))
RANGES = {
    "initialize_non_global_value_name_limit": (0x22001b, 0x220025),
    "fixed_one_returns_the_scalar": (MATERIALIZE, 0x27d550),
    "mapped_block_selects_the_terminator": (0x27d72d, 0x27d796),
    "call_splat_and_restore_insertion_point": (0x27d796, 0x27d85b),
    "create_vector_type_and_poison": (0x54b80b, 0x54b822),
    "construct_lane_zero_and_insert": (0x54b8a1, 0x54b8d2),
    "fill_one_zero_per_minimum_lane": (0x54b8d2, 0x54b947),
    "shuffle_with_second_poison_vector": (0x54b9bd, 0x54b9ed),
    "constant_folder_insert_and_shuffle": (0x27cce0, 0x27cd66),
}


class NativeIR(NativeSiteScan):
    """Use original LLVM factories on typed functions in a preferred-base copy of the DLL."""

    def __init__(self, image):
        super().__init__(image)
        self.cursor, self.locked, self.heap_sizes = ARENA, False, {}
        # The callsite scan supplies a specialized 16-byte bump allocation. IR uses the native allocator.
        self.vm.mem_write(self.base + BUMP_ALLOC, image.get_data(BUMP_ALLOC, 1))
        self.vm.emu_start(self.base + 0x22001b, self.base + 0x220025)
        assert self.get(self.base + 0x21d2158, "I") == (1024,)
        self.context = self.reserve(8)
        assert self.call(CREATE_CONTEXT, self.context) == self.context
        self.empty_name = self.reserve(40)
        self.put(self.empty_name + 32, "H", 0x101)
        self.empty_array = self.reserve(16)

    def service(self, vm, address, size, data):
        if address != self.base + BUMP_ALLOC:
            super().service(vm, address, size, data)

    def call(self, entry, *args):
        for index, arg in enumerate(args[4:]):
            self.put(CALL_SP + 0x28 + index * 8, "Q", arg)
        return super().call(entry, *args[:4])

    def position(self, node):
        iterator = self.reserve(24)
        self.put(iterator + 8, "Q", node)
        return iterator

    def function(self, types):
        params = self.reserve(8 * len(types))
        self.put(params, f"{len(types)}Q", *types)
        array = self.reserve(16)
        self.put(array, "2Q", params, len(types))
        void = self.call(0x4c12b0, self.context)
        ftype = self.call(0x4c1a00, void, array, 0)
        function = self.call(0x4861d0, 0xa0)
        assert self.call(0x5c4e00, function, ftype, 0, 0, self.empty_name, 0) == function
        self.call(0x5c4a10, function)
        first, count = self.get(function + 0x78, "2Q")
        assert count == len(types)
        arguments = tuple(first + i * 40 for i in range(count))
        for i, (arg, ty) in enumerate(zip(arguments, types, strict=True)):
            assert self.get(arg, "B") == (22,) and self.get(arg + 8, "Q") == (ty,)
            assert self.get(arg + 0x18, "QI") == (function, i)

        preheader, body = (self.call(0x4bd8e0, self.context, self.empty_name, function, 0) for _ in range(2))
        branch, ret = self.call(0x486200, 0x48, 1), self.call(0x486200, 0x48, 0)
        assert self.call(0x4d2560, branch, body, self.position(preheader + 0x48)) == branch
        assert self.call(0x4d21a0, ret, self.context, 0, self.position(body + 0x48)) == ret
        assert self.operands(branch) == (body,) and self.operands(ret) == ()
        builder = self.reserve(0x98)
        assert self.call(0x538660, builder, ret, 0, self.empty_array) == builder
        assert self.get(builder + 0x88, "2Q") == (self.base + 0x17536a8, self.base + 0x1753740)
        return arguments, preheader, body, branch, ret, builder

    def plan(self, width, scalable, builder, mapped_block, *, parts=1):
        # One entry basic block, a single successor region and its single predecessor, as in vector.ph.
        state, plan, entry, region = (self.reserve(n) for n in (0x298, 0x28, 0x68, 0x68))
        succ, pred = self.reserve(8), self.reserve(8)
        self.put(succ, "Q", region)
        self.put(pred, "Q", entry)
        self.put(entry + 0x50, "QII", succ, 1, 1)
        self.put(region + 0x38, "QII", pred, 1, 1)
        self.put(plan, "Q", entry)
        self.put(state, "IB3xI", width, scalable, parts)
        self.put(state + 0x270, "Q", builder)
        self.put(state + 0x280, "Q", plan)
        self.put(state + 0x68, "I", 1)
        for i in range(4):
            self.put(state + 0x70 + 16 * i, "qQ", -4096, 0)
        if mapped_block is not None:
            bucket = ((entry ^ (entry >> 5)) >> 4) & 3
            self.put(state + 0x70 + bucket * 16, "2Q", entry, mapped_block)
            self.put(state + 0x68, "I", 3)
        return state

    def rows(self, block):
        sentinel = block + 0x48
        node, = self.get(sentinel + 8, "Q")
        result = []
        while node != sentinel:
            value = node - 0x18
            assert value not in result and self.get(value + 0x28, "Q") == (block,)
            result.append(value)
            node, = self.get(node + 8, "Q")
        return tuple(result)

    def operands(self, value):
        count = self.get(value + 4, "I")[0] & 0x7ffffff
        return tuple(self.get(value - 32 * i, "Q")[0] for i in range(count, 0, -1))

    def name(self, value):
        entry = self.call(0x481e00, value)
        if not entry:
            return ""
        length, = self.get(entry, "Q")
        return bytes(self.vm.mem_read(entry + 16, length)).decode()

    def mask(self, value):
        address, length = self.get(value + 0x48, "QI")
        return self.get(address, f"{length}i")

    def constant(self, kind, bits, ty, folder):
        width = SCALARS[kind][0]
        integer = self.call(SCALARS[f"i{width}"][1], self.context)
        value = self.call(CONSTANT_INT, integer, bits, 0)
        if ty != integer:
            value = self.call(FOLD_CAST, folder, 49, value, ty)
            back = self.call(FOLD_CAST, folder, 49, value, integer)
            assert self.get(back + 0x18, "QI") == (bits, width)
        return value


def bit_patterns(kind):
    width, _ = SCALARS[kind]
    special = {"float": 0xffc12345, "double": 0xfff8000012345678}.get(kind, 0x9876543210fedcba)
    return tuple(dict.fromkeys((0, 1 << (width - 1), special & ((1 << width) - 1))))


class BroadcastAudit(NativeIR):
    def __init__(self, image):
        super().__init__(image)
        self.events = []
        for site in (INSERT, SHUFFLE):
            self.vm.hook_add(UC_HOOK_CODE, self.record, begin=self.base + site, end=self.base + site)

    def record(self, vm, address, size, data):
        builder, left, right, fourth = (vm.reg_read(r) for r in GPRS)
        if address == self.base + INSERT:
            index, bits = self.get(fourth + 0x18, "QI")
            self.events.append(("insert", builder, left, right, index, bits))
        else:
            mask, length = self.get(fourth, "2Q")
            self.events.append(("shuffle", builder, left, right, self.get(mask, f"{length}i")))

    def inspect(self, kind, width, scalable, placement, bits):
        ty = self.call(SCALARS[kind][1], self.context)
        (arg,), preheader, body, branch, ret, builder = self.function((ty,))
        external = placement != "local"
        mapped = None if placement == "pending" else preheader
        recipe = plan_vector_broadcast(width, scalable=scalable, external=external, current_block=body, preheader=mapped)
        state = self.plan(width, scalable, builder, mapped)
        key, pair = self.reserve(0x38), self.reserve(16)
        value = arg if bits is None else self.constant(kind, bits, ty, builder + 0x88)
        self.put(key + 0x28, "2Q", value, 0 if external else self.reserve(0x40))
        self.put(pair, "2Q", state, key)
        before = self.get(builder + 0x30, "4Q")
        assert before[0] == body and before[2] == ret + 0x18
        self.events.clear()
        if external:
            result = self.call(GET_VALUE, state, key, 0, 0)
            events = tuple(self.events)
            assert self.call(GET_VALUE, state, key, 0, 0) == result and tuple(self.events) == events
        else:
            result = self.call(MATERIALIZE, pair, value)
        assert self.get(builder + 0x30, "4Q") == before
        pre_rows, body_rows = self.rows(preheader), self.rows(body)
        assert pre_rows[-1] == branch and body_rows[-1] == ret
        placed = "none"
        mask = ()
        if recipe is None:
            assert result == value and not self.events and (pre_rows, body_rows) == ((branch,), (ret,))
        else:
            vt = self.call(CREATE_VECTOR_TYPE, ty, width | (int(scalable) << 32))
            assert self.get(vt + 8, "B") == (19 if recipe.scalable else 18,)
            assert self.get(vt + 0x18, "QI") == (ty, width) and self.get(result + 8, "Q") == (vt,)
            poison = self.call(0x490010, vt)
            first, second = self.events
            assert first == ("insert", builder, poison, value, recipe.insert_lane, recipe.insert_index_bits)
            _, _, inserted, _, mask = second
            assert second == ("shuffle", builder, inserted, poison, recipe.shuffle_mask)
            if bits is None:
                placed = "preheader" if recipe.block == preheader else "body"
                expected = (inserted, result)
                assert (pre_rows[:-1], body_rows[:-1]) == ((expected, ()) if placed == "preheader" else ((), expected))
                assert (self.name(inserted), self.name(result)) == ("broadcast.splatinsert", "broadcast.splat")
                assert (self.get(inserted, "B")[0], self.get(result, "B")[0]) == (91, 92)
                vec, elt, index = self.operands(inserted)
                assert (vec, elt) == (poison, value) and self.get(index + 0x18, "QI") == (0, 64)
                assert self.operands(result) == (inserted, poison) and self.mask(result) == mask
            else:
                assert (pre_rows, body_rows) == ((branch,), (ret,))
                index_type = self.call(SCALARS["i32"][1], self.context)
                for i in range(width):
                    index = self.call(CONSTANT_INT, index_type, i, 0)
                    assert self.call(FOLD_EXTRACT, builder + 0x88, result, index) == value
        return dict(type=kind, width=width, scalable=scalable, placement=placement, scalar_bits=bits,
                    written_in=placed, result_value_id=self.get(result, "B")[0], mask=mask,
                    scalar_identity=recipe is None, cached_lookup_checked=external,
                    constant_lanes_read=width if recipe is not None and bits is not None else 0)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for address, target in ((0x27d7bb, 0x54b7e0), (0x54b8a5, 0x4c13d0), (0x54b8cd, INSERT), (0x54b9e8, SHUFFLE)):
        assert instructions[address].op_str == hex(target)
    digest, counts, results, locations, examples = hashlib.sha256(), Counter(), Counter(), Counter(), []
    for kind in SCALARS:
        replay = BroadcastAudit(image)
        for (width, scalable), placement, bits in product(WIDTHS, ("mapped", "pending", "local"), (None, *bit_patterns(kind))):
            row = replay.inspect(kind, width, scalable, placement, bits)
            digest.update(json.dumps(row).encode() + b"\n")
            results[str(row["result_value_id"])] += 1
            locations[row["written_in"]] += 1
            counts.update(cases=1, cached_repeats=row["cached_lookup_checked"], scalar_identities=row["scalar_identity"],
                          dynamic_pairs=row["written_in"] != "none", constant_lanes_read=row["constant_lanes_read"],
                          folded_broadcasts=bits is not None and not row["scalar_identity"])
            if (width, scalable) in ((8, False), (1, True)) and kind in ("i1", "float") and (bits is None or bits == bit_patterns(kind)[-1]):
                examples.append(row)
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, widths=WIDTHS, types=list(SCALARS),
                totals=dict(counts), emitted_location=dict(locations), native_value_ids=dict(results),
                ordered_cases_sha256=digest.hexdigest(), examples=examples,
                scope="Original Intel LLVM functions, arguments, blocks, builder, folders and VPlan queries. "
                      "The two-block IR functions and plan-to-IR block mappings are controls.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
