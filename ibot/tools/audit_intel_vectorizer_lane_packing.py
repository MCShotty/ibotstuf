"""Compare complete native lane-insertion chains, placement after PHIs and independent unrolled parts."""

import argparse
import base64
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import zlib

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.vector_plan_operands import plan_cached_lane_pack, select_vector_operand
from .audit_intel_module_callsite_selection import GPRS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_broadcast import BroadcastAudit, GET_VALUE, SCALARS
from .audit_intel_vectorizer_operand_selection import IS_UNIFORM, SET_SCALAR, SET_VECTOR


RANGES = {
    "anchor_after_scalar_or_all_leading_phis": (0x2766e4, 0x276759),
    "broadcast_first_scalar_or_seed_packing_with_poison": (0x276759, 0x2767bc),
    "read_insert_and_cache_each_lane": (0x2767c0, 0x276853),
    "return_completed_part_and_restore_insertion_point": (0x27685a, 0x27688f),
    "make_fixed_lane_index": (0x275cc4, 0x275cdc),
}
WIDTHS = ((1, False), (2, False), (3, False), (4, False), (8, False), (16, False), (17, False),
          (1, True), (2, True), (8, True))


class PackingAudit(BroadcastAudit):
    def __init__(self, image):
        super().__init__(image)
        self.writes = []
        self.vm.hook_add(UC_HOOK_CODE, self.record_write, begin=self.base + SET_VECTOR, end=self.base + SET_VECTOR)

    def record_write(self, vm, address, size, data):
        self.writes.append(tuple(vm.reg_read(r) for r in GPRS))

    def scalar_instruction(self, kind, scalar_type, arg, preheader, ret, builder):
        if kind == "phi":
            value = self.call(0x544210, builder, scalar_type, 1, self.empty_name)
            self.call(0x537790, value, arg, preheader)
            return value
        value = self.call(0x486200, 0x48, 1)
        return self.call(0x4d6ee0, value, arg, self.empty_name, self.position(ret + 0x18))

    def graph(self, body, preheader, ret, args, width, results):
        rows = self.rows(body)
        assert rows[-1] == ret
        ordinals = {v: i for i, v in enumerate(rows[:-1])}
        argument = {v: i for i, v in enumerate(args)}
        graph, values = [], []
        for inst in rows[:-1]:
            tag, = self.get(inst, "B")
            if tag == 84:
                uses, = self.get(inst - 8, "Q")
                reserved, = self.get(inst + 0x48, "I")
                assert self.get(inst + 4, "I")[0] & 0x7ffffff == 1
                value = argument[self.get(uses, "Q")[0]]
                assert self.get(uses + 32 * reserved, "Q") == (preheader,)
                graph.append(["phi", value])
            elif tag == 96:
                incoming, = self.operands(inst)
                value = argument[incoming]
                graph.append(["freeze", value])
            elif tag == 91:
                vector, scalar, index = self.operands(inst)
                lane, bits = self.get(index + 0x18, "QI")
                previous = ordinals.get(vector, -1)
                if previous == -1:
                    assert self.get(vector, "B") == (13,)
                value = list(values[previous]) if previous >= 0 else [None] * width
                value[lane] = values[ordinals[scalar]]
                graph.append(["insert", previous, ordinals[scalar], lane, bits])
            else:
                assert tag == 92
                vector, poison = self.operands(inst)
                assert self.get(poison, "B") == (13,)
                mask = self.mask(inst)
                value = [values[ordinals[vector]][lane] for lane in mask]
                graph.append(["shuffle", ordinals[vector], mask])
            values.append(value)
        outputs = [ordinals[results[part]] for part in (0, 2)]
        return graph, outputs, [values[i] for i in outputs]

    def check_part(self, state, key, part, lane_values, phi_nodes, body, builder, width, scalable, uniform):
        pick = select_vector_operand(part, {}, lane_values, width=width, scalable=scalable,
                                     uniform=uniform, underlying=None)
        before = self.rows(body)
        saved = self.get(builder + 0x30, "4Q")
        self.events.clear()
        self.writes.clear()
        result = self.call(GET_VALUE, state, key, part, 0)
        after = self.rows(body)
        emitted = tuple(v for v in after if v not in before)
        assert tuple(v for v in after if v in before) == before
        assert self.get(builder + 0x30, "4Q") == saved
        if pick.operation == "cache_scalar":
            assert not emitted and not self.events and result == pick.value
            publications = (result,)
        else:
            pack = plan_cached_lane_pack(pick, lane_values, before, phi_nodes, width=width, scalable=scalable)
            index = before.index(pack.insert_before)
            assert after == before[:index] + emitted + before[index:]
            assert len(emitted) == len(pack.inserted_lanes) + bool(pack.shuffle_mask)
            native_events = tuple(self.events)
            poison = native_events[0][2]
            assert self.get(poison, "B") == (13,)
            prev = poison
            for i, (lane, scalar) in enumerate(pack.inserted_lanes):
                value = emitted[i]
                assert native_events[i] == ("insert", builder, prev, scalar, lane, pack.index_bits)
                v, s, native_index = self.operands(value)
                assert (v, s) == (prev, scalar)
                assert self.get(native_index + 0x18, "QI") == (lane, pack.index_bits)
                prev = value
            if pack.shuffle_mask:
                assert native_events[-1] == ("shuffle", builder, prev, poison, pack.shuffle_mask)
                assert self.mask(result) == pack.shuffle_mask and self.operands(result) == (prev, poison)
                publications = (result,)
            else:
                publications = (poison, *emitted)
            assert result == emitted[-1] and len(self.events) == len(emitted)
        assert self.writes == [(state, key, value, part) for value in publications]
        self.events.clear()
        self.writes.clear()
        assert self.call(GET_VALUE, state, key, part, 0) == result and not self.events and not self.writes
        return result, pick.operation, len(emitted), len(publications)

    def inspect(self, kind, width, scalable, anchor, mode, order):
        ty = self.call(SCALARS[kind][1], self.context)
        args, pre, body, branch, ret, builder = self.function((ty,) * (2 * width + 1))
        state = self.plan(width, scalable, builder, pre, parts=3)
        key, recipe, iterator = self.reserve(0x38), self.reserve(0xc0), self.reserve(12)
        self.put(key + 0x30, "Q", recipe)
        self.put(recipe + 8, "B", 7)
        self.put(recipe + 0xb0, "B", mode == "uniform")
        uniform = bool(self.call(IS_UNIFORM, key) & 255)
        assert uniform == (mode == "uniform")
        lanes, phis, source_arguments = {}, set(), {}
        for part, permutation in ((0, [(i + 1) % width for i in range(width)]),
                                  (2, [2 * width - 1 - i for i in range(width)])):
            source_arguments[part] = permutation
            for i, arg in enumerate(permutation):
                scalar = self.scalar_instruction(anchor, ty, args[arg], pre, ret, builder)
                if anchor == "phi":
                    phis.add(scalar)
                if mode != "first_only" or i == 0:
                    lanes[part, i] = scalar
                    self.put(iterator, "2IB", part, i, 0)
                    self.call(SET_SCALAR, state, key, scalar, iterator)
        # A trailing unused PHI distinguishes "after this PHI" from "after all leading PHIs".
        if phis:
            phis.add(self.scalar_instruction("phi", ty, args[-1], pre, ret, builder))
        self.scalar_instruction("freeze", ty, args[-1], pre, ret, builder)
        self.call(0x27cee0, builder, branch)
        results, choices, emissions, writes = {}, {}, 0, 0
        for part in order:
            value, operation, emitted, pubs = self.check_part(
                state, key, part, lanes, phis, body, builder, width, scalable, uniform)
            results[part], choices[part] = value, operation
            emissions += emitted
            writes += pubs
        assert self.call(GET_VALUE, state, key, 1, 0) == results[0] and not self.events and not self.writes
        assert self.rows(pre) == (branch,) and self.get(builder + 0x40, "Q") == (branch + 0x18,)
        graph, outputs, actual = self.graph(body, pre, ret, args, width, results)
        for part, value in zip((0, 2), actual, strict=True):
            expected = source_arguments[part]
            if choices[part] == "broadcast_scalar":
                expected = [expected[0]] * width
            elif choices[part] == "cache_scalar":
                expected = expected[0]
            assert value == expected
        assert choices[0] == choices[2]
        return (dict(type=kind, width=width, scalable=scalable, anchor=anchor, mode=mode, order=order,
                     graph=graph, outputs=outputs), choices[0], emissions, writes)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, target in ((0x276725, 0x4bdc20), (0x2767ad, SET_VECTOR), (0x276823, 0x27d160), (0x27683a, SET_VECTOR)):
        assert instructions[site].op_str == hex(target)
    totals, choices, anchors, digest = Counter(), Counter(), Counter(), hashlib.sha256()
    programs = []
    for kind in SCALARS:
        probe = PackingAudit(image)
        for (width, scalable), anchor, mode, order in product(WIDTHS, ("phi", "freeze"),
                                                             ("varying", "uniform", "first_only"), ((0, 2), (2, 0))):
            if (width == 1 and not scalable and mode != "varying") or (scalable and mode == "varying"):
                continue
            if width == 1 and scalable and mode == "first_only":
                continue
            row, selection, emitted, writes = probe.inspect(kind, width, scalable, anchor, mode, order)
            totals.update(functions=1, materialized_parts=2, cached_repeat_queries=2, part_one_fallbacks=1,
                          emitted_instructions=emitted, checked_packed_cache_writes=writes)
            choices[selection] += 2
            anchors[anchor] += 2
            programs.append(row)
            digest.update(json.dumps(row).encode() + b"\n")
    raw = json.dumps(programs, separators=(",", ":")).encode()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), choices=dict(choices), anchors=dict(anchors),
                ordered_cases_sha256=digest.hexdigest(), graphs_sha256=hashlib.sha256(raw).hexdigest(),
                graph_format="Original body instruction order. Phi/freeze refer to argument indices. Insert/shuffle "
                             "refer to earlier instruction indices. A vector index of -1 denotes poison. Outputs are "
                             "the completed values for unrolled parts zero and two.",
                graphs_zlib_base64=base64.b64encode(zlib.compress(raw, 9)).decode(),
                scope="Supplied lane populations in native two-block typed IR functions with genuine predecessor edges.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
