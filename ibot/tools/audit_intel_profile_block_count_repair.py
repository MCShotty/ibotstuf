"""Replay the default Intel fix-block-counts path and bind its options."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ..reference.profile_records import U64_MAX
from .audit_intel_application_presets import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_count_initialization import ENTRY_FLOOR
from .audit_intel_profile_nop_flow import AFTER_NOP, MOV, NopFlowProbe
from .audit_intel_x86_shortening import map_ranges


AFTER_REPAIR, FIX_BLOCK_COUNTS, INFER_FALL_THROUGHS = 0x5786B2, 0x2218BF0, 0x22190B0
COUNT_NAME, COUNT_TAG = 0x1EDF4A0, 0x74
IS_CALL, CALL_DESCRIPTOR = 0x39A130, 0x2DB6B0
NATIVE_RANGES = {
    "raise_block_counts_to_edge_and_call_counts": (AFTER_NOP, AFTER_REPAIR),
    "recognize_call_or_tail_call": (IS_CALL, 0x39A175),
    "read_call_bit_from_x86_descriptor": (CALL_DESCRIPTOR, 0x2DB6CB),
    "read_tail_call_annotation": (0x30E470, 0x30E537),
    "read_scalar_annotation_payload": (0x2AD620, 0x2AD6A1),
}
RANGES = {
    **NATIVE_RANGES,
    "initialize_function_count_repair_option": (0x21F750, 0x21F7E9),
    "initialize_block_count_repair_option": (0x21F850, 0x21F923),
    "initialize_fall_through_inference_option": (0x21F960, 0x21F9F9),
    "coerce_zero_function_count_if_enabled": (0x5781CC, 0x5781FD),
    "optional_fall_through_inference": (AFTER_REPAIR, 0x5786C3),
}
OPTIONS = (
    ("fix-func-counts", ENTRY_FLOOR, 0x21F7D8, 0x21F768, 0),
    ("fix-block-counts", FIX_BLOCK_COUNTS, 0x21F8D8, 0x21F918, 1),
    ("infer-fall-throughs", INFER_FALL_THROUGHS, 0x21F9E8, 0x21F978, 0),
)
TRANSFERS = (
    ("move", MOV, ((REGISTER, 0x33), (REGISTER, 0x36)), None, False),
    ("direct_call", 0x454, ((SYMBOL, 0x5400100),), None, True),
    ("indirect_call", 0x455, ((REGISTER, 0x33),), None, True),
    ("unconditional_tail", 0x7AB, ((SYMBOL, 0x5400100),), TAIL_CALL | 1, True),
    ("conditional_tail", 0x797, ((SYMBOL, 0x5400100), (IMMEDIATE, 4)), (5 << 56) | 0x1234, True),
    ("conditional_branch", 0x797, ((SYMBOL, 0x5400100), (IMMEDIATE, 4)), None, False),
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    options = {}
    for name, address, binding, store, default in OPTIONS:
        assert image.get_string_at_rva(rip_target(code[binding], 1)) == name.encode("ascii")
        assert rip_target(code[store], 0) == address and code[store].operands[1].imm == default
        options[name] = dict(value_rva=address, default=bool(default), name_load=binding, default_store=store)
    assert rip_target(code[0x578480], 0) == FIX_BLOCK_COUNTS
    assert rip_target(code[0x5781CC], 0) == ENTRY_FLOOR
    assert rip_target(code[AFTER_REPAIR], 0) == INFER_FALL_THROUGHS
    assert image.get_string_at_rva(rip_target(code[0x57857C], 1)) == b"Count"
    for site, operands in (
        (0x5784E6, "rcx, -1"), (0x5784FF, "qword ptr [r9 + 0x98], rax"),
        (0x578514, "qword ptr [r14 + 0x98], rax"), (0x578554, "qword ptr [rax + 0xe0]"),
        (0x578629, hex(0x2AD620)), (0x57866D, "qword ptr [r14 + 0x98], rcx"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, options


class BlockRepairProbe(NopFlowProbe):
    builder_table_size = 0xE8

    def __init__(self, image):
        super().__init__(image, stop_site=AFTER_REPAIR)
        map_ranges(self.machine, image, NATIVE_RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COUNT_NAME, COUNT_NAME + 6),), UC_PROT_READ, reuse_pages=True)

    def seed_call_builder(self, context, registered):
        self.seed_builder(context, False)
        if registered:
            self.seed_annotation_name(COUNT_NAME, b"Count", COUNT_TAG)
        table, = self.get(self.builder, "Q")
        info, = self.get(self.builder + 0x58, "Q")
        analysis, methods = self.reserve(16), self.reserve(0x40)
        self.put(table + 0xE0, "Q", IS_CALL)
        self.put(analysis, "2Q", methods, info)
        self.put(methods + 0x38, "Q", CALL_DESCRIPTOR)
        self.put(self.builder + 0x50, "Q", analysis)

    def set_transfers(self, block, choices):
        code = self.reserve(32 * len(choices))
        self.put(block, "2Q", code, code + 32 * len(choices))
        for index, (transfer, count) in enumerate(choices):
            _, opcode, instruction_operands, tail, _ = TRANSFERS[transfer]
            operands = (*instruction_operands, (MARKER, 0))
            if tail is not None:
                operands += ((IMMEDIATE, tail),)
            if count is not None:
                owner = self.reserve(16)
                self.put(owner + 8, "Q", count)
                operands += ((IMMEDIATE, (COUNT_TAG << 56) | owner),)
            storage = self.reserve(16 * len(operands))
            for i, operand in enumerate(operands):
                self.put(storage + 16 * i, "B7xQ", *operand)
            self.put(code + 32 * index, "IIQQII", opcode, 0, 0, storage, len(operands), len(operands))

    def repair_counts(self, enabled, registered, transfers, priors, edges):
        self.heap, self.allocations, self.locked = HEAP, {}, False
        function, context = self.reserve(0x3F0), self.reserve(0x3F0)
        blocks = [self.reserve(0xC0) for _ in priors]
        self.seed_call_builder(context, registered)
        self.put(function + 0xA0, "Q", context)
        self.put(function + 0x1A8, "Qf12xB", 13, 1.0, 1)
        layout = self.reserve(8 * len(blocks))
        self.put(layout, f"{len(blocks)}Q", *blocks)
        self.put(function + 0x3E0, "QI", layout, len(blocks))
        self.put(blocks[1] + 0xB0, "B", 1)
        positions = []
        for block, count, successors, choices in zip(blocks, priors, edges, transfers, strict=True):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x98, "Q", count)
            if choices:
                self.set_transfers(block, choices)
            positions.append(self.seed_edges(block, tuple(blocks[target] for target, _, _ in successors),
                                             tuple((weight, miss) for _, weight, miss in successors)))
        self.put(FIX_BLOCK_COUNTS, "B", int(enabled))
        assert self.run(function) and not self.locked
        for position, successors in zip(positions, edges, strict=True):
            assert [self.get(position + 16 * i, "2Q") for i in range(len(successors))] == [row[1:] for row in successors]
        return [self.get(block + 0x98, "Q")[0] for block in blocks]


def compare(image):
    probe = BlockRepairProbe(image)
    graphs = (
        ((), (), ()),
        (((1, 0, 17), (2, U64_MAX, 23)), ((0, 11, 41),), ((1, 55, 0),)),
        (((1, 31, 5), (2, 61, 9), (1, 11, 41)), ((0, 53, 7),), ((2, 17, U64_MAX),)),
    )
    priors = ((1, 2, 7), (U64_MAX, U64_MAX - 5, 31), (33, U64_MAX, U64_MAX))
    totals = dict(cases=0, blocks=0, edge_slots=0)
    digest, witnesses = hashlib.sha256(), []
    for enabled, registered, initial, edges, transfer, count in product(
        (False, True), (False, True), priors, graphs, range(len(TRANSFERS)), (None, 0, 71, (1 << 63) + 5, U64_MAX),
    ):
        transfers = (((transfer, count), (0, U64_MAX)), ((1, 21), (1, None)), ((2, 68), (5, U64_MAX)))
        actual = probe.repair_counts(enabled, registered, transfers, initial, edges)
        expected = [0 if prior == U64_MAX or index == 2 else prior for index, prior in enumerate(initial)]
        for successors in edges:
            for target, weight, _ in successors:
                if target and weight != U64_MAX:
                    expected[target] = (expected[target] + weight) & U64_MAX
        if enabled:
            for source, (successors, choices) in enumerate(zip(edges, transfers, strict=True)):
                for target, weight, _ in successors:
                    if weight != U64_MAX:
                        expected[source] = max(expected[source], weight)
                        expected[target] = max(expected[target], weight)
                for form, word in choices:
                    if registered and word is not None and TRANSFERS[form][4]:
                        expected[source] = max(expected[source], word)
        assert actual == expected, (enabled, registered, initial, edges, transfer, count, actual, expected)
        totals["cases"] += 1
        totals["blocks"] += len(actual)
        totals["edge_slots"] += sum(map(len, edges))
        digest.update(json.dumps(actual).encode("ascii"))
        if initial == priors[1] and edges == graphs[1] and count == 71:
            witnesses.append(dict(enabled=enabled, count_registered=registered, form=TRANSFERS[transfer][0], final=actual))
    return dict(**totals, output_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges, options = observe(args.dll, image)
    result = dict(dll_sha256=digest, ranges=ranges, options=options, comparison=compare(image),
                  fixtures=["decoded CFG and original Count/Miss words", "Count annotations and name registration", "lock services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
