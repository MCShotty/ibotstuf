"""Replay Intel's optional inference of fall-through edge weights."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ..reference.profile_records import U64_MAX
from .audit_intel_application_presets import HEAP
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_profile_nop_flow import MOV, NopFlowProbe
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, map_ranges


ENTRY, CTC_NAME, CTC_TAG = 0x577F10, 0x1EF79F0, 0x75
DIRECT, INDIRECT, DIRECT_DESC, INDIRECT_DESC = 0x39A090, 0x39A0E0, 0x2DB660, 0x2DB690
RANGES = {
    "infer_fall_through_edge_counts": (ENTRY, 0x578175),
    "find_last_non_pseudo_instruction": (0x2C4550, 0x2C45D7),
    "exclude_unconditional_jump_except_tail": (DIRECT, 0x39A0D7),
    "exclude_indirect_jump": (INDIRECT, 0x39A0EB),
    "read_x86_unconditional_branch_descriptor": (DIRECT_DESC, 0x2DB683),
    "read_x86_indirect_branch_descriptor": (INDIRECT_DESC, 0x2DB6AB),
    "read_tail_call_annotation": (0x30E470, 0x30E537),
    "read_conditional_tail_marker": (0x30E990, 0x30EA22),
    "get_registered_annotation_name": (0x16D9A0, 0x16D9EC),
    "return_registered_annotation_name": (0x16DC25, 0x16DC39),
    "lookup_annotation_name_with_lock": (0x1424F0, 0x142594),
    "read_scalar_annotation_payload": (0x2AD620, 0x2AD6A1),
}
TRANSFER = {
    "move": (MOV, ((REGISTER, 0x33), (REGISTER, 0x36)), None),
    "conditional": (0x797, ((SYMBOL, 0x5400100), (IMMEDIATE, 4)), None),
    "jump": (0x7AB, ((SYMBOL, 0x5400100),), None),
    "indirect": (0x7A7, ((REGISTER, 0x33),), None),
    "tail": (0x7AB, ((SYMBOL, 0x5400100),), TAIL_CALL | 1),
    "conditional_tail": (0x797, ((SYMBOL, 0x5400100), (IMMEDIATE, 4)), (5 << 56) | 0x1234),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    expected_methods = ((VTABLE, 0x38, DIRECT), (VTABLE, 0x40, INDIRECT),
                        (ANALYSIS_VTABLE, 0x28, DIRECT_DESC), (ANALYSIS_VTABLE, 0x30, INDIRECT_DESC))
    for table, slot, method in expected_methods:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + method,)
    assert image.get_string_at_rva(rip_target(code[0x578019], 1)) == b"CTCTakenCount"
    assert rip_target(code[0x578019], 1) == CTC_NAME
    for site, operands in (
        (0x577F93, "rax, -1"), (0x578087, "rdx, qword ptr [rcx + 0x98]"), (0x5780A3, "rdi, r9"),
        (0x5780A7, "dword ptr [rbx + 0x30], 2"), (0x5780EB, "qword ptr [rax + 0x38]"),
        (0x578106, "qword ptr [rax + 0x40]"), (0x578126, "qword ptr [rdx - 0x10], rdi"),
        (0x57812A, "qword ptr [rdx - 8], 0xffffffffffffffff"), (0x578137, "qword ptr [rax + 0x98], rdi"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FallThroughProbe(NopFlowProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CTC_NAME, CTC_NAME + 14),), UC_PROT_READ, reuse_pages=True)

    def seed_graph(self, counts, order):
        self.heap, self.allocations, self.locked = HEAP, {}, False
        function, context = self.reserve(0x3F0), self.reserve(0x3F0)
        self.seed_builder(context, False)
        self.seed_annotation_name(CTC_NAME, b"CTCTakenCount", CTC_TAG)
        table, = self.get(self.builder, "Q")
        info, = self.get(self.builder + 0x58, "Q")
        analysis, methods = self.reserve(16), self.reserve(0x38)
        self.put(table + 0x38, "2Q", DIRECT, INDIRECT)
        self.put(methods + 0x28, "2Q", DIRECT_DESC, INDIRECT_DESC)
        self.put(analysis, "2Q", methods, info)
        self.put(self.builder + 0x50, "Q", analysis)
        self.put(function + 0xA0, "Q", context)
        blocks = [self.reserve(0xC0) for _ in counts]
        layout = self.reserve(8 * len(blocks))
        self.put(layout, f"{len(blocks)}Q", *(blocks[index] for index in order))
        self.put(function + 0x3E0, "QI", layout, len(blocks))
        for block, count in zip(blocks, counts, strict=True):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x98, "Q", count)
        return function, blocks

    def set_terminator(self, block, form, taken, pseudo):
        opcode, operands, tail = TRANSFER[form]
        operands += ((MARKER, 0),)
        if tail is not None:
            operands += ((IMMEDIATE, tail),)
        if taken is not None:
            owner = self.reserve(16)
            self.put(owner + 8, "Q", taken)
            operands += ((IMMEDIATE, (CTC_TAG << 56) | owner),)
        code, storage = self.reserve(64 if pseudo else 32), self.reserve(16 * len(operands))
        self.put(code, "IIQQII", opcode, 0, 0, storage, len(operands), len(operands))
        for index, operand in enumerate(operands):
            self.put(storage + 16 * index, "B7xQ", *operand)
        if pseudo:
            self.put(code + 32, "I", 3)
        self.put(block, "2Q", code, code + (64 if pseudo else 32))

    def infer(self, form, counts, words, pads, taken, pseudo):
        function, blocks = self.seed_graph(counts, range(len(counts)))
        if form != "empty":
            self.set_terminator(blocks[0], form, taken, pseudo)
        position = self.seed_edges(blocks[0], blocks[1:1 + len(words)], words)
        if pads:
            landing_pads = self.reserve(8 * len(pads))
            self.put(landing_pads, f"{len(pads)}Q", *(blocks[index] for index in pads))
            self.put(blocks[0] + 0x58, "QI", landing_pads, len(pads))
        self.call(ENTRY, function)
        assert not self.locked
        return ([self.get(block + 0x98, "Q")[0] for block in blocks],
                [self.get(position + 16 * index, "2Q") for index in range(len(words))])


def compare(image):
    probe = FallThroughProbe(image)
    words = ((), ((0, 11),), ((5, 17), (0, 7)), ((U64_MAX, 19), (0, 5)),
             ((22, 9), (U64_MAX, 3)), ((20, 1), (5, 7), (0, 11)))
    counts = ((0, 7, 11, 17, 2, 3), (25, 0, U64_MAX, 0, 4, 5),
              (9, U64_MAX, 0, 13, 20, 11), (U64_MAX, 3, 1, 5, U64_MAX, 7))
    totals = dict(cases=0, written_edges=0, nonzero_edges=0, edge_slots=0)
    digest, witnesses = hashlib.sha256(), []
    for form, prior, edges, pads, taken, trailing in product(
        ("empty", *TRANSFER), counts, words, ((), (4, 5), (4, 4)), (None, 0, 6, U64_MAX), (False, True),
    ):
        if (form != "conditional_tail" and taken is not None) or (form == "empty" and trailing):
            continue
        actual = probe.infer(form, prior, edges, pads, taken, trailing)
        blocks, result = list(prior), list(edges)
        if form not in ("jump", "indirect") and 1 <= len(edges) <= 2 and edges[-1][0] == 0:
            accounted = (sum(count for count, _ in edges if count != U64_MAX) + sum(prior[index] for index in pads)
                         + (taken or 0)) & U64_MAX
            added = max(0, prior[0] - accounted)
            blocks[len(edges)] = (blocks[len(edges)] + added) & U64_MAX
            result[-1] = (added, U64_MAX)
            totals["written_edges"] += 1
            totals["nonzero_edges"] += bool(added)
        assert actual == (blocks, result), (form, prior, edges, pads, taken, trailing, actual, (blocks, result))
        totals["cases"] += 1
        totals["edge_slots"] += len(edges)
        digest.update(json.dumps(actual).encode("ascii"))
        if prior == counts[1] and edges == words[2] and not trailing:
            witnesses.append(dict(form=form, landing_pads=pads, taken=taken, result=actual))
    propagation = []
    for order, expected in (((0, 1, 2), [23, 30, 33]), ((1, 0, 2), [23, 30, 10])):
        function, blocks = probe.seed_graph((23, 7, 3), order)
        slots = [probe.seed_edges(first, (second,), ((0, 11),)) for first, second in zip(blocks, blocks[1:])]
        probe.call(ENTRY, function)
        final = [probe.get(block + 0x98, "Q")[0] for block in blocks]
        assert final == expected and all(probe.get(slot + 8, "Q") == (U64_MAX,) for slot in slots)
        propagation.append(dict(order=order, counts=final))
    return dict(**totals, output_sha256=digest.hexdigest(), ordered_propagation=propagation, witnesses=witnesses)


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
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded CFG, successor counters and landing-pad counts", "name table and lock services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
