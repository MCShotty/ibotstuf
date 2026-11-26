"""Replay Intel's call-free region graph construction and carry its output into rewriting."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import (
    DEFAULT_OPTIONS, false_dependency_instruction_ordinals, false_dependency_profile_eligible, false_dependency_region_blocks,
    replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import EMPTY_KEY, ENTRY, OPTIONS, RANGES as ADMISSION_RANGES
from .audit_intel_false_dep_callee_admission import EMPTY_KEYS, RANGES as CALLEE_RANGES
from .audit_intel_false_dep_chain_uses import pointer_hash
from .audit_intel_false_dep_instruction_index import ANCHOR, INDEX, RANGES as INDEX_RANGES
from .audit_intel_false_dep_pipeline import RUN, PipelineProbe
from .audit_intel_false_dep_register_reads import CONTEXT
from .audit_intel_false_dep_scalar_merge import XMM15
from .audit_intel_false_dep_stack_flow import BlockSpec, block_pointer, predecessor_blocks
from .audit_intel_false_dep_stack_offsets import REGION
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


ADMISSION, OWNER_MAP, INLINE_MEMBERS = 0x5720000, 0x5720100, REGION + 0xB0
COPY_STATE = 0x36BCF0
RANGES = {
    "build_region_graph": (ENTRY, 0x377EDC),
    "initialize_empty_block_set": (0x283FA0, 0x283FC8),
    "initialize_empty_call_index": (0x27B1E0, 0x27B208),
    "start_callee_iteration": (0x36B5F0, 0x36B643),
    "release_callee_records": (0x36B6F0, 0x36B76C),
    "locate_loop_member": (0x291AB0, 0x291B2D),
    "locate_region_cache_entry": (0x379200, 0x3792D0),
    "grow_region_cache": (0x378160, 0x378259),
    "destroy_region_state": (0x36BC50, COPY_STATE),
    "copy_region_state": (COPY_STATE, 0x36BF30),
    "move_region_state": (0x36BF30, 0x36C089),
    **{name: ADMISSION_RANGES[name] for name in ("check_tail_call_annotations", "initialize_empty_call_map")},
    **{name: CALLEE_RANGES[name] for name in ("resolve_callee_and_record_exits", "find_non_returning_block", "insert_non_returning_block",
                                            "grow_non_returning_set", "copy_non_returning_set")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3770E8, "xor", "edx, edx"), (0x3771A9, "je", "0x37779b"), (0x3779F4, "call", "0x352190"),
        (0x377A34, "mov", "rbx, qword ptr [rcx + 0x18]"), (0x377A5B, "call", "0x291ab0"),
        (0x377CBD, "mov", "qword ptr [rdx], rbx"), (0x377CD6, "mov", "qword ptr [rbp + 0x20], r12"),
        (0x377CDE, "call", "0x36bf30"), (0x377CEF, "call", "0x379200"), (0x377D7D, "call", "0x36bf30"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded regions and loop membership", "block ownership and profile counts",
                                                 "runtime allocation and byte copy"], graph_scope="no admitted callees")


class RegionGraphProbe(PipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *INDEX_RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ADMISSION, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(OPTIONS["min_execution_count"].value, "I", DEFAULT_OPTIONS.min_execution_count)

    def prepare_region(self, graph, rows, counts, members, profile_count, no_recovery, spare):
        self.prepare_input(graph, rows, counts, DEFAULT_OPTIONS.max_iterations, no_recovery, spare)
        self.machine.mem_write(ADMISSION, bytes(0x40))
        self.put(ADMISSION, "2Q", CONTEXT, OWNER_MAP)
        self.put(REGION + 8, "2Q", 0, 0)
        self.put(REGION + 0x98, "Q", profile_count)
        self.put(REGION + 0x38, "2Q2I", INLINE_MEMBERS, INLINE_MEMBERS, len(members), len(members))
        for i, index in enumerate(members):
            self.put(INLINE_MEMBERS + 8 * i, "Q", block_pointer(index))
        keys = ((block_pointer(i),) for i, block in enumerate(graph) if block.owned)
        owner = self.seed_table(OWNER_MAP, 16, "Q", (EMPTY_KEY,), keys, pointer_hash, capacity=16)
        for address in owner.values():
            self.put(address + 8, "Q", REGION)

    def cache_region(self):
        self.call(ENTRY, ((UC_X86_REG_RCX, ADMISSION), (UC_X86_REG_RDX, REGION)), count=400_000)
        start, count, deleted, size = self.get(ADMISSION + 0x10, "Q3I")
        entries = {key: row + 8 for i in range(size) if (key := self.get(row := start + i * 0x88, "Q")[0]) not in EMPTY_KEYS}
        assert len(entries) == count and deleted == 0 and entries.keys() <= {REGION}
        if not entries:
            return None
        state = entries[REGION]
        assert self.get(state, "Q") == (REGION,)
        return state

    def copy_and_index_region(self, state):
        self.call(COPY_STATE, ((UC_X86_REG_RCX, RUN), (UC_X86_REG_RDX, state)), count=80_000)
        self.call(INDEX, ((UC_X86_REG_RCX, RUN),), count=80_000)
        start, length, deleted, capacity = self.get(RUN + 0x68, "Q3I")
        rows = (self.get(start + 16 * i, "QI") for i in range(capacity))
        indexes = {key: ordinal for key, ordinal in rows if key not in EMPTY_KEYS}
        assert deleted == 0 and len(indexes) == length
        return indexes

    def construct(self, graph, rows, counts, members, profile_count, no_recovery, spare):
        self.prepare_region(graph, rows, counts, members, profile_count, no_recovery, spare)
        state = self.cache_region()
        if state is None:
            return None
        assert self.get(state + 0x38, "Q3I") == self.get(state + 0x50, "Q3I") == self.get(state + 0x68, "Q3I") == (0, 0, 0, 0)
        owned, markers = (self.block_set(state + offset) for offset in (8, 0x20))
        indexes = self.copy_and_index_region(state)
        assert (self.block_set(RUN + 8), self.block_set(RUN + 0x20)) == (owned, markers)
        return owned, markers, indexes

    def block_set(self, header):
        start, count, deleted, size = self.get(header, "Q3I")
        buckets = tuple(self.get(start + 8 * i, "Q")[0] for i in range(size))
        values = frozenset(value for value in buckets if value not in EMPTY_KEYS)
        assert len(values) == count and buckets.count(EMPTY_KEYS[1]) == deleted
        return values


def compare(image):
    probe = RegionGraphProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, admitted=0, graph_blocks=0, eligible_predecessors=0, indexed=0, optimized=0, rewrites=0)

    def reg(name):
        return REGISTER, probe.names.index(name)

    x1, x2, eax, rax = (reg(name) for name in ("XMM1", "XMM2", "EAX", "RAX"))
    rows = {
        "convert": Instruction("VCVTSI2SSrr", 0, 0x8000, (x1, x2, eax)),
        "multiply": Instruction("VMULSSrr", 0, 0x8010, (x2, x1, x1)),
        "nop": Instruction("NOOP", 0, 0, ()),
        "return": Instruction("RET64", 0, 0, ()),
        "indirect": Instruction("CALL64r", 0, 0, (rax,)),
    }
    fixtures = (
        ((BlockSpec(("convert",), (1,)), BlockSpec(("multiply",), (0,))), (14000, 14000), True),
        ((BlockSpec(("convert", "multiply"), (0,)),), (14000,), True),
        ((BlockSpec(("nop",), (1, 2)), BlockSpec(("nop",), (0,)), BlockSpec(("nop",), (0,))), (14000, 12000, 2000), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("return",), (0,), False)), (14000, 14000), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("return",), (0,))), (14000, 14000), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("indirect",), (0,))), (14000, 0), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("indirect",), (0,))), (14000, 14000), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec(("nop",), (0,))), (14000, (1 << 64) - 1), False),
        ((BlockSpec(("nop",), (1,)), BlockSpec((), (0,))), (14000, 14000), False),
    )
    for (number, (graph, counts, rewrite_fixture)), membership, function_count, no_recovery in product(
        enumerate(fixtures), ("all", "entry", "first_latch", "none"), (9999, 10000, 30000), (False, True)
    ):
        latches = predecessor_blocks(graph, 0)
        members = {"all": tuple(range(len(graph))), "entry": (0,), "first_latch": latches[:1], "none": ()}[membership]
        actual = probe.construct(graph, rows, counts, members, function_count, no_recovery, 2)
        valid = false_dependency_profile_eligible(function_count, ()) and all(
            not block.owned or (count != (1 << 64) - 1 and block.instructions and "return" not in block.instructions
                                and (not count or "indirect" not in block.instructions))
            for block, count in zip(graph, counts, strict=True)
        )
        assert (actual is not None) == valid, (number, function_count, membership, actual)
        optimization = None
        if valid:
            assert actual is not None
            owned, markers, instruction_ids = actual
            expected_sets = false_dependency_region_blocks(map(block_pointer, range(len(graph))), map(block_pointer, latches),
                                                          set(map(block_pointer, members)))
            assert (owned, markers) == expected_sets, (number, membership, actual, expected_sets)
            layout = tuple(tuple(probe.storage[block] + 32 * i for i in range(len(item.instructions)))
                           for block, item in zip(map(block_pointer, range(len(graph))), graph, strict=True))
            assert instruction_ids == false_dependency_instruction_ordinals(ANCHOR, layout, ())
            totals["admitted"] += 1
            totals["graph_blocks"] += len(owned)
            totals["eligible_predecessors"] += len(markers)
            totals["indexed"] += len(instruction_ids) - 1
            if rewrite_fixture:
                optimization = probe.run_optimization()
                changed, after, moved, _ = optimization
                expected = tuple(tuple(rows[name] for name in block.instructions) for block in graph)
                if markers:
                    span = scalar_merge_source(rows["convert"].opcode)
                    assert span is not None
                    replacement = replace_scalar_merge_source(rows["convert"], span, XMM15)
                    restore = restore_vector_lanes(x2[1], x1[1], span.begin, span.end, probe.xmm)
                    expected = ((replacement, *((restore,) if not no_recovery else ()), *expected[0][1:]), *expected[1:])
                assert (changed, after) == (bool(markers), expected) and not any(moved), (number, membership, optimization)
                totals["optimized"] += 1
                totals["rewrites"] += changed
        totals["cases"] += 1
        digest.update(json.dumps((number, membership, function_count, no_recovery, actual is not None, optimization)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
