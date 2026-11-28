"""Replay the optional native de-vectorization reload and spill hoist."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import SPILL_LOADS, SPILL_STORES, hoist_predecessors
from .audit_intel_devector_spills import FINISH as HOIST, DevectorSpillProbe, fixture_rows
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_revector_scalar_path import RANGES as LOOP_RANGES
from .audit_intel_x86_shortening import map_ranges


OPTION, DONE, CANDIDATES, INSERTION = 0x220BB60, 0x3927A5, 0x3922C2, 0x392350
RANGES = {
    "hoist_load_and_store_to_unique_sampled_predecessor": (HOIST, DONE),
    "find_loop_member": LOOP_RANGES["find_loop_membership"],
    "initialize_optional_hoist": (0x215748, 0x21578F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    name = image.get_string_at_rva(rip_target(instructions[0x215748], 1)).decode("ascii")
    assert name == "de-vector-do-hoist"
    assert rip_target(instructions[0x215788], 0) == rip_target(instructions[0x3920A0], 0) == OPTION
    assert instructions[0x215788].operands[1].imm == 0
    for site, mnemonic, operands in (
        (0x3920A7, "je", "0x3927a5"), (0x392113, "cmp", "qword ptr [rax + 0x98], 0"),
        (0x39215A, "call", "0x291ab0"), (0x392187, "cmp", "qword ptr [r12 + 0x98], 0"),
        (0x3922CC, "cmp", "rdi, 8"), (0x392321, "call", "qword ptr [rax + 0x18]"),
        (0x39240F, "call", "qword ptr [rax + 0x190]"), (0x39242A, "call", "qword ptr [rax + 0x188]"),
        (0x392443, "cmp", "dword ptr [rdx + 8], ecx"),
        (0x392553, "call", "0x2c5fc0"), (0x392667, "call", "0x2c5fc0"),
        (0x392692, "call", "0x2af220"), (0x3926D4, "call", "0x2af220"),
        (0x3926FB, "inc", "edx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, option=dict(name=name, rva=OPTION, default=False),
                fixtures=["decoded CFG, block counts and selected loops with inline membership sets",
                          "assembler metadata and runtime memory services"])


class DevectorHoistProbe(DevectorSpillProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["hoist_load_and_store_to_unique_sampled_predecessor"],
                                        RANGES["find_loop_member"]), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, callback in ((CANDIDATES, self.read_predecessors), (INSERTION, self.read_insertion)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def read_predecessors(self, uc, address, size, data):
        begin, end = uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_RDI)
        self.outside = tuple(map(self.block_id, self.get(begin, f"{(end - begin) // 8}Q"))) if end > begin else ()

    def read_insertion(self, uc, address, size, data):
        self.insertion, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x70, "I")

    def make_member_loop(self, members):
        size = len(members)
        loop, storage = self.reserve(0x58), self.reserve(8 * size)
        self.put(storage, f"{size}Q", *members)
        self.put(loop + 0x20, "3Q", storage, storage + 8 * size, storage + 8 * size)
        self.put(loop + 0x38, "2Q2I", storage, storage, size, size)
        return loop

    def hoist(self, rows, edges, counts, loops, enabled, spare):
        self.outside, self.insertion = (), None
        blocks, _, _ = self.prepare_graph(counts, rows, edges, spare=spare)
        loop_ptrs = tuple(self.make_member_loop(tuple(blocks[i] for i in members)) for members in loops)
        start = self.reserve(8 * len(loops)) if loops else 0
        end = start + 8 * len(loops)
        if loops:
            self.put(start, f"{len(loops)}Q", *loop_ptrs)
        self.put(self.state + 0x18, "3Q", start, end, end)
        self.put(OPTION, "B", enabled)
        stack = self.stack_pointer - 0x688
        frame = stack + 0x100
        self.put(stack + 0x58, "Q", self.context)
        self.put(stack + 0x78, "Q", self.state)
        self.put(frame - 0x70, "Q", 0)
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_R12, self.state)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(HOIST, DONE, count=450_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == DONE
        labels, graph = self.snapshot()
        assert labels == tuple(range(len(counts)))
        assert tuple((count, outgoing) for count, _, outgoing, _ in graph) == tuple(zip(counts, edges, strict=True))
        return tuple(block[1] for block in graph)


def fixture(probe, shape, pattern, width, samples):
    initial = fixture_rows(probe, width)
    load, store, work, _ = initial["matching"]
    different_load = load._replace(operands=(*load.operands[:4], (IMMEDIATE, 96), *load.operands[5:]))
    different_store = store._replace(operands=(*store.operands[:3], (IMMEDIATE, 128), *store.operands[4:]))
    cases = {
        "single_pair": (load, store, work),
        "separated_pairs": (load, store, work, different_load, different_store, work),
        "adjacent_pairs": (load, store, different_load, different_store, work),
        "different_registers": initial["different_store_source"][:-1],
        "separated_load_and_store": initial["separated_store"][:-1],
    }
    counts = [100, samples, samples, samples, 50]
    links = [(1,), (2,), (3,), (2, 4), ()]
    loops = ((2, 3),)
    if shape == "branching_predecessor":
        links[1] = (4, 2)
    elif shape in ("repeated_predecessor", "one_cold_member"):
        links[1] = (3, 2)
        if shape == "one_cold_member":
            counts[3] = 0
    elif shape in ("two_predecessors", "one_cold_predecessor"):
        links[0] = (2, 1)
        if shape == "one_cold_predecessor":
            counts[1] = 0
    elif shape == "empty_loop_list":
        loops = ()
    rows = [(work,), (work,), cases[pattern], (load, store, work), ()]
    edges = []
    registers = (probe.reg("RCX"), (IMMEDIATE, 1))
    for i, targets in enumerate(links):
        if len(targets) == 2:
            assert targets[1] == i + 1
            rows[i] += (Row("CMP64ri8", 0, registers), Row("JCC_1", 0, ((SYMBOL, targets[0]), (IMMEDIATE, 5))))
        elif not targets:
            rows[i] += (Row("RET64", 0),)
        else:
            assert targets[0] == i + 1
        edges.append(tuple((target, 100 - i, 3 + i + j) for j, target in enumerate(targets)))
    rows = tuple(tuple(row._replace(location=0x4000 + 0x100 * i + j) for j, row in enumerate(block))
                 for i, block in enumerate(rows))
    return rows, tuple(edges), tuple(counts), loops


def expected_hoist(bodies, edges, counts, loops, enabled):
    predecessors = tuple(tuple(i for i, outgoing in enumerate(edges) if any(target == block for target, _, _ in outgoing))
                         for block in range(len(edges)))
    candidates = hoist_predecessors(loops, counts, predecessors) if enabled else ()
    if len(candidates) != 1:
        return bodies, candidates, None, 0
    destination, = candidates
    index = next((i for i, row in enumerate(bodies[destination]) if row.opcode in ("JCC_1", "JMP_1")), 0)
    output = [list(row) for row in bodies]
    moved = 0
    for loop in loops:
        for block in loop:
            if not counts[block]:
                continue
            rows = output[block]
            i = 0
            while i + 1 < len(rows):
                load, store = rows[i:i + 2]
                if (load.opcode in SPILL_LOADS and store.opcode in SPILL_STORES
                        and load.operands[0] == store.operands[5]):
                    output[destination][index:index] = (load, store)
                    del rows[i:i + 2]
                    moved += 1
                i += 1
    return tuple(tuple(rows) for rows in output), candidates, index, moved


def compare(image):
    probe = DevectorHoistProbe(image)
    shapes = ("unique", "branching_predecessor", "repeated_predecessor", "one_cold_member", "two_predecessors",
              "one_cold_predecessor", "empty_loop_list")
    patterns = ("single_pair", "separated_pairs", "adjacent_pairs", "different_registers", "separated_load_and_store")
    totals, examples = Counter(), []
    for shape, pattern, width, samples, enabled, spare in product(
        shapes, patterns, (32, 64), (0, 1, UNKNOWN_COUNT), (False, True), (0, 12),
    ):
        rows, edges, counts, loops = fixture(probe, shape, pattern, width, samples)
        expected, candidates, index, moved = expected_hoist(rows, edges, counts, loops, enabled)
        actual = probe.hoist(rows, edges, counts, loops, enabled, spare)
        case = (shape, pattern, width, samples, enabled, spare)
        assert (actual, probe.outside, probe.insertion) == (expected, candidates, index), (
            case, actual, expected, probe.outside, candidates, probe.insertion, index)
        admitted = len(candidates) == 1
        totals.update(functions=1, enabled=enabled, accepted_predecessors=admitted,
                      pairs_moved=moved, functions_changed=bool(moved),
                      repeated_predecessor_occurrences=len(candidates) - len(set(candidates)))
        if width == 64 and samples == 1 and enabled and not spare and pattern in ("separated_pairs", "adjacent_pairs"):
            examples.append(dict(shape=shape, pattern=pattern, outside_predecessors=candidates, insertion=index,
                                 pairs_moved=moved, locations_after=[[row.location for row in block] for block in actual]))
    return dict(totals=dict(totals), examples=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
