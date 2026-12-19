"""Replay Intel's native instruction postdominator solver on decoded functions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import DEFAULT_OPTIONS, false_dependency_postdominators
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_callee_graph import ADMISSION, POSTDOM_TAG, CalleeGraphProbe
from .audit_intel_false_dep_register_reads import CONTEXT
from .audit_intel_false_dep_stack_flow import CALLEE_LIST, BlockSpec, block_pointer
from .audit_intel_false_dep_stack_offsets import FUNCTION
from .audit_intel_hfsort_layout import SUPPORT as HASH_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_icp_live_solver import RANGES as LIVENESS_RANGES
from .audit_intel_icp_live_successors import EH_TEST, RANGES as SUCCESSOR_RANGES
from .audit_intel_icp_live_transfer import RANGES as MASK_RANGES
from .audit_intel_icp_method_fetch import RANGES as FETCH_RANGES
from .audit_intel_mispredict_legality import RANGES as LEGALITY_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import VTABLE, map_ranges


SOLVE, GET, POSITION, BLOCK_STATE = 0x823980, 0x823530, 0x38DCB0, 0x335350
OWNER, KEY, LOOKUP, ALLOCATOR = (ADMISSION + offset for offset in (0x800, 0x900, 0x910, 0x940))
VISITOR_TABLES = (0x1D9EDD0, 0x1D9EE00)
SHIMS = {0x16D9A0: "intern_postdominator_name", 0x172950: "annotation_allocator", 0x281FF0: "allocate_annotation", 0x305610: "record_annotation"}
RANGES = {
    "solve_instruction_postdomination": (SOLVE, 0x8246A8),
    "initialize_position_map": (0x823090, 0x823157),
    "initialize_block_map": LIVENESS_RANGES["initialize_block_map"],
    "grow_instruction_vector": FETCH_RANGES["insert_fetch_pointer"],
    "insert_instruction_ordinal": (POSITION, 0x38DF5D),
    "initialize_postdominator_mask": (0x6B9060, 0x6B90DB),
    "copy_postdominator_masks": (0x277700, 0x2778DA),
    "fill_postdominator_words": MASK_RANGES["fill_words"],
    "intersect_masks": LEGALITY_RANGES["intersect_live_and_alias_masks"],
    "compare_mask_words": (0x172C660, 0x172C727),
    "read_successor_mask": (0x8237B0, SOLVE),
    "intersect_successor_mask": (0x824800, 0x8248F6),
    "destroy_successor_visitor": SUCCESSOR_RANGES["destroy_inline_visitor"],
    "test_exception_edge": SUCCESSOR_RANGES["has_exception_handler"],
    "visit_active_successors": SUCCESSOR_RANGES["visit_active_successors"],
    "get_instruction_postdominators": (0x823610, 0x82369F),
    "create_or_reuse_annotation": LIVENESS_RANGES["get_or_create_instruction_state"],
    "get_or_insert_block_state": LIVENESS_RANGES["get_or_insert_block_state"],
    "append_typed_annotation": (0x172C00, 0x172F30),
    "grow_worklist": LIVENESS_RANGES["grow_worklist"],
    "probe_instruction_position": LIVENESS_RANGES["probe_instruction_position"],
    "grow_instruction_positions": LIVENESS_RANGES["grow_instruction_positions"],
    "round_hash_capacity": (0x1706EA0, 0x1706F34),
    "rehash_instruction_ordinals": HASH_RANGES["rehash_seen_clusters"],
    "grow_instruction_ordinal_buckets": HASH_RANGES["grow_seen_cluster_buckets"],
    "free_instruction_ordinal_buckets": HASH_RANGES["free_bucket_storage"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x823B29], 1)) == b"PostDominatorAnalysis"
    for site, mnemonic, operands in (
        (0x823A62, "call", "0x38dcb0"), (0x823AE3, "call", "0x6b9060"), (0x823B89, "call", "0x3350e0"),
        (0x823FE4, "call", "0x821ac0"), (0x8242F2, "call", "qword ptr [rax + 0x8f8]"), (0x824336, "bts", "rax, r8"),
        (0x8243D9, "call", "0x823610"), (0x82446B, "je", "0x824632"), (0x824668, "jne", "0x823f00"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded ordinary CFGs and active successor flags", "annotation namespace and owner allocation",
                                                 "runtime allocation and byte copy"])


class InstructionPostdominatorProbe(CalleeGraphProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        data_ranges = (0x1753EF8, 0x1753F04), *((table, table + 40) for table in VISITOR_TABLES)
        map_ranges(self.machine, image, data_ranges, UC_PROT_READ, reuse_pages=True)
        for table in VISITOR_TABLES:
            methods = struct.unpack("<5Q", read_rva(image, table, 40))
            self.put(table, "5Q", *(address - image.OPTIONAL_HEADER.ImageBase for address in methods))
        self.put(VTABLE + 0x5C0, "Q", EH_TEST)
        for address, name in SHIMS.items():
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=address, end=address)

    def intern_postdominator_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert (length, self.image.get_string_at_rva(pointer)) == (21, b"PostDominatorAnalysis")
        uc.reg_write(UC_X86_REG_RAX, POSTDOM_TAG)

    def annotation_allocator(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == 0
        uc.reg_write(UC_X86_REG_RAX, ALLOCATOR)

    def allocate_annotation(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (ALLOCATOR, 0x50, 8)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(0x50))

    def record_annotation(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == ALLOCATOR + 0x68
        owner, = self.get(uc.reg_read(UC_X86_REG_R8), "Q")
        assert owner not in self.annotations and self.allocations[owner] == 0x50
        self.annotations.add(owner)

    def bitmask(self, address, size):
        begin, length, capacity = self.get(address, "Q2I")
        assert length <= capacity and self.get(address + 0x40, "I") == (size,)
        return sum(word << (64 * i) for i, word in enumerate(self.get(begin, f"{length}Q")))

    def node(self, method, table, key):
        self.put(KEY, "Q", key)
        result = self.call(method, ((UC_X86_REG_RCX, table), (UC_X86_REG_RDX, LOOKUP), (UC_X86_REG_R8, KEY)), count=20_000)
        assert result == LOOKUP and self.get(LOOKUP + 8, "B") == (0,)
        return self.get(LOOKUP, "Q")[0]

    def solve_function(self, graph, rows, order, active):
        self.prepare_input(graph, rows, (12000,) * len(graph), DEFAULT_OPTIONS.max_iterations, False, 2)
        self.annotations = set()
        self.machine.mem_write(OWNER, bytes(0x80))
        self.put(OWNER + 0x18, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(FUNCTION + 0x3E0, "Q2I", CALLEE_LIST, len(order), len(order))
        self.put(CALLEE_LIST, f"{len(order)}Q", *(block_pointer(i) for i in order))
        for i in range(len(graph)):
            block = block_pointer(i)
            self.put(block + 0x48, "Q2I", 0, 0, 0)
            self.put(block + 0xB0, "B", 0)
            self.put(block + 0xC1, "B", i in active)
        # Empty decoded operands use a null vector until Intel appends an annotation.
        for (block, pc), (i, j) in self.ordinals.items():
            if not rows[graph[i].instructions[j]].operands:
                self.put(pc + 0x10, "Q", 0)
        analysis = self.call(GET, ((UC_X86_REG_RCX, OWNER),), count=1_600_000)
        assert analysis == self.get(OWNER + 0x48, "Q")[0] and analysis in self.allocations
        size, = self.get(analysis + 0x80, "Q")
        assert size == len(self.ordinals) == len(self.annotations)
        assert self.call(GET, ((UC_X86_REG_RCX, OWNER),), count=30) == analysis
        before = {}
        groups = [[] for _ in graph]
        for (_, pc), (i, j) in self.ordinals.items():
            row = Instruction(*self.instruction(pc))
            original = rows[graph[i].instructions[j]]
            assert row[:3] == original[:3] and row.operands[:-2] == original.operands
            assert row.operands[-2] == (MARKER, 0) and row.operands[-1][0] == IMMEDIATE
            annotation = row.operands[-1][1]
            assert annotation >> 56 == POSTDOM_TAG
            owner = annotation & ((1 << 56) - 1)
            assert owner in self.annotations
            position = self.node(POSITION, analysis + 0xA0, pc)
            ordinal, = self.get(position + 0x18, "Q")
            groups[i].append(ordinal)
            before[ordinal] = self.bitmask(owner + 8, size)
        assert [ordinal for index in order for ordinal in groups[index]] == list(range(size))
        boundaries = tuple(self.bitmask(self.node(BLOCK_STATE, analysis + 0x28, block_pointer(i)) + 0x18, size) for i in range(len(graph)))
        return tuple(map(tuple, groups)), boundaries, before


def compare(image):
    probe = InstructionPostdominatorProbe(image)
    rows = {"nop": Instruction("NOOP", 0, 0, ()), "ret": Instruction("RET64", 0, 0, ()),
            "cfi": Instruction("CFI_INSTRUCTION", 0, 0, ((IMMEDIATE, 0),))}
    shapes = (
        (), (BlockSpec(("nop", "cfi", "ret")),), (BlockSpec((), ()),),
        (BlockSpec(("nop",), (1,)), BlockSpec((), (2,)), BlockSpec(("cfi", "ret"))),
        (BlockSpec(("nop",), (1, 2)), BlockSpec(("nop", "cfi"), (3,)), BlockSpec((), (3,)), BlockSpec(("ret",))),
        (BlockSpec(("nop",), (1, 2)), BlockSpec(("nop",), (0,)), BlockSpec(("ret",))),
        (BlockSpec(("cfi",), (1,)), BlockSpec(("nop",), (0,))),
        (BlockSpec(("nop", "cfi"), (1, 2)), BlockSpec(("ret",)), BlockSpec(("ret",))),
        (BlockSpec(("nop", "cfi") * 33, (1,)), BlockSpec(("cfi", "ret"))),
    )
    digest = hashlib.sha256()
    totals = Counter(cases=0, blocks=0, instructions=0, empty_blocks=0, cfi=0, inactive_cases=0, compared_bits=0)
    for index, graph in enumerate(shapes):
        natural = tuple(range(len(graph)))
        for order, active in product((natural, natural[::-1]), (frozenset(natural), frozenset(natural[::2]), frozenset())):
            groups, boundaries, before = probe.solve_function(graph, rows, order, active)
            cfi = {ordinal for block, group in zip(graph, groups, strict=True) for opcode, ordinal in zip(block.instructions, group, strict=True)
                   if opcode == "cfi"}
            expected = false_dependency_postdominators(groups, tuple(block.successors for block in graph), active, cfi)
            assert (boundaries, before) == expected, (index, order, active, boundaries, before, expected)
            totals["cases"] += 1
            totals["blocks"] += len(graph)
            totals["instructions"] += len(before)
            totals["empty_blocks"] += sum(not block.instructions for block in graph)
            totals["cfi"] += len(cfi)
            totals["inactive_cases"] += len(active) < len(graph)
            totals["compared_bits"] += len(before) * (len(graph) + len(before))
            digest.update(json.dumps((index, order, sorted(active), groups, boundaries, sorted(before.items()))).encode())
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
