"""Replay the false-dependency pass on regions with an originally resolved callee."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX

from ibot.reference.false_dependencies import false_dependency_postdominators, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_callee_admission import CONTEXT as SYMBOL_CONTEXT, EXPRESSION
from .audit_intel_false_dep_callee_graph import POSTDOM_READY, POSTDOM_REQUEST, POSTDOM_TAG
from .audit_intel_false_dep_postdominators import InstructionPostdominatorProbe
from .audit_intel_false_dep_register_reads import CONTEXT
from .audit_intel_false_dep_scalar_merge import XMM15
from .audit_intel_false_dep_stack_flow import BlockSpec, block_pointer
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


POSTDOM_VTABLE = 0x1D9EDC8
RANGES = {
    "delete_postdominator_analysis": (0x8247C0, 0x8247FE),
    "release_postdominator_storage": (0x8246F0, 0x824774),
    "clear_postdominator_annotations": (0x8236A0, 0x8237AE),
    "remove_typed_instruction_annotation": (0x310FA0, 0x311036),
    "destroy_position_map": (0x823160, 0x8231D6),
    "release_instruction_order": (0x342C0, 0x3432A),
    "release_postdominator_buckets": (0x275A50, 0x275ABC),
    "find_call_exception_annotation": (0x30E540, 0x30E67F),
    "construct_analysis_for_pruning": (POSTDOM_REQUEST, POSTDOM_READY),
    "release_callee_analysis": (0x3776AE, 0x3776C1),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (POSTDOM_REQUEST, "call", "0x823530"), (0x3776BF, "call", "qword ptr [rax]"),
        (0x8247D9, "call", "0x8246f0"), (0x82374E, "call", "0x310fa0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded caller and callee CFG and profile counts", "resolved function symbols",
                                                 "annotation namespace, runtime allocation and locks"])


class CalleePipelineProbe(InstructionPostdominatorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((POSTDOM_VTABLE, POSTDOM_VTABLE + 8),), UC_PROT_READ, reuse_pages=True)
        method, = struct.unpack("<Q", read_rva(image, POSTDOM_VTABLE, 8))
        self.put(POSTDOM_VTABLE, "Q", method - image.OPTIONAL_HEADER.ImageBase)

    def seed_symbols(self, connected, secondary, variant):
        super().seed_symbols(connected, secondary, variant)
        self.machine.mem_write(CONTEXT + 0x2F0, bytes(self.machine.mem_read(SYMBOL_CONTEXT + 0x2F0, 0x38)))

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) in (CONTEXT + 0x328, SYMBOL_CONTEXT + 0x328)
        self.locked = True
        self.lookups += 1

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) in (CONTEXT + 0x328, SYMBOL_CONTEXT + 0x328)
        self.locked = False

    def seed_postdominators(self, graph, rows, callees, masks):
        self.annotations = set()
        self.native_analysis = 0
        self.generated = {}
        self.callee_pcs = tuple(pc for (_, pc), (i, _) in self.ordinals.items() if i in callees)
        for i in callees:
            block = block_pointer(i)
            self.put(block + 0x48, "Q2I", 0, 0, 0)
            self.put(block + 0xB0, "B", 0)
            self.put(block + 0xC1, "B", 1)
        for (_, pc), (i, j) in self.ordinals.items():
            if i in callees and not rows[graph[i].instructions[j]].operands:
                self.put(pc + 0x10, "Q", 0)
        return {i: self.storage[block_pointer(i)] + 32 * (len(graph[i].instructions) - 1) for i in callees}

    def attach_cached_analysis(self, uc, address, size, data):
        assert self.get(uc.reg_read(UC_X86_REG_RCX) + 0x48, "Q") == (0,)
        self.requests += 1

    def detach_cached_analysis(self, uc, address, size, data):
        self.native_analysis = uc.reg_read(UC_X86_REG_RAX)
        assert self.native_analysis in self.allocations
        size, = self.get(self.native_analysis + 0x80, "Q")
        assert size == len(self.callee_pcs) == len(self.annotations)
        for ordinal, pc in enumerate(self.callee_pcs):
            kind, value = self.instruction(pc)[3][-1]
            owner = value & ((1 << 56) - 1)
            assert kind == IMMEDIATE and value >> 56 == POSTDOM_TAG and owner in self.annotations
            self.generated[ordinal] = self.bitmask(owner + 8, size)


def compare(image):
    probe = CalleePipelineProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, admitted=0, native_postdominator_analyses=0, pruned_blocks=0, rewrites=0, restores=0, moved_vectors=0)

    def reg(name):
        return REGISTER, probe.names.index(name)

    x1, x2, eax = (reg(name) for name in ("XMM1", "XMM2", "EAX"))
    rows = {
        "convert": Instruction("VCVTSI2SSrr", 0, 0x8000, (x1, x2, eax)),
        "multiply": Instruction("VMULSSrr", 0, 0x8010, (x2, x1, x1)),
        "call": Instruction("CALL64pcrel32", 0, 0x8020, ((SYMBOL, EXPRESSION),)),
        "nop": Instruction("NOOP", 0, 0, ()), "ret": Instruction("RET64", 0, 0, ()),
    }
    caller = (BlockSpec(("convert", "call"), (1,)), BlockSpec(("nop",), (0,)))
    shapes = (
        ((BlockSpec(("multiply",), (3,), False), BlockSpec(("ret",), (), False)), (), False),
        ((BlockSpec(("multiply",), (3, 4), False), BlockSpec(("ret",), (), False), BlockSpec(("nop",), (), False)), (4,), False),
        ((BlockSpec(("multiply",), (3, 4), False), BlockSpec(("ret",), (), False), BlockSpec(("call",), (5,), False),
          BlockSpec(("nop",), (), False)), (4, 5), False),
        ((BlockSpec(("multiply", "call"), (3, 4), False), BlockSpec(("ret",), (), False), BlockSpec(("nop",), (), False)), (4,), True),
    )
    for (number, (callee, pruned, nested_call)), resolved, no_recovery, spare in product(enumerate(shapes), (False, True), (False, True), (0, 2)):
        graph = caller + callee
        before = tuple(tuple(rows[name] for name in block.instructions) for block in graph)
        actual = probe.construct_callee(graph, rows, (20_000,) * len(graph), {}, resolved, no_recovery=no_recovery, spare=spare)
        accepted = resolved and not nested_call
        assert (actual is not None) == accepted and probe.requests == int(resolved)
        if resolved:
            assert probe.native_analysis and probe.native_analysis not in probe.allocations
            groups, ordinal = [], 0
            for block in callee:
                groups.append(tuple(range(ordinal, ordinal + len(block.instructions))))
                ordinal += len(block.instructions)
            successors = tuple(tuple(index - 2 for index in block.successors) for block in callee)
            _, expected = false_dependency_postdominators(groups, successors, set(range(len(callee))), set())
            assert probe.generated == expected
            callee_rows = tuple(tuple(row._replace(operands=(*row.operands, (MARKER, 0))) for row in block) for block in before[2:])
            for pc, row in zip(probe.callee_pcs, (row for block in callee_rows for row in block), strict=True):
                after_cleanup = Instruction(*probe.instruction(pc))
                assert after_cleanup == row, (after_cleanup, row)
        result = None
        if actual is not None:
            owned, _, returns, _, _, _ = actual
            assert owned == set(map(block_pointer, set(range(len(graph))).difference(pruned)))
            assert returns == {(block_pointer(3), probe.storage[block_pointer(3)])}
            result = probe.run_optimization()
            changed, after, moved, scores = result
            span = scalar_merge_source(rows["convert"].opcode)
            assert span is not None
            replacement = replace_scalar_merge_source(rows["convert"], span, XMM15)
            restore = restore_vector_lanes(x2[1], x1[1], span.begin, span.end, probe.xmm)
            expected = ((replacement, *((restore,) if not no_recovery else ()), rows["call"]), before[1], *callee_rows)
            assert (changed, after) == (True, expected), (number, no_recovery, spare, result)
            assert scores == (("baseline", True, ((2, 0), (0, 0))), ("trial", True, ()))
            assert moved == (bool(not spare and not no_recovery),) + (False,) * (len(graph) - 1)
            totals["admitted"] += 1
            totals["pruned_blocks"] += len(pruned)
            totals["rewrites"] += changed
            totals["restores"] += not no_recovery
            totals["moved_vectors"] += sum(moved)
        totals["native_postdominator_analyses"] += resolved
        totals["cases"] += 1
        digest.update(json.dumps((number, resolved, no_recovery, spare, probe.generated, result)).encode())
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
