"""Replay Intel's false-dependency pass from an admitted region through instruction edits."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX

from ibot.reference.false_dependencies import DEFAULT_OPTIONS, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import EMPTY_KEY, OPTIONS
from .audit_intel_false_dep_chain_uses import pointer_hash
from .audit_intel_false_dep_region_score import RegionScoreProbe
from .audit_intel_false_dep_scalar_merge import FIND, XMM15
from .audit_intel_false_dep_stack_flow import LIMIT, BlockSpec, RANGES as FLOW_RANGES, block_pointer
from .audit_intel_false_dep_stack_offsets import METHODS as OFFSET_METHODS, POP_TABLE, PUSH_TABLE, RANGES as OFFSET_RANGES, STATE
from .audit_intel_false_dep_stack_references import CLASSIFY, RANGES as REFERENCE_RANGES, TABLES as REFERENCE_TABLES
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import VTABLE, map_ranges


OPTIMIZE = 0x36CAE0
RUN = 0x5700000
BASELINE, TRIAL = 0x36CDED, 0x36D060
RANGES = {
    "optimize_false_dependency_region": (OPTIMIZE, 0x36D106),
    "release_stack_analysis": (0x36CA20, OPTIMIZE),
    "destroy_instruction_states": (0x372530, 0x372600),
    "release_dependency_analysis": (0x372600, 0x372670),
    "release_resource_reads": (0x3741C0, 0x374242),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x36CB94, "call", "0x36f050"), (0x36CBEE, "call", "0x370660"), (0x36CCA5, "call", "0x371680"),
        (0x36CD74, "call", "0x374250"), (0x36CDE8, "call", "0x375f40"), (0x36CE86, "call", "qword ptr [rax + 0x780]"),
        (0x36D052, "call", "0x374f40"), (0x36D05B, "call", "0x375f40"), (0x36D0C7, "call", "0x36d110"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded and admitted x86 CFG", "profile counts and eligible block markers",
                                                 "runtime allocation and byte copy"])


class PipelineProbe(RegionScoreProbe):
    heap_base = 0x5800000
    heap_size = 0x1000000

    def __init__(self, image):
        super().__init__(image)
        for ranges in (RANGES, FLOW_RANGES, OFFSET_RANGES, REFERENCE_RANGES):
            map_ranges(self.machine, image, tuple(ranges.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (PUSH_TABLE, POP_TABLE, *REFERENCE_TABLES), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(RUN, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in (*OFFSET_METHODS, (VTABLE, 0x510, CLASSIFY), (VTABLE, 0x780, FIND)):
            self.put(table + slot, "Q", target)
        for site in (BASELINE, TRIAL):
            self.machine.hook_add(UC_HOOK_CODE, self.note_score, begin=site, end=site)

    def note_action(self, uc, address, size, data):
        self.actions.append(address)
        if address == 0x36D920:
            self.restore_operands.append((uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9)))

    def note_score(self, uc, address, size, data):
        # The driver keeps a 16-byte instruction position vector at RBP-0x40.
        score = uc.reg_read(UC_X86_REG_RBP) - 0x40
        start, length, _ = self.get(score, "Q2I")
        path = tuple(self.ordinals[self.get(start + 16 * i, "2Q")] for i in range(length))
        self.scores.append(("baseline" if address == BASELINE else "trial", bool(uc.reg_read(UC_X86_REG_RAX) & 0xFF), path))

    def prepare_input(self, graph, rows, counts, limit, no_recovery, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.actions, self.restore_operands, self.scores = [], [], []
        self.ordinals = {}
        self.machine.mem_write(RUN, bytes(0x208))
        self.write_graph(graph, {name: (row.opcode, row.operands) for name, row in rows.items()}, None)
        self.put(LIMIT, "I", limit)
        self.put(OPTIONS["min_chain_reduction"].value, "I", DEFAULT_OPTIONS.min_chain_reduction)
        self.put(OPTIONS["no_register_recovery"].value, "B", no_recovery)
        self.storage = {}
        for i, (block, count) in enumerate(zip(graph, counts, strict=True)):
            address = block_pointer(i)
            length = len(block.instructions)
            begin = self.reserve(32 * max(1, length + spare))
            self.put(address, "3Q", begin, begin + 32 * length, begin + 32 * (length + spare))
            self.put(address + 0x98, "Q", count)
            self.put(address + 0xA8, "I", 0)
            self.storage[address] = begin
            for j, name in enumerate(block.instructions):
                row = rows[name]
                pc = begin + 32 * j
                operand_data = self.reserve(16 * len(row.operands)) if row.operands else pc + 32
                self.put_instruction(pc, operand_data, self.opcodes[row.opcode], row.flags, row.location, row.operands)
                self.ordinals[address, pc] = i, j

    def optimize(self, graph, rows, counts, eligible, limit, no_recovery, spare):
        self.prepare_input(graph, rows, counts, limit, no_recovery, spare)
        self.machine.mem_write(RUN, bytes(self.machine.mem_read(STATE, 0x20)))
        self.seed_table(RUN + 0x20, 8, "Q", (EMPTY_KEY,), ((block_pointer(i),) for i in eligible), pointer_hash)
        return self.run_optimization()

    def run_optimization(self):
        changed = self.call(OPTIMIZE, ((UC_X86_REG_RCX, RUN),), count=12_000_000) & 0xFF
        assert changed in (0, 1)
        blocks, moved = [], []
        for block, original in self.storage.items():
            begin, end, capacity = self.get(block, "3Q")
            assert begin <= end <= capacity and (end - begin) % 32 == 0
            blocks.append(tuple(Instruction(*self.instruction(pc)) for pc in range(begin, end, 32)))
            moved.append(begin != original)
        return bool(changed), tuple(blocks), tuple(moved), tuple(self.scores)


def compare(image):
    probe = PipelineProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, changed=0, inserted=0, moved_vectors=0, baseline_paths=0, trials=0, disabled_recovery=0)

    def reg(name):
        return REGISTER, probe.names.index(name)

    x1, x2, eax, esp, rax = (reg(name) for name in ("XMM1", "XMM2", "EAX", "RSP", "RAX"))
    memory = (esp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, -8), (REGISTER, 0))
    rows = {
        "convert": Instruction("VCVTSI2SSrr", 0, 0x8000, (x1, x2, eax)),
        "convert_memory": Instruction("VCVTSI2SSrm", 0, 0x8000, (x1, x2, *memory)),
        "multiply": Instruction("VMULSSrr", 0, 0x8010, (x2, x1, x1)),
        "self_merge": Instruction("VCVTSI2SSrr", 0, 0x8020, (x1, x1, eax)),
        "clobber_stack": Instruction("MOV64rr", 0, 0x8030, (esp, rax)),
    }
    fixtures = (
        ((BlockSpec(("convert",), (1,)), BlockSpec(("multiply",), (0,))), (12000, 12000), (1,), True),
        ((BlockSpec(("convert_memory",), (1,)), BlockSpec(("multiply",), (0,))), (12000, 12000), (1,), True),
        ((BlockSpec(("convert", "multiply"), (0,)),), (12000,), (0,), True),
        ((BlockSpec(("self_merge",), (0,)),), (12000,), (0,), False),
        ((BlockSpec(("convert",), (1,)), BlockSpec(("multiply",))), (12000, 12000), (), False),
        ((BlockSpec(("convert",), (1,)), BlockSpec(("multiply",), (0,))), (12000, 12000), (), False),
        ((BlockSpec(("convert", "clobber_stack"), (1,)), BlockSpec(("multiply",), (0,))), (12000, 12000), (1,), False),
    )
    for (index, (graph, counts, eligible, can_change)), budget, no_recovery, spare in product(
        enumerate(fixtures), (0, 1, DEFAULT_OPTIONS.max_iterations), (False, True), (0, 2)
    ):
        before = tuple(tuple(rows[name] for name in block.instructions) for block in graph)
        actual = probe.optimize(graph, rows, counts, eligible, budget, no_recovery, spare)
        changed, after, moved, scores = actual
        accepted = can_change and budget == DEFAULT_OPTIONS.max_iterations
        expected = before
        if accepted:
            candidate = before[0][0]
            span = scalar_merge_source(candidate.opcode)
            assert span is not None
            restore = restore_vector_lanes(x2[1], x1[1], span.begin, span.end, probe.xmm)
            replacement = replace_scalar_merge_source(candidate, span, XMM15)
            # A following multiply writes the old merge source and bounds recovery.
            expected = ((replacement, *((restore,) if not no_recovery else ()), *before[0][1:]), *before[1:])
        assert (changed, after) == (accepted, expected), (index, budget, no_recovery, spare, actual, expected)
        if accepted:
            assert probe.restore_operands == ([] if no_recovery else [(x2[1], x1[1])])
            root = (1, 0) if len(graph) > 1 else (0, 1)
            assert scores == (("baseline", True, (root, (0, 0))), ("trial", True, ())), (index, scores)
        assert moved == (bool(accepted and not no_recovery and spare == 0),) + (False,) * (len(graph) - 1)
        totals["cases"] += 1
        totals["changed"] += changed
        totals["inserted"] += changed and not no_recovery
        totals["moved_vectors"] += sum(moved)
        totals["baseline_paths"] += sum(stage == "baseline" and bool(path) for stage, _, path in scores)
        totals["trials"] += sum(stage == "trial" for stage, _, _ in scores)
        totals["disabled_recovery"] += changed and no_recovery
        digest.update(json.dumps((index, budget, no_recovery, spare, actual)).encode())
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
