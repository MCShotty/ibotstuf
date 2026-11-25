"""Replay all nine native conversion stages through emission and CFG application."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.mispredict import (
    BranchPredicate, CONVERSION_STAGES, DEFAULT_OPTIONS, conditional_move_instruction, conversion_stack_moves, lower_flag_capture,
    lower_flag_computation, lower_flag_reload, lower_predicated_address, lower_predicated_register_move,
    lower_unconditional_spill, rewrite_region_head, sanitize_memory_address,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, RSP, SYMBOL
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_mispredict_flags_lowering import LOWER as LOWER_FLAGS, FlagsEmissionProbe
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import EPILOGUE, PROLOGUE
from .audit_intel_mispredict_lower_list import LOWER, OUTPUT, STACK_GATE, THRESHOLD
from .audit_intel_mispredict_memory_gep import REMAP, USE_GEP
from .audit_intel_mispredict_region_entry import OWNER, block, node
from .audit_intel_mispredict_restore_slots import RestoreSlotProbe
from .audit_intel_mispredict_rewrite import REWRITE
from .audit_intel_mispredict_scratch import FRAME_REGISTER
from .audit_intel_mispredict_stack_frame import CPU_LEVEL, STACK_REG
from .audit_intel_mispredict_stages import CREATE, EXECUTE, METHODS, PIPELINE, STATE, STOP, RANGES as STAGE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RANGES = {key: STAGE_RANGES[key] for key in (
    "build_region_conversion_pipeline", "construct_legality_linearization_and_mov_stages",
    "construct_memory_and_stack_stages", "construct_flags_stages", "execute_stage_prefix",
)}
RANGES["assign_top_frame_slot_name"] = (0x3F780, 0x3F8BC)


class IntegratedConversionProbe(FlagsEmissionProbe, RestoreSlotProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.source_hook)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1EDFD4C, 0x1EDFD50),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(PIPELINE, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STATE + 0x18, "Q", PIPELINE)
        self.stages = {}
        for name, (table, _, worker) in zip(CONVERSION_STAGES, METHODS, strict=True):
            map_ranges(self.machine, image, ((table, table + 0x18),), UC_PROT_READ, reuse_pages=True)
            self.put(table + 0x10, "Q", worker)
            self.machine.hook_add(UC_HOOK_CODE, self.note_stage, begin=worker, end=worker)
            self.stages[worker] = name, table
        self.machine.hook_add(UC_HOOK_CODE, self.note_flag_lowering, begin=LOWER_FLAGS, end=LOWER_FLAGS)

    def note_stage(self, uc, address, size, data):
        called, region, _, _ = self.arguments()
        name, table = self.stages[address]
        assert region == REGION and self.get(called, "Q") == (table,)
        self.stage_calls.append(name)

    def note_flag_lowering(self, uc, address, size, data):
        record, output, region, _ = self.arguments()
        assert region == REGION and output == OUTPUT
        mode, = self.get(record + 0x30, "B")
        if mode == 1:
            owner, = self.get(record + 0x28, "Q")
            predicate, = self.get(owner + 0xA8, "Q")
            self.flags_lowered.append((self.node_ids[owner], self.get(predicate + 8, "B")[0]))

    def code(self, label):
        start, end = self.get(block(label), "2Q")
        return tuple(Instruction(*self.instruction(address)) for address in range(start, end, 32))

    def successors(self, label):
        vector, count = self.get(block(label) + 0x28, "QI")
        weights, size = self.get(block(label) + 0x38, "QI")
        assert size == count
        return tuple(self.block_ids[x] for x in self.get(vector, f"{count}Q")), self.get(weights, f"{count * 2}Q")

    def prepare_conversion(self, graph, blocks, condition, exit_live, count, flag_live):
        end = max(graph)
        self.prepare_nested(graph, {0: end}, {0: condition}, frozenset())
        region = self.nested()
        assert region.admitted
        self.prepare_ordering(0, end, (0, *dict(region.members)[0], end), False)
        live = {(label, ordinal): exit_live if label == end else frozenset((EFLAGS,)) if flag_live and label == 1
                else frozenset() for label, rows in blocks.items() for ordinal in range(-1, len(rows))}
        self.prepare_stage_data(blocks, live, exit_live, frozenset((FRAME_REGISTER,)), True)
        self.seed_dominance(graph, ())
        for owner in (PROLOGUE, EPILOGUE):
            self.put(owner + 0x40, "Q", OWNER)
        for label, followers in graph.items():
            address = block(label)
            self.put(address + 0x10, "Q", self.get(address + 8, "Q")[0])
            self.put(address + 0xA8, "I", 0)
            incoming = tuple((block(i),) for i, targets in graph.items() for destination in targets if destination == label)
            self.seed_vector(address + 0x18, "Q", incoming, 0)
            self.seed_vector(address + 0x28, "Q", tuple((block(dest),) for dest in followers), 0)
            self.seed_vector(address + 0x38, "2Q", tuple((count // 2, 12_000) for _ in followers), 0)
        self.put(block(0) + 0x98, "Q", count)
        self.put(THRESHOLD.storage, "I", DEFAULT_OPTIONS.max_stack_instructions)
        self.put(USE_GEP, "B", 1)
        self.put(CPU_LEVEL, "I", 0)
        self.stage_calls, self.flags_lowered, self.tables, self.preservation = [], [], set(), []
        self.rebases = []
        self.inner_rows = None
        self.call(CREATE, ((UC_X86_REG_RCX, PIPELINE),), count=20_000)
        assert self.get(PIPELINE + 8, "I") == (len(CONVERSION_STAGES),)

    def convert_and_install(self, graph):
        for register, value in ((UC_X86_REG_RSP, RSP & -16), (UC_X86_REG_RSI, REGION),
                                (UC_X86_REG_R14, STATE), (UC_X86_REG_R12, 0)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(EXECUTE, STOP, count=600_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP
        ready, = self.get(REGION + 0x79, "B")
        if not ready:
            return "stage", ()
        fitted = self.call(STACK_GATE, ((UC_X86_REG_RCX, REGION),), count=120_000) & 255
        if not fitted:
            return "stack", ()
        self.input_addresses = {}
        for address in self.node_ids:
            sentinel = address + 0x50
            current, = self.get(sentinel + 8, "Q")
            index = 0
            while current != sentinel:
                self.input_addresses[current - 8] = self.node_ids[address], index
                current, = self.get(current + 8, "Q")
                index += 1
        self.lowered = []
        self.put(OUTPUT, "QII", OUTPUT + 0x10, 0, 4)
        accepted = self.call(LOWER, ((UC_X86_REG_RCX, REGION), (UC_X86_REG_RDX, OUTPUT)), count=500_000) & 255
        vector, size, capacity = self.get(OUTPUT, "QII")
        assert size <= capacity
        output = tuple(Instruction(*self.instruction(vector + i * 32)) for i in range(size))
        if not accepted:
            return "lower", output
        self.call(REWRITE, ((UC_X86_REG_RCX, REGION), (UC_X86_REG_RDX, OUTPUT)), count=125_000)
        for label in graph:
            predecessors, length = self.get(block(label) + 0x18, "QI")
            incoming = tuple(self.block_ids[x] for x in self.get(predecessors, f"{length}Q"))
            expected = tuple(i for i, targets in graph.items() if label in targets and i != 0)
            if label == max(graph):
                expected = (*expected, 0)
            assert incoming == expected
        return "applied", output


def expected_output(probe, variant, body, condition, eligible_arm, flags_live, exit_block):
    if flags_live:
        return "stage", ()
    extra_slots = int(variant in ("load", "restore"))
    frame = (1 + extra_slots) * 8
    flag_offset = extra_slots * 8
    first, last = conversion_stack_moves(frame, STACK_REG)
    capture = lower_flag_capture(STACK_REG, flag_offset + exit_block - 1, condition)
    output = [first, capture]
    if not eligible_arm:
        return "lower", tuple(output)
    predicate = BranchPredicate("not", terms=(BranchPredicate("jcc", 0),))
    _, formula = lower_flag_computation(predicate, STACK_REG, flag_offset, 0, 0, {0: flag_offset + 1}, {})
    output.extend(formula)
    if variant == "byte":
        return "lower", tuple(output)
    if variant == "raw":
        output.append(body[0])
    if variant == "load":
        computation, copied = sanitize_memory_address(body[0], 1, 51)
        _, address_code = lower_predicated_address(computation, frame, STACK_REG, probe.widths, 1)
        output.extend((*address_code, copied))
    if variant == "restore":
        output.extend((lower_unconditional_spill(121, False, 0, STACK_REG), body[0], lower_flag_reload(STACK_REG, flag_offset)))
    if variant in ("move", "restore"):
        destination, source = (value for _, value in body[-1].operands[:2])
        output.append(lower_predicated_register_move(source, destination, probe.widths, False))
    if variant == "restore":
        output.append(conditional_move_instruction(lower_unconditional_spill(121, True, 0, STACK_REG), 5))
    output.append(last)
    return "applied", tuple(output)


def compare(image):
    probe = IntegratedConversionProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, stage_rejections=0, completed_staging=0, lowering_rejections=0, successful_cfg_rewrites=0,
                  attempts_with_direct_jcc_root=0, compared_emitted_instructions=0, predicated_load_regions=0,
                  restored_register_regions=0, live_flag_rejections=0)
    rax, rcx, rdx, r8, r10 = ((REGISTER, i) for i in (51, 54, 56, 119, 121))
    nop = Instruction("NOOP", 0, 0x100, ())
    mov = Instruction("MOV64rr", 0x10, 0x211, (rax, rcx))
    add = Instruction("ADD64rr", 0, 0x205, (r10, r10, r8))
    load = Instruction("MOV64rm", 0x80, 0x211, (rdx, (REGISTER, STACK_REG), (IMMEDIATE, 1), (REGISTER, 0),
                                               (IMMEDIATE, 32), (REGISTER, 0)))
    byte = Instruction("MOV8rr", 0, 0x208, ((REGISTER, probe.names.index("CL")), (REGISTER, probe.names.index("AL"))))
    variants = {"raw": (nop,), "move": (mov,), "load": (load,), "restore": (add, mov), "byte": (byte,)}
    for shape, (variant, body), condition, count, flag_live in product(
        ("first", "second", "diamond"), variants.items(), (0, 4, 5, 15), (100_000, 345_678), (False, True),
    ):
        end = 3 if shape == "diamond" else 2
        arms = (end, 1) if shape == "second" else (1, 2)
        graph = {0: arms, 1: (end,), 2: (end,) if shape == "diamond" else ()}
        if shape == "diamond":
            graph[3] = ()
        terminal = Instruction("JCC_1", 9, 0x111, ((SYMBOL, 0), (IMMEDIATE, condition)))
        blocks = {label: (nop, terminal) if label == 0 else body if label == 1 else (nop,) for label in graph}
        exit_live = frozenset((r10[1],)) if variant == "restore" else frozenset()
        probe.prepare_conversion(graph, blocks, condition, exit_live, count, flag_live)
        head, original_body = probe.code(0), probe.code(1)
        edges = probe.successors(0)
        stage, output = probe.convert_and_install(graph)
        expected = expected_output(probe, variant, original_body, condition, shape == "second", flag_live, end)
        assert (stage, output) == expected, (shape, variant, condition, count, flag_live, stage, output, expected)
        totals["regions"] += 1
        totals["compared_emitted_instructions"] += len(output)
        if stage == "stage":
            assert probe.stage_calls == [CONVERSION_STAGES[0]] and flag_live
            totals["stage_rejections"] += 1
            totals["live_flag_rejections"] += 1
        else:
            assert tuple(probe.stage_calls) == CONVERSION_STAGES
            totals["completed_staging"] += 1
            assert probe.flags_lowered == [(1, 2 if shape == "second" else 0)]
            totals["attempts_with_direct_jcc_root"] += shape != "second"
        installed_code, installed_edges = probe.code(0), probe.successors(0)
        if stage == "applied":
            rewrite = rewrite_region_head(head, output, len(head) - 1, count)
            assert installed_code == rewrite.instructions and installed_edges == ((end,), (rewrite.count, rewrite.misses))
            totals["successful_cfg_rewrites"] += 1
            totals["predicated_load_regions"] += variant == "load"
            totals["restored_register_regions"] += variant == "restore"
        else:
            assert installed_code == head and installed_edges == edges
            totals["lowering_rejections"] += stage == "lower"
        state = (stage, output, probe.stage_calls, probe.flags_lowered, installed_code, installed_edges)
        digest.update(json.dumps(state).encode())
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
    _, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    result = dict(sha256=digest, ranges=ranges, stages=CONVERSION_STAGES,
                  synthetic_inputs=["conditional CFG, postdominators, and branch profiles", "cached liveness, dominance, and allocator"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
