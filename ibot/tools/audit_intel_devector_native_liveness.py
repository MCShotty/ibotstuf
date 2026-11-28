"""Replay de-vectorization with Intel's own loop and register analyses."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.liveness import solve_liveness
from . import audit_intel_icp_jump_annotations as annotations
from . import audit_intel_icp_live_solver as solver
from . import audit_intel_icp_live_successors as successors
from . import audit_intel_icp_live_transfer as transfer
from . import audit_intel_liveness_refinement as refinement
from . import audit_intel_x86_register_aliases as aliases
from .audit_intel_devector_function import function_with_spills
from .audit_intel_devector_native_loops import DevectorNativeLoopProbe, PROFILES
from .audit_intel_devector_spills import READ_LIVE_IN, REFINE_LIVENESS, SOLVE_LIVENESS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_icp_jump_registry import JumpRegistryProbe
from .audit_intel_icp_jump_registers import REG_CLASS, REG_CLASS_TABLE
from .audit_intel_icp_jump_validation import STACK
from .audit_intel_icp_live_state import STATE_TAG
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, DESCRIPTORS, MC_INFO, VTABLE, map_ranges


ANALYSIS_DESTRUCTOR, LIVENESS_VTABLE = 0x823400, 0x1D9EDB0
AFTER_REFINE, AFTER_REWRITE_REFINE, AFTER_LOOKUP = 0x391966, 0x39206F, 0x393FC4
LIVENESS_NAME = (0x1F05F08, 0x1F05F19)
RANGES = {
    "get_or_initialize_liveness": (0x823440, 0x823527),
    "destroy_liveness_analysis": (ANALYSIS_DESTRUCTOR, 0x823434),
    "destroy_liveness_state": (0x115E0A0, 0x115E0AF),
    "release_masks_and_erase_tags": (0x8232B0, 0x8233BE),
    "destroy_block_state_list": (0x823160, 0x8231DE),
    "erase_instruction_annotation": (0x310FA0, 0x311036),
}
SUPPORT = (
    annotations.RANGES["add_annotation_operand"], annotations.RANGES["has_annotation"],
    (0x172C660, 0x172C727), (0x1706EA0, 0x1706F34),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {
        **RANGES, "refresh_after_spill_removal": (0x39204D, AFTER_REWRITE_REFINE),
    })
    for site, mnemonic, operands in (
        (0x823450, "jne", "0x823520"), (0x8234AC, "call", "0x8231e0"), (0x823517, "call", "0x35dab0"),
        (0x82335E, "call", "0x310fa0"), (0x82340F, "call", "0x115e0a0"),
        (0x392051, "call", "0x823440"), (0x392059, "call", "0x35dab0"), (0x39206A, "call", "0x369ae0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, native_dependencies=["loop-analysis.json", "icp-live-solver.json",
                "liveness-refinement.json", "x86-register-aliases.json"],
                fixtures=["decoded CFGs with raw profile words", "abstract analyses outside register liveness",
                          "annotation namespace and owner allocation", "runtime memory and assembler services"])


class DevectorNativeLivenessProbe(DevectorNativeLoopProbe):
    heap_base = 0x6F00000
    heap_size = 0x90000
    register_cache_heap = heap_base + 0x60000
    emulation_budget = 2_500_000
    invoke = JumpRegistryProbe.invoke
    check_mask = transfer.LiveTransferProbe.check_mask
    bits = refinement.LivenessRefinementProbe.bits
    model = refinement.LivenessRefinementProbe.model

    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), *solver.RANGES.values(), *successors.RANGES.values(), *transfer.RANGES.values(),
                *refinement.RANGES.values(), *aliases.RANGES.values(), *SUPPORT)
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        start, mask = refinement.class_mask(image)
        tables = ((table, table + 40) for table in successors.CALLBACKS)
        map_ranges(self.machine, image, (*aliases.DATA.values(), *tables, transfer.IMPLICIT_REGISTERS,
                                         (LIVENESS_VTABLE - 8, LIVENESS_VTABLE + 8), LIVENESS_NAME,
                                         (REG_CLASS, REG_CLASS + 0x20), (start, start + len(mask))),
                   UC_PROT_READ, reuse_pages=True)
        for table, (_, visit) in successors.CALLBACKS.items():
            self.put(table + 0x10, "Q", visit)
            self.put(table + 0x20, "Q", successors.CALLBACK_DELETE)
        for offset, body in (*transfer.METHODS.values(), (0x550, 0x3A1080), (0x5C0, successors.EH_TEST)):
            self.put(VTABLE + offset, "Q", body)
        self.put(ANALYSIS_VTABLE + 0x38, "Q", transfer.RANGES["descriptor_is_call"][0])
        self.put(REG_CLASS + 8, "Q", start)
        self.full_width = frozenset(i for i in range(len(mask) * 8) if mask[i // 8] & (1 << (i % 8)))
        base = image.OPTIONAL_HEADER.ImageBase
        assert struct.unpack("<Q", read_rva(image, LIVENESS_VTABLE, 8))[0] == base + ANALYSIS_DESTRUCTOR
        self.put(LIVENESS_VTABLE, "Q", ANALYSIS_DESTRUCTOR)
        self.machine.mem_map(transfer.ABI_OPTION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(transfer.ALL_ALIASES, 0xE000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(aliases.MRI, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(STACK, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        aliases.RegisterAliasProbe.build(self)
        self.subregisters = {i: registers - {i} for i, registers in self.def_aliases.items()}
        self.machine.mem_write(REGISTER_INFO, bytes(self.machine.mem_read(aliases.MRI, 0xE0)))
        self.put(REGISTER_INFO + 0x18, "Q", REG_CLASS_TABLE)
        self.put(BUILDER + 0x60, "Q", REGISTER_INFO)
        self.put(BUILDER + 0x1D8, "Q", REGISTER_INFO + 0x100)
        for address, callback in ((0x16D9A0, self.intern_liveness_name), (0x172950, self.annotation_allocator),
                                  (0x281FF0, self.allocate_owner), (solver.RECORD_OWNER, self.record_owner)):
            map_ranges(self.machine, image, ((address, address + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((AFTER_LOOKUP, self.record_lookup), (AFTER_REFINE, self.record_refined),
                                  (AFTER_REWRITE_REFINE, self.record_refined), (ANALYSIS_DESTRUCTOR, self.record_release)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def reserve(self, size):
        if self.heap_cursor < self.register_cache_heap:
            assert self.heap_cursor + size <= self.register_cache_heap - 16
        return super().reserve(size)

    def intern_liveness_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        assert (pointer, length) == (LIVENESS_NAME[0], 16)
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        self.interns += 1
        uc.reg_write(UC_X86_REG_RAX, STATE_TAG)

    def annotation_allocator(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == 0
        uc.reg_write(UC_X86_REG_RAX, annotations.ALLOCATOR)

    def allocate_owner(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == annotations.ALLOCATOR
        assert (uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (0x50, 8)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(0x50))

    def record_owner(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == annotations.ALLOCATOR + 0x68
        owner, = self.get(uc.reg_read(UC_X86_REG_R8), "Q")
        assert self.allocations[owner] == 0x50
        self.owners.append(owner)

    def prepare_loop_fixture(self, fixture, named_symbols):
        self.interns, self.lookup_masks, self.owners, self.refined = 0, [], [], {}
        self.checks, self.query_rows = [], []
        self.analysis = None
        blocks, loop, stream, log = super().prepare_loop_fixture(fixture, named_symbols)
        self.put(self.context + 0x3C8, "Q", MC_INFO)
        return blocks, loop, stream, log

    def prepare_liveness(self, frame):
        self.manager = frame + 0x50
        assert self.get(self.manager + 0x10, "3Q") == (self.context, self.function, 0)
        assert self.get(self.manager + 0x30, "Q") == (0,)

    def live_in(self, uc, address, size, data):
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        if caller == AFTER_LOOKUP:
            assert uc.reg_read(UC_X86_REG_RCX) == BUILDER and uc.reg_read(UC_X86_REG_R9) == STATE_TAG
            row = uc.reg_read(UC_X86_REG_R8)
            self.query_rows.append(row)
            self.queries.append(self.instruction(row)[2])

    def refresh(self, uc, address, size, data):
        analysis = uc.reg_read(UC_X86_REG_RCX)
        assert self.get(self.manager + 0x30, "Q") == (analysis,)
        assert self.get(analysis + 0x10, "2Q") == (self.context, self.function)
        self.analysis = analysis
        self.refreshes.append(address)

    def transfer_sets(self, opcode, operands):
        descriptor = DESCRIPTORS - 32 * self.opcodes[opcode]
        operand_count, = self.get(descriptor, "H")
        defs, = self.get(descriptor + 4, "B")
        implicit_uses, implicit_defs, delta = self.get(descriptor + 8, "BBH")
        table = descriptor + 32 * (operand_count + 1) + 2 * delta
        implicit = self.get(table, f"{implicit_uses + implicit_defs}H")
        killed = (*implicit[implicit_uses:], *(value for kind, value in operands[:defs] if kind == REGISTER))
        generated = (*implicit[:implicit_uses], *(value for kind, value in operands[defs:] if kind == REGISTER))
        return (set().union(*(self.def_aliases[register] for register in killed)),
                set().union(*(self.use_aliases[register] for register in generated)))

    def record_refined(self, uc, address, size, data):
        blocks = self.pointer_vector(self.function + 0x3E0)
        indices = {block: index for index, block in enumerate(blocks)}
        program, instruction_states = [], []
        for block in blocks:
            assert self.get(block + 0xC1, "B") == (1,)
            begin, end = self.get(block, "2Q")
            masks, states = [], []
            for row in range(begin, end, 32):
                opcode, _, location, operands = self.instruction(row)
                kind, annotation = operands[-1]
                assert kind == IMMEDIATE and annotation >> 56 == STATE_TAG
                marker = operands.index((MARKER, 0))
                masks.append(self.transfer_sets(opcode, operands[:marker]))
                owner = annotation & ((1 << 56) - 1)
                assert owner in self.owners
                states.append((row, location, self.bits(owner + 8)))
            instruction_states.append(states)
            program.append((masks, tuple(indices[target] for target in self.pointer_vector(block + 0x28))))
        exits, before = solve_liveness(program, solver.EXIT_REGISTERS)
        sentinel, count = self.get(self.analysis + 0x30, "2Q")
        assert count == len(blocks)
        node, = self.get(sentinel, "Q")
        for _ in blocks:
            target, = self.get(node + 0x10, "Q")
            expected = self.model(exits[indices[target]])
            assert self.bits(node + 0x18) == expected, (address, self.block_id(target))
            node, = self.get(node, "Q")
        assert node == sentinel
        for expected, states in zip(before, instruction_states, strict=True):
            for raw, (row, location, mask) in zip(expected, states, strict=True):
                refined = self.model(raw)
                assert mask == refined, (address, location, tuple(sorted(mask ^ refined)))
                if address == AFTER_REFINE:
                    self.refined[row] = mask
        self.checks.append((len(blocks), sum(map(len, instruction_states))))

    def record_lookup(self, uc, address, size, data):
        result, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x50, "Q")
        self.lookup_masks.append(self.bits(result))

    def record_release(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.analysis and uc.reg_read(UC_X86_REG_RDX) == 1
        self.released += 1

    def read_block_code(self, block):
        rows = super().read_block_code(block)
        return tuple(row._replace(operands=row.operands[:-1])
                     if row.operands and row.operands[-1] == (MARKER, 0) else row for row in rows)


def keep_reload_register_live(probe, fixture, width):
    source = probe.reg("EAX" if width == 32 else "RAX")
    store = Row(f"MOV{width}mr", 0x4224, (probe.reg("RSP"), (IMMEDIATE, 1), (REGISTER, 0),
                                        (IMMEDIATE, 72), (REGISTER, 0), source))
    rows = list(fixture.rows)
    scalar = rows[fixture.scalar]
    rows[fixture.scalar] = (*scalar[:4], store, *scalar[4:])
    return replace(fixture, rows=tuple(rows))


def compare(image):
    probe, control = DevectorNativeLivenessProbe(image), DevectorNativeLoopProbe(image)
    totals, witnesses = Counter(), []
    for (name, (profile, vector_count)), cold_taken, move, hoist, width, keep_live in product(
        PROFILES.items(), (False, True), (False, True), (False, True), (32, 64), (False, True),
    ):
        case = name, cold_taken, move, hoist, width, keep_live
        cut = name == "unobserved_vector_path"
        fixture = function_with_spills(probe, profile, vector_count, cold_taken, move, width)
        if keep_live:
            fixture = keep_reload_register_live(probe, fixture, width)
        actual = probe.run_function(fixture, {}, True, hoist, cold_taken)
        assert probe.lookup_masks == [probe.refined[row] for row in probe.query_rows]
        masks = dict(zip(probe.queries, probe.lookup_masks, strict=True))
        assert len(masks) == len(probe.queries)
        expected = control.run_function(fixture, masks, True, hoist, cold_taken)
        assert actual == expected, case
        assert (probe.cuts, probe.retired, probe.log) == (control.cuts, control.retired, control.log)
        assert (probe.candidates, probe.queries, probe.insertion) == (control.candidates, control.queries, control.insertion)
        assert probe.analysis_before == control.analysis_before and probe.analysis_after == control.analysis_after
        changed = cut and not keep_live
        assert any(probe.candidates) == changed, case
        expected_calls = []
        if cut:
            expected_calls = [SOLVE_LIVENESS] + [SOLVE_LIVENESS, REFINE_LIVENESS] * (1 + int(changed))
        assert probe.refreshes == expected_calls and probe.interns == probe.released == int(cut)
        assert len(probe.checks) == int(cut) + int(changed)
        assert probe.analysis not in probe.allocations
        for block in probe.pointer_vector(probe.function + 0x3E0):
            for row in probe.read_block_code(block):
                assert all(kind != IMMEDIATE or operand >> 56 != STATE_TAG for kind, operand in row.operands)
        totals.update(functions=1, cuts=cut, solver_calls=probe.refreshes.count(SOLVE_LIVENESS),
                      refinements=len(probe.checks), frees=probe.released, spill_rewrites=changed,
                      spill_skips=cut and not changed, native_masks_used=len(probe.lookup_masks),
                      annotation_owners=len(probe.owners),
                      block_masks_checked=sum(blocks for blocks, _ in probe.checks),
                      instruction_masks_checked=sum(insts for _, insts in probe.checks))
        if cut and cold_taken and not move and not hoist:
            witnesses.append(dict(width=width, reload_result_live=keep_live,
                                  candidates=[[probe.names[i] for i in registers] for registers in probe.candidates],
                                  live_register_count=[len(mask) for mask in probe.lookup_masks],
                                  diagnostics=probe.log.decode("ascii")))
    return dict(totals=dict(totals), witnesses=witnesses)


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
