"""Trace register 400 and the writable image data read by Intel's unmodified generated helper."""

import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_branch_cleanup import TERMINAL_TRAP
from .audit_intel_split_function_order import COOKIE, ISA_FEATURES
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN, RELINK
from .audit_intel_vectorizer_default_pipeline import DefaultPipelineProbe
from .audit_intel_vectorizer_deferred_joins import FIRST_SWEEP_END, SETTLED, SWEEP
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_vectorizer_instruction_lift import SERIAL
from .audit_intel_vectorizer_symbolic_counts import OPTIONS
from .audit_intel_x86_shortening import map_ranges


TRAP_NAME, TRAP_STORE, TRAP_READ = 0x20BF78, 0x20BFB8, 0x30E30E
LIFT_RETURN, REFRESH, NEXT_BLOCK = 0x3445B5, 0x82A3BF, 0x82A3C4
CLEAR, COPY, SAME, LOCAL, WRITE_EXIT = 0x82D7D2, 0x82DC76, 0x82DE04, 0x82DE42, 0x82DF91
BLOCK_NAMES = ("entry", "header", "latch", "exit")
COUNT_OPTIONS = ("scalar-evolution-max-arith-depth", "scalar-evolution-max-scev-compare-depth",
                 "scev-range-iter-threshold", "scalar-evolution-huge-expr-threshold")
RANGES = {
    **{name: (OPTIONS[name][0], OPTIONS[name][1] + 10) for name in COUNT_OPTIONS},
    "register_terminal_trap_and_write_one": (TRAP_NAME, TRAP_STORE + 7),
    "read_terminal_trap": (TRAP_READ, 0x30E32D),
    "lift_generated_helper": (0x3445A9, LIFT_RETURN),
    "refresh_block_and_advance": (0x82A3A5, 0x82A3CB),
    "clear_incoming_virtual_register": (0x82D7C8, 0x82D7DE),
    "copy_predecessor_virtual_register": (0x82DC73, 0x82DC8F),
    "compare_old_and_new_virtual_definition": (0x82DDFC, 0x82DE48),
    "set_outgoing_virtual_definition_and_mark_block": (0x82DF89, 0x82DFBA),
    "submit_helper_to_count_analysis": (NESTED_LOWER, NESTED_RETURN),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[TRAP_NAME], 1)) == b"terminal-trap"
    assert rip_target(instructions[TRAP_STORE], 0) == rip_target(instructions[TRAP_READ], 0) == TERMINAL_TRAP
    assert instructions[TRAP_STORE].operands[1].imm == 1
    for name in COUNT_OPTIONS:
        name_pc, store_pc, storage, default = OPTIONS[name]
        assert image.get_string_at_rva(rip_target(instructions[name_pc], 1)) == name.encode()
        assert rip_target(instructions[store_pc], 0) == storage and instructions[store_pc].operands[1].imm == default
    for pc, mnemonic, operands in ((REFRESH, "call", "0x82d060"), (CLEAR, "mov", "qword ptr [rcx + 0x28], r9"),
                                   (COPY, "mov", "qword ptr [rcx + 0x28], rsi"), (SAME, "je", "0x82dfba"),
                                   (LOCAL, "jae", "0x82dfba"), (WRITE_EXIT, "mov", "qword ptr [rcx + 0x28], r14")):
        assert (instructions[pc].mnemonic, instructions[pc].op_str) == (mnemonic, operands)
    return ranges


class HelperPropagationProbe(DefaultPipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        self.phase = None
        self.sections = {}
        for section in image.sections:
            if section.IMAGE_SCN_MEM_WRITE:
                name = section.Name.rstrip(b"\0").decode()
                start = section.VirtualAddress
                end = start + max(section.Misc_VirtualSize, section.SizeOfRawData)
                self.sections[name] = (start, end)
                self.machine.hook_add(UC_HOOK_MEM_READ, self.record_global, name, begin=start, end=end - 1)
        assert set(self.sections) == {".data", ".detourd", ".fptable", ".tls"}
        map_ranges(self.machine, image, ((TRAP_STORE, TRAP_STORE + 7),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_protect(TERMINAL_TRAP & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        for site in (FIRST_SWEEP_END, SWEEP, REFRESH, NEXT_BLOCK, SETTLED, LIFT_RETURN, NESTED_LOWER, RELINK):
            self.machine.hook_add(UC_HOOK_CODE, self.record_stage, begin=site, end=site)
        for site in (CLEAR, COPY, SAME, LOCAL, WRITE_EXIT):
            self.machine.hook_add(UC_HOOK_CODE, self.record_decision, begin=site, end=site)

    def record_global(self, machine, access, address, size, value, section):
        if self.phase:
            value = int.from_bytes(machine.mem_read(address, size), "little")
            self.reads[self.phase][section, address, size, value] += 1

    def record_lift(self, machine, address, size, user_data):
        super().record_lift(machine, address, size, user_data)
        if machine.reg_read(x86.UC_X86_REG_R8) == self.clone:
            assert self.get(machine.reg_read(x86.UC_X86_REG_RSP), "Q") == (LIFT_RETURN,)
            self.phase = "lift"
            self.frame = machine.reg_read(x86.UC_X86_REG_RCX)

    def snapshot(self, label):
        header, latch = self.abstract[1:3]
        cells = []
        for block in (header, latch):
            for offset in (0x58, 0x68):
                head, count = self.get(block + offset, "2Q")
                registers = self.read_tree(head)
                assert len(registers) == count
                cells.append(registers.get(400, 0))
        self.states.append((label, *cells, self.get(self.add_slot, "Q")[0]))

    def record_stage(self, machine, address, size, user_data):
        if address == NESTED_LOWER and self.nested:
            assert self.phase is None
            self.phase = "count"
        if self.phase != "lift":
            return
        if address == FIRST_SWEEP_END:
            self.blocks = self.pointer_vector(self.clone + 0x3E0)
            mapping = self.read_tree(self.get(self.frame, "Q")[0])
            self.abstract = tuple(mapping[block] for block in self.blocks)
            assert tuple(self.get(block + 8, "I")[0] for block in self.abstract) == (0, 1, 2, 3)
            self.increment = self.read_vector(self.abstract[2] + 0x10)[0]
            self.add_slot = self.operand_slots(self.increment)[0]
            self.initial = self.get(self.add_slot, "Q")[0]
            self.pending = self.get(self.frame + 0x28, "Q")[0]
            self.snapshot("after initial lift")
        elif address == SWEEP:
            self.pending_masks.append(self.get(self.pending, "Q")[0])
        elif address == REFRESH:
            self.active_block = self.blocks.index(machine.reg_read(x86.UC_X86_REG_RDX))
        elif address == NEXT_BLOCK:
            if self.active_block in (1, 2):
                self.snapshot(f"sweep {len(self.pending_masks)} after {BLOCK_NAMES[self.active_block]}")
            self.active_block = None
        elif address == RELINK and machine.reg_read(x86.UC_X86_REG_R9D) == 400:
            self.relinks.append((len(self.pending_masks), self.abstract.index(machine.reg_read(x86.UC_X86_REG_RCX)),
                                 machine.reg_read(x86.UC_X86_REG_RDX), machine.reg_read(x86.UC_X86_REG_R8)))
        elif address == SETTLED:
            assert self.get(self.pending, "Q") == (0,)
            self.snapshot("after deferred lift")
        elif address == LIFT_RETURN:
            self.snapshot("at generated helper lift return")
            self.phase = None

    def record_decision(self, machine, pc, size, user_data):
        if self.phase != "lift" or self.active_block != 2:
            return
        if self.get(machine.reg_read(x86.UC_X86_REG_RBP) - 0x49, "I") != (400,):
            return
        node = machine.reg_read(x86.UC_X86_REG_RCX)
        value = self.get(node + 0x28, "Q")[0]
        if pc in (CLEAR, COPY):
            assert self.get(node + 0x20, "I") == (400,)
            register = x86.UC_X86_REG_R9 if pc == CLEAR else x86.UC_X86_REG_RSI
            self.stores.append((len(self.pending_masks), pc, value, machine.reg_read(register)))
        elif pc == SAME:
            prior = machine.reg_read(x86.UC_X86_REG_RAX)
            assert bool(machine.reg_read(x86.UC_X86_REG_EFLAGS) & 0x40) == (prior == value)
            self.comparisons.append((prior, value))
        elif pc == LOCAL:
            assert machine.reg_read(x86.UC_X86_REG_RDX) == self.get(node + 0x20, "Q")[0] == 400
            assert machine.reg_read(x86.UC_X86_REG_EFLAGS) & 0x40
            self.local_matches.append(len(self.pending_masks))
        else:
            raise AssertionError("Unexpected outgoing overwrite for register 400 in the latch")

    def global_reads(self, enabled):
        names = {COOKIE: "stack cookie", SERIAL: "lifted instruction serial", ISA_FEATURES: "ISA feature mask",
                 TERMINAL_TRAP: "terminal-trap"}
        values = {TERMINAL_TRAP: enabled, ISA_FEATURES: 2}
        for name in COUNT_OPTIONS:
            _, _, storage, default = OPTIONS[name]
            names[storage], values[storage] = name, default
        result = {}
        for phase, expected in (("lift", {COOKIE, SERIAL, TERMINAL_TRAP}), ("count", set(names) - {SERIAL})):
            rows = self.reads[phase]
            assert {section for section, *_ in rows} == {".data"} and {key[1] for key in rows} == expected
            items = []
            for address in sorted(expected):
                observed = [(size, value, n) for (_, rva, size, value), n in rows.items() if rva == address]
                width = 8 if address == COOKIE else 1 if address == TERMINAL_TRAP else 4
                assert all(size == width for size, _, _ in observed)
                item = dict(name=names[address], rva=address, width=width, reads=sum(n for _, _, n in observed))
                if address in values:
                    assert {value for _, value, _ in observed} == {values[address]}
                    item["value"] = values[address]
                if address == TERMINAL_TRAP:
                    assert item["reads"] == (3 if phase == "lift" else 1)
                items.append(item)
            result[phase] = items
        return result

    def check(self, taken_exit, load, enabled):
        self.active_block = self.phase = None
        self.states, self.stores, self.relinks = [], [], []
        self.comparisons, self.local_matches, self.pending_masks = [], [], []
        self.reads = defaultdict(Counter)
        self.put(TERMINAL_TRAP, "B", 0)
        if enabled:
            saved = self.machine.context_save()
            self.machine.emu_start(TRAP_STORE, TRAP_STORE + 7, count=1)
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == TRAP_STORE + 7
            self.machine.context_restore(saved)
        assert self.get(TERMINAL_TRAP, "B") == (enabled,)
        admission = self.original(taken_exit, load)
        assert self.phase == "count" and self.frame == self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        self.phase = None
        old, step, phi = self.initial, self.increment, self.counter_phi
        assert tuple(self.get(s, "Q")[0] for s in self.operand_slots(phi)) == (old, step)
        assert self.add_slot in self.uses(old) and not self.uses(phi)
        assert self.pending_masks == [2, 10, 2] and self.relinks == [(2, 1, 0, phi)]
        assert self.comparisons == [(0, old), (old, phi), (phi, phi)] and self.local_matches == [1, 2]
        assert self.stores == [(i, pc, a, b) for i, (prev, new) in enumerate(self.comparisons, 1)
                               for pc, a, b in ((CLEAR, prev, 0), (COPY, 0, new))]
        initial, first, header, settled = ((0, old, 0, step, old), (0, old, old, step, old),
                                           (phi, phi, old, step, old), (phi, phi, phi, step, old))
        assert [row[1:] for row in self.states] == [initial, first, header, settled, settled, settled, settled, settled]
        names = {0: None, old: "entry XOR", step: "latch ADD", phi: "header phi"}
        states = [dict(stage=label, header_in=names[hi], header_out=names[ho], latch_in=names[li],
                       latch_out=names[lo], add_input=names[operand]) for label, hi, ho, li, lo, operand in self.states]
        trace = dict(pending_masks_at_sweep_entry=self.pending_masks, final_pending_mask=0, states=states,
                     incoming_writes=[dict(sweep=i, rva=pc, before=names[a], after=names[b]) for i, pc, a, b in self.stores],
                     local_key_matches=self.local_matches, operand_relinks=[dict(sweep=2, block="header", old=None, new=names[phi])])
        return trace, dict(caller_taken_exit=taken_exit, helper_opcode=load, terminal_trap=enabled,
                           global_reads=self.global_reads(enabled), admission=admission)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(args.dll, image)
    probe, trace, cases = HelperPropagationProbe(image), None, []
    for taken_exit, load, enabled in product((False, True), LOADS, (0, 1)):
        observed, case = probe.check(taken_exit, load, enabled)
        assert trace is None or trace == observed
        trace = observed
        cases.append(case)
    result = dict(sha256=digest, ranges=ranges, writable_image_sections=probe.sections,
                  native_helper_lifts=len(cases), unmodified_nested_returns=len(cases), register_400=trace, cases=cases)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
