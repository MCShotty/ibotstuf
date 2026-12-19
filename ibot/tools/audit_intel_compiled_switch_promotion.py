"""Run Intel's module promotion pass on a compiled arithmetic switch and execute its output."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ibot.reference.callsite_selection import CallSite, select_hot_callsites
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.decoded_jump_promotion import JumpTableTarget
from ibot.reference.promotion import (
    ProfiledEdge, TargetProfile, block_admits_promotion, fix_jump_table_promotion_layout, frequency_prefix,
    jump_table_options_allow_promotion, select_jump_table_register, trial_target_count,
)
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_compiled_absolute_switch import CompiledAbsoluteSwitch, WALK_SP, build
from .audit_intel_compiled_switch_output import bound_cases
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_dispatched_call_promotion import INDEX_TAG, MODE_TAG
from .audit_intel_guarded_block_layout import NativeGuardedLayout
from .audit_intel_icp_aggressive_index import AGGRESSIVE, NAME_IDS
from .audit_intel_icp_call_cfg import ADD_SUCCESSOR
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_jump_annotations import TAGS
from .audit_intel_icp_jump_registers import (
    EFLAGS, MEMORY_OPTION, PROCEED, REG_CLASS_TABLE, TARGET_OPTION, observe as observe_jump_options, register_candidates,
)
from .audit_intel_module_callsite_selection import CALL_REGISTER, DO_TAG
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_switch_layout import SourceExecution, attach, decode_switch
from .audit_intel_profiled_switch_output import copy_table_for_layout
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_package_profile_records import RecordAttachmentProbe


# The last count goes to the range check's default case without visiting the jump table.
WORKLOADS = {
    "below_block_minimum": (64, 7, 7, 7, 7, 1, 4, 2, 11),
    "one_hot_case": (65, 7, 7, 7, 7, 1, 4, 2, 11),
    "three_hot_cases": (50, 30, 12, 2, 2, 1, 1, 2, 0),
    "rotated_hot_cases": (2, 1, 2, 12, 1, 50, 2, 30, 7),
    "even_traffic": (13, 13, 13, 13, 12, 12, 12, 12, 7),
}
LIVE_INDEX, FREQUENCY, PREFIX_END, SELECTED = 0x35A9F6, 0x353A96, 0x353EA3, 0x35B0A8
GATES = {0x35BA7A: "target_option_off", 0x35BC5F: "memory_option_off", 0x35BCE7: "create_memory_slots"}


def prime(row):
    return row.operands[:prime_operand_count(row.operands)]


class CompiledSwitchPromotion(NativeGuardedLayout):
    mc_context_size = 0x820
    pointer_vector = NativeGuardedLayout.vector

    def __init__(self, image):
        names = (b"JTIndexReg", b"JumpTableAddress", *NAME_IDS)
        section = image.get_section_by_rva(0x1EE9390)
        strings = section.get_data()
        self.named_tags = {name: 0x80 + i for i, name in enumerate(names)}
        self.annotation_names = (*self.annotation_names, *(
            (section.VirtualAddress + strings.index(name + bytes(1)), name, tag)
            for name, tag in self.named_tags.items()
        ))
        super().__init__(image)
        _, self.candidates = register_candidates(image)
        for rva in (LIVE_INDEX, PROCEED, FREQUENCY, PREFIX_END, SELECTED, *GATES):
            self.vm.hook_add(UC_HOOK_CODE, self.observe_switch, begin=self.base + rva, end=self.base + rva)

    def graph_program(self, groups, forms, offsets, *, permuted=False):
        # Reuse the module arena and instruction metadata. The first function owns the switch.
        site = (CALL_REGISTER, 1, None)
        owners = ((site,) * len(self.switch.heads), (site,), (site,), (site,), (site,))
        count = sum(map(len, owners))
        super().graph_program(owners, ("rax",) * count, (None,) * count)

    def symbol_operand(self, label):
        expression = self.reserve(0x20)
        self.put(expression, "B7x2Q", 2, 0, label)
        return SYMBOL, expression

    def source_operands(self, detector, address, switch, row):
        name, _, _, operands = detector.instruction(address)
        assert name == row.opcode
        end = operands.index((MARKER, 0))
        assert end == len(row.operands)
        result = []
        for i, (operand, original) in enumerate(zip(operands[:end], row.operands, strict=True)):
            if operand[0] == SYMBOL:
                assert (name, i) in (("JMP64m", 3), ("LEA64r", 4))
                result.append(self.symbol_operand(self.table_symbol))
            else:
                assert operand == original
                result.append(operand)
        result.append(operands[end])
        for kind, value in operands[end + 1:]:
            assert kind == IMMEDIATE
            tag, payload = value >> 56, value & ((1 << 56) - 1)
            if tag == 3:
                assert payload == switch.base + switch.table
            else:
                annotation_name, = (n for n in self.named_tags if TAGS[n] == tag)
                owner = self.reserve(16)
                # The decoder's compiler image is mapped at zero. Rebase its typed annotation vtable.
                table, contents = detector.get(payload, "2Q")
                self.put(owner, "2Q", self.base + table, contents)
                value = self.named_tags[annotation_name] << 56 | owner
            result.append((kind, value))
        return tuple(result)

    def prepare(self, switch, detector, visits, profile, *, bound=None):
        self.switch = switch
        self.fixture("balanced", False)
        self.caller = self.owners[0]
        for other in self.owners[1:]:
            self.put(other + 0xF8, "B", 0)
        self.put(self.caller + 0x60, "2Q", switch.base + switch.entry, len(switch.body))
        self.put(self.caller + 0x1A8, "Q", visits[0])
        self.put(self.caller + 0x1C0, "B", 1)
        ends = self.reserve(16)
        self.put(ends, "2Q", self.reserve(0x40), self.reserve(0x40))
        self.put(self.caller + 0x440, "Q2I", ends, 2, 2)
        # COFF symbol internment for the optional function-data slots.
        pool = self.reserve(0x4000)
        self.put(self.mc, "I", 3)
        self.put(self.mc + 0x5C0, "Q4IQ", 0, 0, 0, 0, 0x18, pool)
        self.put(self.mc + 0x7BB, "B", 1)
        self.put(pool + 8, "2Q", pool + 0x80, pool + 0x4000)
        register_info, = self.get(self.context + 0x3F0, "Q")
        self.put(register_info + 0x18, "Q", self.base + REG_CLASS_TABLE)
        self.put(self.base + AGGRESSIVE, "B", 1)

        self.table_symbol = self.reserve(0x40)
        if bound is None:
            labels, offsets = bound_cases(detector, switch.base + switch.table, switch.jump, switch.case_offsets)
            marked = {switch.jump: (detector, WALK_SP + 0x40)}
        else:
            labels, offsets, marked = bound["labels"], bound["case_offsets"], bound["marked"]
        blocks, self.table = copy_table_for_layout(self, detector, switch, labels, offsets)
        self.labels = {h: self.get(b + 0x70, "Q")[0] for h, b in blocks.items()}
        self.case_labels = tuple(self.labels[h] for h in switch.case_offsets)
        for i, (head, block) in enumerate(blocks.items()):
            rows = switch.blocks[head]
            storage = self.reserve(len(rows) * 32)
            self.put(block, "3Q", storage, storage + 32 * len(rows), storage + 32 * len(rows))
            end = switch.heads[i + 1] if i + 1 < len(switch.heads) else len(switch.body)
            self.put(block + 0x80, "2I", head, end)
            self.put(block + 0x98, "Q", visits[head])
            for member in (0x18, 0x28, 0x38):
                self.put(block + member, "Q2I", block + member + 16, 0, 0)
            for index, row in enumerate(rows):
                operands = row.operands
                offset = row.location - (switch.base + switch.entry)
                if row.opcode == "JCC_1":
                    operands = (self.symbol_operand(self.labels[switch.default]), operands[1])
                elif offset in marked:
                    operands = self.source_operands(*marked[offset], switch, row)
                self.write_row(storage + 32 * index, Instruction(row.opcode, 0, row.location, operands))
        self.call(ADD_SUCCESSOR, blocks[0], blocks[switch.default], profile.get((switch.guard, switch.default), 0), 0)
        self.call(ADD_SUCCESSOR, blocks[0], blocks[switch.dispatch], visits[switch.dispatch], 0)
        for head in sorted(set(switch.case_offsets)):
            self.call(ADD_SUCCESSOR, blocks[switch.dispatch], blocks[head], profile.get((switch.jump, head), 0), 0)
        self.ranks, self.prefixes, self.decisions, self.gates = [], [], [], []
        self.mode_changes = []
        self.live_register_count = None
        self.register_choice = None

    def observe_switch(self, vm, address, size, data):
        pc = address - self.base
        frame = vm.reg_read(reg.UC_X86_REG_RBP)
        if pc == LIVE_INDEX:
            stack = vm.reg_read(reg.UC_X86_REG_RSP)
            index, = self.get(stack + 0x60, "H")
            state, = self.get(frame + 0xD8, "Q")
            missing, = self.get(frame + 0xE8, "B")
            assert state and not (missing & 1), (state, missing)
            bits, = self.get(state, "Q")
            live = {r for r in (EFLAGS, *self.candidates) if self.get(bits + 8 * (r // 64), "Q")[0] & (1 << (r % 64))}
            instruction, = self.get(stack + 0x70, "Q")
            source = self.read_row(instruction)
            used = {v for kind, v in prime(source) if kind == REGISTER and v}
            prior_mode = bool(annotation_value(source, MODE_TAG))
            self.register_choice = select_jump_table_register(index, used, live, self.candidates, by_target=prior_mode)
            assert self.live_register_count is None and EFLAGS not in live
            self.live_register_count = len(live)
        elif pc in (PROCEED, SELECTED):
            stack = vm.reg_read(reg.UC_X86_REG_RSP)
            instruction, = self.get(stack + 0x70, "Q")
            row = self.read_row(instruction)
            assert row.opcode in ("JMP64m", "JMP64r") and annotation_value(row, INDEX_TAG) == self.register_choice[0]
            self.mode_changes.append(annotation_value(row, MODE_TAG))
            if pc == PROCEED:
                assert bool(self.mode_changes[-1]) == self.register_choice[1]
            if pc == SELECTED:
                self.decisions.append(vm.reg_read(reg.UC_X86_REG_RAX))
        elif pc == FREQUENCY:
            vector, = self.get(frame + 0xE0, "Q")
            start, end = self.get(vector, "2Q")
            ranked = []
            for row in range(start, end, 0x48):
                label, = self.get(row + 0x10, "Q")
                misses, hits, first, last = self.get(row + 0x20, "4Q")
                assert last > first and (last - first) % 8 == 0
                indices = self.get(first, f"{(last - first) // 8}Q")
                assert sorted(indices) == [i for i, case_label in enumerate(self.case_labels) if case_label == label]
                ranked.append(JumpTableTarget(label, indices, hits, misses))
            self.ranks.append(ranked)
        elif pc == PREFIX_END:
            self.prefixes.append(self.get(frame - 0x50, "Q")[0])
        else:
            self.gates.append(GATES[pc])

    def slots(self):
        start, end = self.get(self.caller + 0x10, "2Q")
        result = {}
        for address in range(start, end, 48):
            kind, label, first, last, capacity, slot = self.get(address, "B7x5Q")
            assert (kind, first, last, capacity) == (1, 0, 0, 0) and slot not in result
            result[slot] = label
        return result


def verify_decision(probe, before, after, counts, by_target, by_memory):
    dispatch = probe.labels[probe.switch.dispatch]
    old = {b.label: b for b in before.blocks}
    new = {b.label: b for b in after.blocks}
    site = CallSite(probe.caller, old[dispatch].code[-1].location)
    total = sum(counts)
    hot = select_hot_callsites({probe.caller}, {site: total})
    assert probe.weights == (total,) and probe.budget == hot.budget and site in hot.marked
    assert probe.live_register_count == len(probe.candidates)
    assert len(probe.decisions) == 1
    if block_admits_promotion(total):
        native, repeated = probe.ranks
        assert native == repeated and all(len(t.indices) == 1 and not t.misses for t in native)
        ranking = [(t.indices[0], t.count) for t in native]
        assert dict(ranking) == dict(enumerate(counts))
        profiles = tuple(TargetProfile(hits, 0, 1) for _, hits in ranking)
        assert [p.count for p in profiles] == sorted(counts, reverse=True)
        length = frequency_prefix(profiles, total, trial_target_count(len(ranking)), 5, 30).length
        assert probe.prefixes == [length, length]
        targets = [case for case, _ in ranking[:length]]
    else:
        assert not probe.ranks and not probe.prefixes
        targets = []
    assert probe.decisions == [len(targets)]
    applied = bool(targets) and jump_table_options_allow_promotion(
        by_target=bool(probe.mode_changes[-1]), scratch_register=0, allow_by_target=by_target, allow_by_memory=by_memory)
    expected_gate = "target_option_off"
    if by_target:
        expected_gate = "create_memory_slots" if by_memory else "memory_option_off"
    assert probe.gates == ([expected_gate] if targets else [])
    generated = probe.rewrites.get(site.instruction, ())
    assert len(generated) == (len(targets) if applied else 0)
    fallback = generated[-1] if applied else dispatch
    jump = new[fallback].code[-1]
    assert jump.opcode == "JMP64m" and prime(jump) == prime(old[dispatch].code[-1])
    assert annotation_value(jump, DO_TAG) == 1
    assert probe.mode_changes == [0, int(block_admits_promotion(total))], (counts, targets, probe.mode_changes)
    assert annotation_value(jump, MODE_TAG) == probe.mode_changes[-1] and annotation_value(jump, INDEX_TAG) == 0
    start, end = probe.get(probe.table + 0x88, "2Q")
    assert end - start == 64 and probe.get(start, "8Q") == probe.case_labels
    for label in old:
        if label != dispatch or not applied:
            assert [(r.opcode, r.flags, r.location, prime(r)) for r in new[label].code] == [
                (r.opcode, r.flags, r.location, prime(r)) for r in old[label].code]
            assert new[label].count == old[label].count and new[label].successors == old[label].successors
    slots = probe.slots()
    assert list(slots.values()) == ([probe.case_labels[i] for i in targets] if applied else [])
    if applied:
        original_edges = tuple(ProfiledEdge(dispatch, e.target, e.samples, e.misses) for e in old[dispatch].successors)
        layout = fix_jump_table_promotion_layout(dispatch, total, profiles, tuple(probe.case_labels[i] for i, _ in ranking),
                                                 generated, original_edges)
        assert tuple(new[label].count for label in generated) == layout.block_counts
        actual = tuple(ProfiledEdge(label, edge.target, edge.samples, edge.misses)
                       for label in (dispatch, *generated) for edge in new[label].successors)
        assert actual == (*layout.guard_edges, *layout.fallback_edges)
    else:
        assert after.layout == before.layout and new.keys() == old.keys()
    return targets, slots, new[fallback].count


def encode_switch(probe, encoder, function, slots, *, code_va=None, table_va=None, external_symbols=None):
    switch = probe.switch
    if code_va is None:
        code_va = switch.base + switch.entry
    if table_va is None:
        table_va = switch.base + switch.table
    relative, = probe.get(probe.table + 0x80, "B")
    assert relative in (0, 1)
    blocks = {b.label: b for b in function.blocks}
    rows = []
    address = code_va
    placed = {}
    for label in function.layout:
        placed[label] = address
        for row in blocks[label].code:
            operands = []
            target = None
            for kind, value in prime(row):
                if kind == SYMBOL and value == probe.table_symbol and not relative:
                    operands.append((IMMEDIATE, table_va))
                elif kind == SYMBOL:
                    assert target is None
                    target = value
                    operands.append((SYMBOL, EXPRESSION))
                else:
                    operands.append((kind, value))
            opcode = probe.opcodes[row.opcode]
            encoder.set_instruction(opcode, operands)
            data, fixup = encoder.encode()
            assert (fixup is None) == (target is None)
            if row.opcode == "CMP64rm":
                assert target in slots and data == bytes.fromhex("483b0500000000") and fixup.kind == 131
            rows.append((opcode, operands, address, data, fixup, target))
            address += len(data)
    # Bind the native table entries and per-function data records at distinct fixed addresses.
    width = 4 if relative else 8
    slot_base = table_va + width * len(probe.case_labels)
    slot_addresses = {slot: slot_base + 8 * i for i, slot in enumerate(slots)}
    symbols = placed | slot_addresses | {probe.table_symbol: table_va}
    if external_symbols:
        assert symbols.keys().isdisjoint(external_symbols)
        symbols.update(external_symbols)
    code = bytearray()
    for opcode, operands, pc, data, fixup, target in rows:
        if fixup is not None:
            encoder.set_instruction(opcode, operands)
            assert encoder.encode() == (data, fixup)
            displacement = symbols[target] + fixup.addend
            if fixup.kind != 4:  # FK_Data_8 holds the absolute address for a MOV64ri guard.
                displacement -= pc + fixup.offset
            if fixup.kind == 6:
                assert -128 <= displacement <= 127
            data = encoder.apply_fixup(displacement)
        code.extend(data)
    if relative:
        table = b"".join(struct.pack("<i", placed[label] - table_va) for label in probe.case_labels)
    else:
        table = b"".join(struct.pack("<Q", placed[label]) for label in probe.case_labels)
    data = b"".join(struct.pack("<Q", placed[label]) for label in slots.values())
    return bytes(code), table + data, placed


def check_hardware(directory, entry, table_va, code, table, cases):
    driver = Path(__file__).with_name("fixtures") / "check_compiled_switch_returns.S"
    (directory / "code.bin").write_bytes(code)
    (directory / "table.bin").write_bytes(table)
    (directory / "cases.bin").write_bytes(b"".join(struct.pack("<IIQI4x", *row) for row in cases))
    subprocess.run(["as", "--64", "-o", "driver.o", driver], cwd=directory, check=True)
    subprocess.run(["ld", "-m", "elf_x86_64", "-Ttext=0x500000", f"--section-start=.switchcode={entry:#x}",
                    f"--section-start=.switchtable={table_va:#x}", "driver.o", "-o", "switch-check"],
                   cwd=directory, check=True)
    subprocess.run([directory / "switch-check"], cwd=directory, check=True)


def execute_switch(directory, probe, baseline, code, table, placed, selected):
    switch = probe.switch
    entry, table_va = switch.base + switch.entry, switch.base + switch.table
    stack, done = baseline.sp, baseline.done
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    for address, payload, permissions in ((entry, code, UC_PROT_READ | UC_PROT_EXEC), (table_va, table, UC_PROT_READ),
                                         (stack, struct.pack("<Q", done), UC_PROT_READ | UC_PROT_WRITE)):
        machine.mem_map(address & -4096, 4096, permissions)
        machine.mem_write(address, payload)

    def run(vm, index, value, initial_rax):
        for register, number in ((reg.UC_X86_REG_RSP, stack), (reg.UC_X86_REG_RCX, index),
                                 (reg.UC_X86_REG_RDX, value), (reg.UC_X86_REG_RAX, initial_rax)):
            vm.reg_write(register, number)
        vm.emu_start(entry, done, count=64)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == done
        return vm.reg_read(reg.UC_X86_REG_EAX)

    counts = Counter()
    source_cases, translated_cases = [], []
    example = None
    for value in (37, 0x88776655):
        # The source takes ECX and EDX. Record its actual eight arithmetic results and the default.
        answers = [run(baseline.vm, i, value, 0) for i in range(9)]
        assert len(set(answers)) == 9
        for index in (*range(9), 0xFFFFFFFF):
            expected_index = min(index, 8)
            for seed in (None, *range(8)):
                initial_rax = placed[probe.case_labels[seed]] if seed is not None else 0
                original = run(baseline.vm, index, value, initial_rax)
                result = run(machine, index, value, initial_rax)
                source_cases.append((index, value, initial_rax, original))
                translated_cases.append((index, value, initial_rax, result))
                assert original == answers[expected_index]
                arm = seed if expected_index < 8 and seed in selected else expected_index
                assert result == answers[arm]
                counts["comparisons"] += 1
                if original != result:
                    counts["different_returns"] += 1
                    if example is None:
                        example = dict(input_case=index, value=value, initial_rax_points_to_case=seed,
                                       source_return=original, translated_return=result)
        baseline.path.clear()
    original_table = bytes(baseline.vm.mem_read(table_va, 8 * len(probe.case_labels)))
    check_hardware(directory, entry, table_va, switch.body, original_table, source_cases)
    check_hardware(directory, entry, table_va, code, table, translated_cases)
    return dict(comparisons=counts["comparisons"], hardware_pairs=len(translated_cases),
                different_returns=counts["different_returns"], example=example)


def audit(path):
    assert sha256(path.read_bytes()).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(str(path), fast_load=True)
    defaults = observe_jump_options(path, image)["defaults"]
    module, detector = CompiledSwitchPromotion(image), CompiledAbsoluteSwitch(image)
    decoder, encoder, reader = DecodedJumpTables(image), EmissionProbe(image), RecordAttachmentProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    results = {}
    with TemporaryDirectory() as tmp:
        pe, source, facts = build(Path(tmp), 0x400000)
        switch = decode_switch(detector, decoder, encoder, module.opcodes, registers, pe, source, facts)
        source_machine = SourceExecution(switch, pe)
        for name, weights in WORKLOADS.items():
            visits, arcs = source_machine.measure(weights)
            profile = attach(reader, switch, arcs)
            options = []
            for by_target, by_memory in product((False, True), repeat=2):
                module.prepare(switch, detector, visits, profile)
                before = module.snapshot()[module.caller]
                module.put(module.base + TARGET_OPTION, "B", by_target)
                module.put(module.base + MEMORY_OPTION, "B", by_memory)
                module.promote(99, False, False)
                after = module.snapshot()[module.caller]
                targets, slots, residual = verify_decision(module, before, after, weights[:-1], by_target, by_memory)
                code, table, placed = encode_switch(module, encoder, after, slots)
                guarded = [module.case_labels.index(label) for label in slots.values()]
                execution = execute_switch(Path(tmp), module, source_machine, code, table, placed, guarded)
                assert execution["different_returns"] == 14 * len(guarded)
                options.append(dict(by_target=by_target, by_memory=by_memory, selected_cases=targets, guard_cases=guarded,
                                    frequency_prefixes=module.prefixes, by_target_before_after_selection=module.mode_changes,
                                    late_gate=module.gates, fallback_count=residual,
                                    code_size=len(code), code_sha256=sha256(code).hexdigest(), execution=execution))
            assert len({row["code_sha256"] for row in options[:3]}) == 1
            results[name] = dict(case_counts=list(weights[:-1]), default_count=weights[-1], module_weight=module.weights[0],
                                 module_budget=module.budget, live_register_candidates=module.live_register_count, options=options)
    return dict(dll_sha256=REFERENCE_SHA256, option_defaults=defaults, source_pe_sha256=facts["sha256"],
                source_blocks=len(switch.heads),
                source_instructions=sum(map(len, switch.blocks.values())), source_case_offsets=list(switch.case_offsets),
                comparisons=sum(o["execution"]["comparisons"] for r in results.values() for o in r["options"]),
                hardware_pairs=sum(o["execution"]["hardware_pairs"] for r in results.values() for o in r["options"]),
                workloads=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
