"""Compare Intel's index promotion, layout and emitted code on compiled relative jump tables."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_RIP
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ibot.reference.callsite_selection import CallSite, select_hot_callsites
from ibot.reference.decoded_block_layout import DEFAULT_PRECISE_MAX_BLOCKS, place_profiled_blocks
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.decoded_jump_promotion import (
    pic_frequency_prefixes, rank_jump_table_targets, rewrite_jump_table_indices, rewrite_jump_table_target_slots,
)
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.promotion import block_admits_promotion, jump_table_options_allow_promotion
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_compiled_pic_output import bind_switch, build_pic, write_translation
from .audit_intel_compiled_switch_promotion import (
    CompiledSwitchPromotion, FREQUENCY, SELECTED, WORKLOADS, encode_switch, prime,
)
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_aggressive_index import AGGRESSIVE, observe as observe_aggressive_option
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_jump_registers import MEMORY_OPTION, TARGET_OPTION
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_module_callsite_selection import DO_TAG
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import FIXUP, observe as observe_sequence
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profiled_block_placement import REORDER
from .audit_intel_profiled_pic_output import decode_pic, hardware_returns
from .audit_intel_profiled_switch_layout import SourceExecution, attach
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION
from .audit_package_profile_records import RecordAttachmentProbe
from .intel_switch_cfg import NativeSwitchCFG


TRAFFIC = dict(WORKLOADS, two_hot_cases=(55, 25, 4, 4, 3, 3, 3, 3, 2))


class PicPromotion(CompiledSwitchPromotion):
    def __init__(self, image):
        super().__init__(image)
        # A qualifying non-singleton clears the index-mode flag. The retry writes the target annotation.
        for pc in (0x353E9C, 0x353FB0):
            self.vm.hook_add(UC_HOOK_CODE, self.observe_retry, begin=self.base + pc, end=self.base + pc)

    def prepare(self, *args, **kwargs):
        super().prepare(*args, **kwargs)
        self.frequency_modes, self.rejected_indices = [], []
        self.target_retries = 0

    def observe_retry(self, vm, address, size, data):
        if address == self.base + 0x353E9C:
            row = vm.reg_read(reg.UC_X86_REG_RCX)
            first, last = self.get(row, "2Q")
            self.rejected_indices.append(self.get(first, f"{(last - first) // 8}Q"))
        else:
            self.target_retries += 1

    def observe_switch(self, vm, address, size, data):
        super().observe_switch(vm, address, size, data)
        if address == self.base + FREQUENCY:
            mode = vm.reg_read(reg.UC_X86_REG_RBX) & 0xff
            assert mode in (0, 1) and (vm.reg_read(reg.UC_X86_REG_R14) & 0xff) == 1 - mode
            self.frequency_modes.append(mode)
        if address == self.base + SELECTED:
            self.selection_graph = self.snapshot()[self.caller]


def executable_graph(function):
    # Compiler analysis annotations can have different owners after the native pass clones a row.
    blocks = tuple(replace(block, code=tuple(row._replace(operands=prime(row)) for row in block.code))
                   for block in function.blocks)
    return replace(function, blocks=blocks)


def rebuild_guards(module, weights, aggressive, *, allow_target=False, allow_memory=False):
    function = module.selection_graph
    dispatch = module.labels[module.switch.dispatch]
    block = next(b for b in function.blocks if b.label == dispatch)
    jump = block.code[-1]
    index_owner = annotation_value(jump, module.named_tags[b"JTIndexReg"])
    index, = module.get(index_owner + 8, "H")
    assert index == 54 and annotation_value(jump, DO_TAG) == 1
    assert module.live_register_count == len(module.candidates) and module.register_choice == (0, False)
    total = sum(weights[:-1])
    site = CallSite(module.caller, jump.location)
    budget = select_hot_callsites({module.caller}, {site: total})
    assert module.weights == (total,) and module.budget == budget.budget and site in budget.marked

    eligible = block_admits_promotion(total)
    first, last = module.get(module.table + 0x88, "2Q")
    labels = module.get(first, f"{(last - first) // 8}Q")
    assert labels == module.case_labels and block.count == total
    edges = {e.target: (e.samples, e.misses) for e in reversed(block.successors)}
    ranked = rank_jump_table_targets(labels, edges)
    assert sum(len(t.indices) for t in ranked) == len(labels)
    assert all(t.count == sum(weights[i] for i in t.indices) and t.misses == 0 for t in ranked)
    attempts = pic_frequency_prefixes(ranked, total) if eligible else ()
    by_target = len(attempts) == 2
    assert module.frequency_modes == list(range(len(attempts))) and module.ranks == [ranked] * len(attempts)
    assert module.prefixes == [p.length for p in attempts] and module.target_retries == int(by_target)
    assert module.rejected_indices == ([ranked[attempts[0].length].indices] if by_target else [])
    candidate_count = attempts[-1].length if attempts else 0
    assert module.decisions == [candidate_count] and module.mode_changes == [0, int(by_target)]
    selected = candidate_count
    expected_gates = []
    if by_target:
        if not allow_target:
            expected_gates.append("target_option_off")
        elif not allow_memory:
            expected_gates.append("memory_option_off")
        else:
            expected_gates.append("create_memory_slots")
        if not jump_table_options_allow_promotion(by_target=True, scratch_register=module.register_choice[0],
                                                  allow_by_target=allow_target, allow_by_memory=allow_memory):
            selected = 0
    assert module.gates == expected_gates

    flag = annotation_value(jump, module.named_tags[b"AggressivePromotionByIndex"])
    assert (flag is not None) == (eligible and aggressive)
    if flag is not None:
        assert module.get(flag + 8, "B") == (1,)
    fetch = []
    for i, row in enumerate(block.code):
        if any(annotation_value(row, module.named_tags[name]) is not None
               for name in (b"PICJumpTableLEA", b"PICJumpTableRelatedInstr")):
            fetch.append(i)
    assert [block.code[i].opcode for i in fetch] == ["LEA64r", "MOVSX64rm32", "ADD64rr"]
    labels = module.rewrites.get(jump.location, ())
    assert len(labels) == selected
    slots = module.slots()
    if by_target:
        assert tuple(slots.values()) == tuple(t.label for t in ranked[:selected])
        expected = rewrite_jump_table_target_slots(function, dispatch, ranked, tuple(slots), labels)
    else:
        assert not slots
        expected = rewrite_jump_table_indices(function, dispatch, ranked, selected, labels, index_register=index,
                                              fetch_rows=fetch if aggressive else ())
    actual = module.snapshot()[module.caller]
    assert executable_graph(expected) == executable_graph(actual), ("promotion", weights, aggressive)
    fallback = labels[-1] if selected else dispatch
    fallback_block = next(b for b in actual.blocks if b.label == fallback)
    assert fallback_block.code[-1].opcode == "JMP64r"
    assert fallback_block.count == total - sum(t.count for t in ranked[:selected])
    return expected, [t.indices[0] for t in ranked[:selected]], fallback_block


def reorder_and_repair(module, encoder, expected, sites):
    def describe(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in prime(row))
        encoder.set_instruction(module.opcodes[row.opcode], operands)
        return InlineInstruction(len(encoder.encode()[0]))

    for site in (REORDER, FIXUP):
        spec = sites[site]
        module.pass_entry(spec["run_rva"], spec["vtable_rva"])
        expected = place_profiled_blocks(expected, describe) if site == REORDER else fix_guarded_branches(expected)
        actual = module.snapshot()[module.caller]
        assert executable_graph(expected) == executable_graph(actual), (spec["name"], expected.layout, actual.layout)
    assert module.solvers == ["precise" if len(expected.blocks) <= DEFAULT_PRECISE_MAX_BLOCKS else "ExtTSP"]
    return actual


def describe_layout(module, fixed, selected):
    switch = module.switch
    dispatch = module.labels[switch.dispatch]
    generated = module.rewrites.get(switch.base + switch.entry + switch.jump, ())
    names = {label: f"source+{offset:#x}" for offset, label in module.labels.items()}
    conditions = []
    blocks = {b.label: b for b in fixed.blocks}
    if generated:
        following = dict(zip(fixed.layout, (*fixed.layout[1:], None), strict=True))
        names[generated[-1]] = "indirect fallback"
        for ordinal, label in enumerate(generated[:-1], start=2):
            names[label] = f"guard {ordinal}"
        for case, label in zip(selected, (dispatch, *generated[:-1]), strict=True):
            branch, = (r for r in blocks[label].code if r.opcode.startswith("JCC_"))
            target, condition = prime(branch)
            assert condition[1] in (4, 5) and (target[1] == module.case_labels[case]) == (condition[1] == 4)
            falls_through = (condition[1] == 5 and blocks[label].code[-1] == branch
                             and following[label] == module.case_labels[case])
            conditions.append(dict(case=case, condition="equal" if condition[1] == 4 else "not equal",
                                   case_falls_through=falls_through))
    return [names[label] for label in fixed.layout], conditions


def place(module, encoder, function, bound):
    code, table, placed = encode_switch(module, encoder, function, {})
    entry = module.switch.base + module.switch.entry
    table_va = module.switch.base + module.switch.table
    case_offsets = tuple(placed[label] - entry for label in module.case_labels)
    assert table == struct.pack("<8i", *(entry + offset - table_va for offset in case_offsets))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(code, entry))
    assert sum(i.size for i in instructions) == len(code)
    lea, = (i for i in instructions if i.mnemonic == "lea" and i.operands[1].type == X86_OP_MEM
            and i.operands[1].mem.base == X86_REG_RIP)
    assert lea.address + lea.size + lea.operands[1].mem.disp == table_va
    jump, = (i for i in instructions if i.mnemonic == "jmp" and i.operands[0].type == X86_OP_REG)
    assert jump.reg_name(jump.operands[0].reg) == "rax"
    moved = dict(bound, code=code, lea=lea.address - entry, case_offsets=case_offsets,
                 fallback=placed[module.labels[module.switch.default]] - entry)
    return moved, jump.address - entry


def measure_image(emitted, result, moved, indirect, weights, selected, aggressive, load_base, case_actions, *, zero_slots=0):
    entry = load_base + result["added_rva"]
    table = entry + result["table_offset"]
    size = result["normal_relocated_bytes"]
    code = emitted.get_data(result["added_rva"], size)
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(entry, (len(code) + 4095) & -4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(entry, code)
    stack, done = 0x7400808, 0x7402000
    vm.mem_map(stack & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(stack, struct.pack("<Q", done))
    reads, jumps, targets, slot_reads = [], [], [], []
    vm.hook_add(UC_HOOK_MEM_READ, lambda vm, access, addr, size, value, unused: reads.append((addr, size)),
                begin=table, end=table + 31)
    vm.hook_add(UC_HOOK_CODE, lambda vm, pc, size, unused: jumps.append(pc), begin=entry + indirect, end=entry + indirect)
    if zero_slots:
        vm.hook_add(UC_HOOK_MEM_READ, lambda vm, access, addr, size, value, unused: slot_reads.append((addr, size)),
                    begin=table + 32, end=table + 32 + 8 * zero_slots - 1)
    for head in sorted({*moved["case_offsets"], moved["fallback"]}):
        vm.hook_add(UC_HOOK_CODE, lambda vm, pc, size, unused: targets.append(pc - entry),
                    begin=entry + head, end=entry + head)
    totals = Counter()
    for case, count in enumerate(weights):
        for i in range(count):
            index = case if case < 8 else (8, 9, 0xFFFFFFFF)[i % 3]
            value = (0x80000001 * (i + 1) + (case << 16)) & 0xFFFFFFFF
            answers = (value + 11, value * 7, value ^ 0x81, value >> 5,
                       value - 13, value | 0x410, value * value, ~value, 0)
            for register, number in ((reg.UC_X86_REG_RCX, index), (reg.UC_X86_REG_EDX, value),
                                     (reg.UC_X86_REG_RSP, stack)):
                vm.reg_write(register, number)
            reads.clear()
            jumps.clear()
            targets.clear()
            slot_reads.clear()
            vm.emu_start(entry, done, count=48)
            assert vm.reg_read(reg.UC_X86_REG_RIP) == done and vm.reg_read(reg.UC_X86_REG_RSP) == stack + 8
            action = case_actions[case] if case < len(case_actions) else None
            assert vm.reg_read(reg.UC_X86_REG_EAX) == (0 if action is None else answers[action] & 0xFFFFFFFF)
            assert targets == [moved["case_offsets"][case] if case < 8 else moved["fallback"]]
            reaches_jump = case < 8 and case not in selected
            needs_table = case < 8 and (reaches_jump or not aggressive)
            assert reads == ([(table + 4 * case, 4)] if needs_table else [])
            assert len(jumps) == int(reaches_jump)
            totals.update(calls=1, table_reads=len(reads), indirect_jumps=len(jumps))
            if zero_slots:
                assert slot_reads == ([(table + 32 + 8 * i, 8) for i in range(zero_slots)] if case < 8 else [])
                totals["target_slot_reads"] += len(slot_reads)
    return dict(totals)


def compare_builds(dll, sources, *, record_profiles):
    dispatch = observe_dispatch(dll)
    assert dispatch["sha256"] == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    default_aggressive = observe_aggressive_option(dll, image)["default_always_aggressive"]
    assert default_aggressive
    _, sites, _ = observe_sequence(dll, image, dispatch)
    intel, binder, module = DecodedJumpTables(image), DecodedJumpLabels(image), PicPromotion(image)
    cfg, reader = NativeSwitchCFG(intel.decoder), RecordAttachmentProbe(image)
    tables, normal, static, alignment = (make(image) for make in (
        NativePicTableLowerer, NormalTableHandoff, StaticEmissionProbe, BlockAlignmentProbe))
    variants, hardware, actions = [], [], []
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        compilers = ((32, True), (32, False), (64, True))
        for (source_text, case_actions, traffic), (bits, scheduled) in product(sources, compilers):
            pe, original, source, ranges = build_pic(directory, bits, scheduled, source_text=source_text)
            size = ranges["choose"]["end_rva"] - ranges["choose"]["start_rva"]
            bound = bind_switch(intel, binder, pe, source, size)
            switch = decode_pic(intel, pe, source, bound)
            successors, _ = cfg.build(switch, bound["taken_pairs"])
            assert successors == tuple(sorted(set(switch.case_offsets)))
            machine = SourceExecution(switch, pe, case_actions=case_actions)
            source_reads = []
            source_table_va = switch.base + switch.table
            machine.vm.hook_add(UC_HOOK_MEM_READ, lambda vm, access, addr, size, value, unused: source_reads.append((addr, size)),
                                begin=source_table_va, end=source_table_va + 31)
            results, outputs = {}, []
            for name, weights in traffic.items():
                source_reads.clear()
                visits, arcs = machine.measure(weights)
                assert Counter(source_reads) == Counter({(source_table_va + 4 * i, 4): n
                                                         for i, n in enumerate(weights[:-1]) if n})
                profile = attach(reader, switch, arcs)
                modes = []
                for aggressive in (True, False):
                    module.prepare(switch, binder, visits, profile, bound=bound)
                    module.put(module.base + AGGRESSIVE, "B", aggressive)
                    assert module.get(module.base + TARGET_OPTION, "B") == module.get(module.base + MEMORY_OPTION, "B") == (0,)
                    module.promote(99, False, False)
                    expected, selected, fallback = rebuild_guards(module, weights, aggressive)
                    fixed = reorder_and_repair(module, intel.encoder, expected, sites)
                    order, conditions = describe_layout(module, fixed, selected)
                    moved, jump = place(module, intel.encoder, fixed, bound)
                    emitted, written = write_translation(intel, tables, normal, static, alignment, pe, original, moved)
                    runs = [measure_image(emitted, written, moved, jump, weights, selected, aggressive, base, case_actions)
                            for base in (switch.base, 0x400000)]
                    assert runs[0] == runs[1]
                    section = emitted.get_data(written["added_rva"], written["normal_relocated_bytes"])
                    outputs.append(section)
                    modes.append(dict(aggressive_index=aggressive, selected_cases=selected, module_budget=module.budget,
                                      fallback_profile=fallback.count, fallback_opcodes=[row.opcode for row in fallback.code],
                                      block_order=order, repaired_guards=conditions,
                                      case_offsets=moved["case_offsets"], table_offset=written["table_offset"], indirect_offset=jump,
                                      section_bytes=len(section), static_sha256=written["static_sha256"],
                                      section_sha256=sha256(section).hexdigest(), per_placement=runs[0]))
                    if record_profiles:
                        modes[-1].update(solver=module.solvers[0], prefix_lengths=module.prefixes,
                                         frequency_modes=["target" if m else "index" for m in module.frequency_modes],
                                         rejected_indices=module.rejected_indices, option_checks=module.gates,
                                         ranked_targets=[dict(indices=t.indices, count=t.count, misses=t.misses)
                                                         for t in module.ranks[0]] if module.ranks else [])
                assert modes[0]["selected_cases"] == modes[1]["selected_cases"]
                results[name] = dict(case_counts=weights[:-1], out_of_range=weights[-1],
                                     original_table_reads=len(source_reads), modes=modes)
                if record_profiles:
                    results[name].update(source_edges=sorted((a, b, n) for (a, b), n in profile.items()),
                                         source_default_visits=visits[switch.default])
            hardware.append((bits, switch.body, struct.pack("<8i", *bound["source_words"]), outputs))
            actions.append(case_actions)
            variants.append(dict(index_bits=bits, scheduled=scheduled, source_pe_sha256=sha256(original).hexdigest(),
                                 source_fetch_order=bound["fetch_names"], workloads=results))
            if record_profiles:
                variants[-1].update(case_actions=case_actions, source_case_offsets=switch.case_offsets,
                                    source_default=switch.default, source_guard=switch.guard, source_jump=switch.jump)
        hardware_pairs = hardware_returns(directory, hardware, case_actions=actions)
    modes = [m for v in variants for case in v["workloads"].values() for m in case["modes"]]
    return dict(dll_sha256=REFERENCE_SHA256, default_aggressive_index=default_aggressive,
                emitted_variants=len(modes), hardware_return_pairs=hardware_pairs,
                translated_calls_across_two_placements=2 * sum(m["per_placement"]["calls"] for m in modes),
                variants=variants)


def audit(dll):
    return compare_builds(dll, ((SOURCE, tuple(range(8)), TRAFFIC),), record_profiles=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
