"""Measure how Intel charges inlined switch-caller targets when a branch destination is unresolved."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.inline_module import inline_decoded_calls
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.x86_shortening import Instruction
from .audit_intel_compiled_pic_promotion import executable_graph, reorder_and_repair
from .audit_intel_compiled_pic_output import bind_switch, build_pic
from .audit_intel_compiled_switch_promotion import prime
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_guard_absolute_relocation import AbsoluteGuardWriter
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone import RANGES as CLONE_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_profile_layout import REORDER as REORDER_FUNCTION
from .audit_intel_mixed_promotion_budget import (
    HELPERS, MIXED_SOURCE, Execution, MixedPromotion, build_section, check_host, compare_promotion,
    emitted_images, helper_rvas, routes, source_profile, trace_output, workloads,
)
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import observe as observe_sequence
from .audit_intel_profiled_pic_output import decode_pic
from .audit_intel_profiled_switch_layout import machine_row
from .audit_intel_selected_call_rewrites import ADDRESS_TAG
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe
from .intel_switch_cfg import NativeSwitchCFG


class InlinePromotion(MixedPromotion):
    def __init__(self, image):
        super().__init__(image)
        self.function_solvers = []
        self.profile_charges = []
        for rva, callback in ((REORDER_FUNCTION, self.enter_layout),
                              (CLONE_RANGES["subtract_callee_count"][0], self.observe_charge)):
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=self.base + rva, end=self.base + rva)

    def observe_charge(self, vm, pc, size, unused):
        if self.in_inliner:
            owner = vm.reg_read(reg.UC_X86_REG_RCX)
            entry, = self.get(owner + 0x1a8, "Q")
            self.profile_charges.append((owner, entry, vm.reg_read(reg.UC_X86_REG_RDX)))

    def enter_layout(self, vm, pc, size, unused):
        self.layout_owner = vm.reg_read(reg.UC_X86_REG_RDX)

    def note_solver(self, vm, pc, size, kind):
        self.function_solvers.append((self.layout_owner, kind))
        if self.layout_owner == self.caller:
            super().note_solver(vm, pc, size, kind)


def cases():
    data = {name: (indices, calls, percentage, visible) for name, indices, calls, percentage, visible in workloads()}
    for name in ("even_switch_at_cutoff", "even_switch_one_visit_moved", "even_call_at_cutoff", "equal_site_weights_control"):
        yield name, *data[name], (2000,) * 3
    for extra in (0, 1649, 1650, 1651, 2000):
        yield "even_call_one_unresolved", *data["even_call_one_unresolved"], (extra,) * 3


def decode_helpers(intel, directory, pe, helpers):
    listing = subprocess.check_output(["nm", "-S", "--defined-only", "choose.o"], cwd=directory, text=True)
    sizes = {fields[3]: int(fields[1], 16) for line in listing.splitlines()
             if len(fields := line.split()) == 4 and fields[3] in HELPERS}
    registers = {name.upper(): value for name, value in intel.registers.items()}
    functions = []
    for name, rva in zip(HELPERS, helpers, strict=True):
        address = pe.OPTIONAL_HEADER.ImageBase + rva
        data = pe.get_data(rva, sizes[name])
        intel.decoder.load(data)
        offset, code = 0, []
        while offset < len(data):
            status, row = intel.decoder.decode(offset, len(data) - offset, address, include_memory=True)
            assert status == 0 and row.address == address + offset
            if row.opcode == 499 and any(tag == 6 for tag, _, _ in row.operands):
                store = row.operands[0][0] == 6
                memory, value = row.operands if store else row.operands[::-1]
                assert memory[2] == value[2] == 32
                addr = memory[1]
                operands = (intel.register(addr.base), (IMMEDIATE, addr.scale or 1), intel.register(addr.index),
                            (IMMEDIATE, addr.displacement), intel.register(addr.segment))
                register = intel.from_register(value)
                lifted = (Row("MOV32mr", row.address, (*operands, register)) if store else
                          Row("MOV32rm", row.address, (register, *operands)))
            else:
                lifted = machine_row(row, registers, ())
            assert intel.encode(intel.opcodes[lifted.opcode], lifted.operands) == data[offset:offset + row.size]
            code.append(Instruction(lifted.opcode, 0, lifted.location, lifted.operands))
            offset += row.size
        assert code[-1].opcode == "RET64"
        functions.append((address, data, code))
    return functions


def install_helpers(module, functions, counts, independent, visible):
    module.put(module.owners[1] + 0xf9, "B", 1)
    for i, (owner, (address, data, code)) in enumerate(zip(module.owners[2:], functions, strict=True)):
        block, = module.vector(owner + 0x3e0)
        entries = counts[i] + independent[i]
        module.put(owner + 0x60, "2Q", address, len(data))
        module.put(owner + 0xf8, "2B", int(i in visible), int(i not in visible))
        module.put(owner + 0x1a8, "Q", entries)
        module.put(block + 0x98, "Q", entries)
        ptr = module.reserve(32 * len(code))
        module.put(block, "3Q", ptr, ptr + 32 * len(code), ptr + 32 * len(code))
        for j, row in enumerate(code):
            module.write_row(ptr + 32 * j, row)


def follow_inliner(module, intel, functions, source_profiles, expected_caller, call, visible):
    before = module.snapshot()
    modeled = {**before, module.caller: expected_caller}
    active = {module.caller, *(module.owners[2 + i] for i in visible)}
    modeled = {f: replace(graph, eligible=f in active) for f, graph in modeled.items()}
    stack_pointer = intel.register("rsp")

    def describe(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in prime(row))
        intel.encoder.set_instruction(module.opcodes[row.opcode], operands)
        size = len(intel.encoder.encode()[0])
        calls = row.opcode.startswith("CALL")
        return InlineInstruction(size, calls=calls, returns=row.opcode == "RET64",
                                 accesses_stack_pointer=calls or stack_pointer in operands)

    def indirect_symbols(row):
        profile = annotation_value(row, CALL_PROFILE_TAG)
        return tuple(e.symbol for e in source_profiles.get(profile, ()) if e.symbol)

    result = inline_decoded_calls(modeled, module.symbols, describe, retained_named_tags=frozenset({ADDRESS_TAG}),
                                  indirect_symbols=indirect_symbols)
    module.profile_charges.clear()
    module.inline(False)
    actual = module.snapshot()
    assert tuple(module.visits) == result.order
    assert module.clones == [tuple(c[:4]) for c in result.clones]
    assert [(owner, count) for owner, _, count in module.profile_charges] == [
        (clone.callee, clone.charged_count) for clone in result.clones]
    for f, expected in result.functions.items():
        assert executable_graph(expected) == executable_graph(replace(actual[f], eligible=f in active))
    native_arms = []
    for b in before[module.caller].blocks:
        for row in b.code:
            if row.opcode == "CALL64pcrel32" and row.location == call:
                owner = module.symbols[prime(row)[0][1]].function
                native_arms.append((module.owners.index(owner) - 2, b.count))
    fallback, = (b for b in before[module.caller].blocks if any(r.location == call and r.opcode == "CALL64r" for r in b.code))
    helpers = module.owners[2:]
    charges = [(helpers.index(owner), count) for owner, _, count in module.profile_charges]
    for i, count in charges:
        arm = next(b for b in actual[module.caller].blocks if any(r.location == functions[i][0] for r in b.code))
        assert arm.count == count and (i, count) in native_arms
    return actual[module.caller], dict(arm_counts=sorted(native_arms), fallback_count=fallback.count,
                                       inlined=sorted(i for i, _ in charges), requested_charges=sorted(charges),
                                       entries_before_charge=sorted((helpers.index(h), n) for h, n, _ in module.profile_charges),
                                       remaining_entries=[actual[h].count for h in helpers],
                                       remaining_block_counts=[actual[h].blocks[0].count for h in helpers])


def audit(dll):
    dispatch = observe_dispatch(dll)
    assert dispatch["sha256"] == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, _ = observe_sequence(dll, image, dispatch)
    intel, binder, module = DecodedJumpTables(image), DecodedJumpLabels(image), InlinePromotion(image)
    cfg, reader, matcher = NativeSwitchCFG(intel.decoder), RecordAttachmentProbe(image), NativeTransferProbe(image)
    resolver, normal, static = AbsoluteGuardWriter(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    variants, totals = [], Counter()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for bits, stack_helper in ((32, False), (64, False), (32, True)):
            text = MIXED_SOURCE
            if stack_helper:
                text = text.replace("return value + 3;", "volatile unsigned local = value; return local + 3;")
            pe, original, source, ranges = build_pic(directory, bits, True, source_text=text)
            region = ranges["choose"]
            bound = bind_switch(intel, binder, pe, source, region["end_rva"] - region["start_rva"])
            switch = decode_pic(intel, pe, source, bound)
            cfg.build(switch, bound["taken_pairs"])
            helpers = helper_rvas(directory, pe)
            functions = decode_helpers(intel, directory, pe, helpers)
            call, = (r.location for r in switch.blocks[switch.default] if r.opcode == "CALL64r")
            source_machine = Execution(pe, helpers, switch.base, switch.entry, switch.table)
            traces = [source_machine.run(i, h, 0xa1257d, bits) for i, h, _ in routes((1,) * 8, (1,) * 3)]
            loads, rva = (switch.base, 0x400000), pe.OPTIONAL_HEADER.SizeOfImage
            reports = []
            for name, indices, counts, percentage, visible, independent in cases():
                visits, attached, records = source_profile(reader, matcher, switch, traces, helpers, call, indices, counts, visible)
                outputs = []
                for static_mode in (False, True):
                    module.prepare(switch, binder, visits, attached, bound=bound)
                    profile = module.add_call_profile(records)
                    install_helpers(module, functions, counts, independent, visible)
                    graph, decision = compare_promotion(module, switch, records, profile, call, percentage, static_mode)
                    inlined, accounting = follow_inliner(module, intel, functions, {profile: records}, graph, call, visible)
                    module.function_solvers.clear()
                    fixed = reorder_and_repair(module, intel.encoder, inlined, sites)
                    owners = {module.caller: "caller"} | dict(zip(module.owners[2:], HELPERS, strict=True))
                    solvers = [(owners[f], kind) for f, kind in module.function_solvers]
                    assert all(kind == "precise" for f, kind in module.function_solvers if f != module.caller)
                    staged, local, refs, code, table, prefix, instructions = build_section(
                        module, intel.encoder, resolver, fixed, helpers, switch.base + rva, decoder)
                    bodies, file_hash = emitted_images(normal, static, pe, original, staged, local, refs, code, table,
                                                       prefix, static_mode, loads)
                    paths, pairs = [], 0
                    for base, body in zip(loads, bodies, strict=True):
                        machine = Execution(pe, helpers, base, rva, rva + prefix, body)
                        paths.append(trace_output(machine, instructions, bits, indices, counts, decision, inlined=accounting["inlined"]))
                        pairs += check_host(directory, pe, switch, helpers, base, body, bits, indices, counts, independent=independent)
                    assert paths[0] == paths[1]
                    measured = [a + b for a, b in zip(paths[0]["source_helper_visits"], independent, strict=True)]
                    outputs.append(dict(mode="static" if static_mode else "runtime", decision=decision, accounting=accounting,
                                        observed_helper_entries=measured, paths=paths[0], block_solvers=solvers, original_fixups=refs,
                                        section_hashes=[sha256(b).hexdigest() for b in bodies], static_pe_sha256=file_hash,
                                        hardware_pairs=pairs, independent_helper_executions=2 * sum(independent)))
                    totals.update(compilations=1, layouts=len(loads), inlined_bodies=len(accounting["inlined"]),
                                  hardware_pairs=pairs, independent_helper_executions=2 * sum(independent))
                assert outputs[0]["accounting"] == outputs[1]["accounting"] and outputs[0]["paths"] == outputs[1]["paths"]
                reports.append(dict(workload=name, helper_calls=counts, independent=independent, visible=visible, outputs=outputs))
            variants.append(dict(index_bits=bits, stack_helper=stack_helper, input_sha256=sha256(original).hexdigest(),
                                 helpers={name: dict(rva=address - switch.base, code=data.hex()) for name, (address, data, _) in
                                          zip(HELPERS, functions, strict=True)}, cases=reports))
    return dict(dll_sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
