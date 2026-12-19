"""Trace the first branch-mask operand in an Intel-selected helper plan."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_initial_plan import HelperPlanProbe
from .audit_intel_vectorizer_plan_arms import ArmTrace
from .audit_intel_vectorizer_plan_emission import EmissionTrace, MASK_INPUT
from .audit_intel_x86_shortening import RETURN, map_ranges


GET_VALUE, CHECK_SCALAR, SCALAR_RESULT = 0x2764B0, 0x2765A9, 0x2765AE
GET_UNDERLYING, MATERIALIZE, PREHEADER_MAPPING = 0x2765DD, 0x27D510, 0x27D72D
RANGES = {
    "reuse_the_packed_value_for_this_part": (0x2764DB, 0x27657D),
    "query_first_scalar_lane_and_underlying_value": (0x27657D, 0x2765FE),
    "select_single_successor_and_its_predecessor": (0x27D594, 0x27D5DF),
    "use_selected_block_mapping": (PREHEADER_MAPPING, 0x27D750),
    "build_broadcast_of_underlying_value": (0x27D796, 0x27D7C0),
    "save_current_builder_location": (0x548900, 0x548953),
}


def value_table(p, state, offset, stride):
    base, count, tombstones, capacity = p.get(state + offset, "Q3I")
    assert count <= capacity and tombstones == 0
    entries = {}
    for i in range(capacity):
        entry = base + stride * i
        key, = p.get(entry, "q")
        if key in (-4096, -8192):
            continue
        assert key and key not in entries
        entries[key] = entry
    assert len(entries) == count
    return entries


class MaskOperandTrace:
    def __init__(self, image):
        self.probe = HelperPlanProbe(image)
        p = self.probe
        initialize_terminal_trap(p, image)
        map_ranges(p.machine, image, (RANGES["save_current_builder_location"],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.trace = EmissionTrace(p, ArmTrace(p))

    def cached_loads(self, state, vector, rows, scratch):
        p, t = self.probe, self.trace
        machine, saved = p.machine, p.machine.context_save()
        block, = t.blocks
        first, = p.get(block, "Q")
        loads = [recipe for i in (1, 2) for recipe in t.initial[i] if p.get(recipe + 8, "B") == (36,)]
        assert set(vector) == {recipe + 0x70 for recipe in loads}
        result = []
        try:
            for i, recipe in enumerate(loads):
                key = recipe + 0x70
                values, parts = p.get(vector[key] + 8, "QI")
                value, = p.get(values, "Q")
                assert parts == 1 and p.get(value, "B") == (29,)
                position = 2 * i + 1
                assert p.get(value + 0x38, "Q") == (first + 32 * position,)
                move = rows[position]
                canonical, physical = p.get(value + 0x110, "2I")
                assert canonical == p.register_ids["ZMM0"]
                assert move.opcode == "VMOVDQUYrr" and move.operands == ((REGISTER, physical), (REGISTER, t.temporaries[i]))
                assert physical == p.register_ids["YMM0"]
                # Query the existing entry using the original method and its own call frame.
                p.put(scratch, "Q", RETURN)
                for reg, arg in ((x86.UC_X86_REG_RSP, scratch), (x86.UC_X86_REG_RCX, state), (x86.UC_X86_REG_RDX, key),
                                 (x86.UC_X86_REG_R8D, 0), (x86.UC_X86_REG_R9D, 0)):
                    machine.reg_write(reg, arg)
                machine.emu_start(GET_VALUE, RETURN, count=5000)
                assert machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and machine.reg_read(x86.UC_X86_REG_RAX) == value
                result.append(dict(source=t.sequence[i], emitted_instruction=position, temporary=t.temporaries[i]))
        finally:
            machine.context_restore(saved)
        return result

    def inspect(self, loads, condition, taken_exit):
        p, t = self.probe, self.trace
        t.inspect(loads, condition, taken_exit)
        m, reg = p.machine, p.machine.reg_read
        state, key = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
        assert key == t.arms.comparison and p.get(state + 0x280, "Q") == (t.plan,)
        underlying, defining_recipe = p.get(key + 0x28, "2Q")
        assert underlying and not defining_recipe
        raw, = p.get(underlying + 0x38, "Q")
        assert p.opcode_name(p.get(raw, "I")[0]) == "CMP64rr"
        vector, scalar = value_table(p, state, 0x20, 40), value_table(p, state, 0x38, 120)
        assert key not in vector and key not in scalar
        block, = t.blocks
        rows = p.read_block_code(block)
        events = []

        def observe(vm, pc, size, data):
            events.append(pc)
            if pc == CHECK_SCALAR:
                assert reg(x86.UC_X86_REG_RDX) == key
                assert p.get(reg(x86.UC_X86_REG_R8), "2IB") == (0, 0, 0)
            elif pc == SCALAR_RESULT:
                assert not reg(x86.UC_X86_REG_AL)
            else:
                assert reg(x86.UC_X86_REG_RDX) == underlying

        sites = (CHECK_SCALAR, SCALAR_RESULT, GET_UNDERLYING, MATERIALIZE)
        hooks = [m.hook_add(UC_HOOK_CODE, observe, begin=s, end=s) for s in sites]
        try:
            m.ctl_flush_tb()
            m.emu_start(MASK_INPUT, PREHEADER_MAPPING, count=90_000)
        finally:
            for hook in hooks:
                m.hook_del(hook)
        assert reg(x86.UC_X86_REG_RIP) == PREHEADER_MAPPING and events == list(sites)
        preheader, = p.get(t.plan, "Q")
        region, = p.pointer_vector(preheader + 0x50)
        assert p.pointer_vector(region + 0x38) == (preheader,) and p.read_string(preheader + 0x10) == "vector.ph"
        entry, target = p.get(reg(x86.UC_X86_REG_R8), "2Q")
        owned = p.pointer_vector(p.clone + 0x3E0)
        assert entry == preheader and target in owned and target != block and target not in t.arms.source_blocks
        preheader_code = tuple(row.opcode for row in p.read_block_code(target))
        assert "DIV32r" in preheader_code and "IMUL32rri" in preheader_code
        scratch = p.reserve(0x1000) + 0xF08
        matched = self.cached_loads(state, vector, rows, scratch)
        assert p.read_block_code(block) == rows and p.get(p.body_slot, "Q") == (p.output_before,)
        assert not p.publications and not p.fixture_relinks
        return dict(header_loads=loads, branch_condition=condition, caller_taken_exit=taken_exit,
                    vector_entries=len(vector), scalar_entries=len(scalar), cached_loads=matched,
                    comparison_in_vector_table=False, comparison_in_scalar_table=False,
                    source="CMP64rr", part=0, first_lane=0, defining_recipe=False, selected_plan_block="vector.ph",
                    mapped_machine_block=owned.index(target), mapped_machine_instructions=preheader_code)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert instructions[CHECK_SCALAR].op_str == "0x276c20" and instructions[GET_UNDERLYING].op_str == hex(MATERIALIZE)
    assert instructions[0x27D7BB].op_str == "0x54b7e0"
    assert image.get_string_at_rva(rip_target(instructions[0x27D799], 1)) == b"broadcast"
    trace = MaskOperandTrace(image)
    cases = [trace.inspect(n, c, e) for n, c, e in product((1, 6, 10), (4, 5), (False, True))]
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, selected_helpers=len(cases),
                native_cached_load_queries=sum(len(c["cached_loads"]) for c in cases), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
