"""Follow the original integer branch mask to its insertion point in machine and LLVM IR blocks."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
import operator
from pathlib import Path
import platform

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_plan_operands import BroadcastRecipe, UnplacedBroadcast, plan_vector_broadcast
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_branch_exits import BranchExitProbe, COUNT_ACCEPTED
from .audit_intel_vectorizer_broadcast import BroadcastAudit, GET_VALUE, SCALARS
from .audit_intel_vectorizer_mask_operand import PREHEADER_MAPPING, RANGES as OPERAND_RANGES, value_table
from .audit_intel_vectorizer_plan_emission import MASK_INPUT
from .audit_intel_x86_shortening import map_ranges
from .check_vector_lane_graphs import LLVM, P


MAP_BLOCK, SET_BEFORE, CREATE_ICMP = 0x279170, 0x27cee0, 0x538450
RANGES = {
    'record_plan_to_machine_block': (0x279158, 0x27917d),
    'select_last_ir_instruction_if_terminator': (PREHEADER_MAPPING, 0x27d796),
    'create_integer_comparison_with_two_operands': (0x53852f, 0x538558),
}
PREDICATES = ('eq', 'ne', 'ugt', 'uge', 'ult', 'ule', 'sgt', 'sge', 'slt', 'sle')


class MachineComparison(BranchExitProbe):
    def __init__(self, image, local):
        super().__init__(image)
        self.local = local
        map_ranges(self.machine, image, (OPERAND_RANGES['save_current_builder_location'],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        if self.local:
            head = self.pointer_vector(self.helper + 0x3e0)[0]
            rows = self.read_block_code(head)
            first = self.row('VMOVPDI2DIrr', rows[0].location + 1, 'ECX', 'XMM0')
            second = self.row('VMOVPDI2DIrr', rows[-2].location - 1, 'EDX', 'XMM0')
            self.write_block_code(head, (rows[0], first, *rows[1:-2], second, *rows[-2:]), 0)
            self.source_helper = self.source_graph(self.helper)

    def advance(self, start, end):
        self.machine.emu_start(start, end, count=12_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == end

    def inspect(self, bits, condition, writes, taken_exit):
        self.bits, self.write_flags = bits, writes
        self.flag_value, self.pending, self.native_queries = 0, None, 0
        decision = self.run('head_6', 'branch_and_returns', condition, taken_exit)
        case = dict(bits=bits, condition=condition, flags_refreshed_on_arms=writes, caller_taken_exit=taken_exit,
                    inputs='two_local_moves' if self.local else 'incoming_registers', clone_requests=self.requests)
        assert self.decision.admitted == bool(writes) and self.requests == int(bool(writes))
        if not writes:
            assert decision['outcome'] == 'caller_declined'
            return dict(**case, outcome='declined_at_loop_output_check')
        assert decision['outcome'] == 'count_accepted'
        vm, reg = self.machine, self.machine.reg_read
        mappings = []

        def record_mapping(machine, site, size, data):
            key, = self.get(reg(x86.UC_X86_REG_R8), 'Q')
            assert key == reg(x86.UC_X86_REG_RSI)
            mappings.append((reg(x86.UC_X86_REG_R14), key, reg(x86.UC_X86_REG_R13)))

        record = vm.hook_add(UC_HOOK_CODE, record_mapping, begin=MAP_BLOCK, end=MAP_BLOCK)
        output = vm.hook_add(UC_HOOK_MEM_WRITE, self.body_write, begin=self.body_slot, end=self.body_slot + 7)
        self.continuing = True
        try:
            vm.ctl_flush_tb()
            self.advance(COUNT_ACCEPTED, MASK_INPUT)
            state, key = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
            assert self.get(state, 'IB3xI') == (8, 0, 1)
            compare, recipe = self.get(key + 0x28, '2Q')
            assert not recipe and key not in value_table(self, state, 0x20, 40)
            assert key not in value_table(self, state, 0x38, 120)
            blocks = self.pointer_vector(self.clone + 0x3e0)
            lifted = self.read_tree(self.get(self.module, 'Q')[0])[self.clone]
            header = self.read_tree(self.get(lifted, 'Q')[0])[blocks[1]]
            nodes = self.read_vector(header + 0x10)
            rows = self.read_block_code(blocks[1])
            assert nodes[-2] == compare and rows[-2].opcode == f'CMP{bits}rr'
            inputs = [self.get(slot, 'Q')[0] for slot in self.operand_slots(compare)]
            assert len(set(inputs)) == 2 and [v in nodes for v in inputs] == [self.local] * 2
            if self.local:
                raw_rows = [self.get(v + 0x38, 'Q')[0] for v in inputs]
                assert all(self.opcode_name(self.get(row, 'I')[0]) == 'VMOVPDI2DIrr' for row in raw_rows)
            self.advance(MASK_INPUT, PREHEADER_MAPPING)
            entry, mapped = self.get(reg(x86.UC_X86_REG_R8), '2Q')
            plan, = self.get(state + 0x280, 'Q')
            assert (entry,) == self.get(plan, 'Q') and self.read_string(entry + 0x10) == 'vector.ph'
            assert mappings.count((state, entry, mapped)) == 1 and self.get(mapped + 0x68, 'Q') == (self.clone,)
            assert mapped == blocks[8] and reg(x86.UC_X86_REG_R13) == compare
            # The machine block has an inline, empty exception-link vector here. An IR block has a list sentinel.
            assert self.get(mapped + 0x48, 'QII') == (mapped + 0x58, 0, 0)
            tail, = self.get(mapped + 0x48, 'Q')
            candidate = tail - 0x18
            successors = self.pointer_vector(mapped + 0x28)
            profile_count, = self.get(mapped + 0x40, 'I')
            kind, = self.get(candidate, 'B')
            assert candidate == mapped + 0x40 and kind == profile_count == len(successors) == 1
            working_body, = self.get(state + 0x58, 'Q')
            builder, = self.get(state + 0x270, 'Q')
            self.advance(PREHEADER_MAPPING, SET_BEFORE)
            assert (reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)) == (builder, 0)
            placement = plan_vector_broadcast(8, scalable=False, external=True, current_block=working_body,
                                              preheader=mapped, preheader_has_terminator=30 <= kind <= 40)
            assert placement == UnplacedBroadcast(mapped)
            assert not self.publications and self.get(self.body_slot, 'Q') == (self.output_before,)
            assert self.source_graph(self.function) == self.source_caller and self.source_graph(self.helper) == self.source_helper
            return dict(**case, outcome='mapped_preheader_has_no_ir_terminator', mapped_block=blocks.index(mapped),
                        machine_preheader_rows=len(self.read_block_code(mapped)), local_compare_operands=sum(v in nodes for v in inputs),
                        candidate_value_id=kind, successor_profiles=profile_count, published_at_observation=len(self.publications))
        finally:
            self.continuing = False
            vm.hook_del(record)
            vm.hook_del(output)


def typed_comparison(p, bits, predicate, mapped):
    ty = p.call(SCALARS[f'i{bits}'][1], p.context)
    args, preheader, body, branch, ret, builder = p.function((ty, ty))
    p.call(SET_BEFORE, builder, branch)
    compare = p.call(CREATE_ICMP, builder, predicate, *args, p.empty_name)
    assert p.get(compare, 'BBH') == (82, 0, predicate) and p.operands(compare) == args
    assert p.get(compare + 8, 'Q') == (p.call(SCALARS['i1'][1], p.context),)
    assert p.rows(preheader) == (compare, branch) and p.rows(body) == (ret,)
    p.call(SET_BEFORE, builder, ret)
    slot = preheader if mapped else None
    state = p.plan(8, False, builder, slot)
    key = p.reserve(0x38)
    p.put(key + 0x28, '2Q', compare, 0)
    before = p.get(builder + 0x30, '4Q')
    selected = []

    def record(vm, site, size, data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == builder
        selected.append(vm.reg_read(x86.UC_X86_REG_RDX))

    hook = p.vm.hook_add(UC_HOOK_CODE, record, begin=p.base + SET_BEFORE, end=p.base + SET_BEFORE)
    p.events.clear()
    try:
        value = p.call(GET_VALUE, state, key, 0, 0)
        assert p.call(GET_VALUE, state, key, 0, 0) == value
    finally:
        p.vm.hook_del(hook)
    assert selected == ([branch] if mapped else []) and p.get(builder + 0x30, '4Q') == before
    assert p.get(branch, 'B') == (31,) and len(p.events) == 2
    insert, poison = p.operands(value)
    first, scalar, index = p.operands(insert)
    assert first == poison and scalar == compare and p.get(index + 0x18, 'QI') == (0, 64)
    assert (p.get(insert, 'B')[0], p.get(value, 'B')[0]) == (91, 92)
    mask = p.mask(value)
    recipe = plan_vector_broadcast(8, scalable=False, external=True, current_block=body, preheader=slot,
                                   preheader_has_terminator=bool(selected))
    assert isinstance(recipe, BroadcastRecipe) and recipe.shuffle_mask == mask
    pre, loop = p.rows(preheader), p.rows(body)
    if recipe.block == preheader:
        assert pre == (compare, insert, value, branch) and loop == (ret,)
    else:
        assert pre == (compare, branch) and loop == (insert, value, ret)
    return dict(bits=bits, predicate=PREDICATES[p.get(compare + 2, 'H')[0] - 32],
                placement='preheader' if value in pre else 'body', terminator_selected=bool(selected), mask=mask)


def check_typed_masks(cases):
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        raise RuntimeError('These masks are checked on x86-64')
    functions = []
    for i, case in enumerate(cases):
        width, bits = len(case['mask']), case['bits']
        vt = f'<{width} x i1>'
        mask = ', '.join(f'i32 {v}' for v in case['mask'])
        operations = (f'%ins = insertelement {vt} poison, i1 %pred, i64 0\n'
                      f'%vec = shufflevector {vt} %ins, {vt} poison, <{width} x i32> <{mask}>\n')
        preheader = case['placement'] == 'preheader'
        functions.append(f'define i8 @mask{i}(i{bits} %a, i{bits} %b) {{\npreheader:\n'
                         f'%pred = icmp {case["predicate"]} i{bits} %a, %b\n' + (operations if preheader else '') +
                         'br label %body\nbody:\n' + ('' if preheader else operations) +
                         f'%packed = bitcast {vt} %vec to i8\nret i8 %packed\n}}\n')
    llvm = LLVM()
    context, engine = llvm.lib.LLVMContextCreate(), P()
    comparisons = dict(eq=operator.eq, ne=operator.ne, gt=operator.gt, ge=operator.ge, lt=operator.lt, le=operator.le)
    checks = Counter()
    try:
        module = llvm.module(context, ''.join(functions).encode())
        llvm.checked(llvm.lib.LLVMCreateJITCompilerForModule, ctypes.byref(engine), module, 0)
        for i, case in enumerate(cases):
            bits, pred = case['bits'], case['predicate']
            word = {32: ctypes.c_uint32, 64: ctypes.c_uint64}[bits]
            addr = llvm.lib.LLVMGetFunctionAddress(engine, f'mask{i}'.encode())
            assert addr
            fn = ctypes.CFUNCTYPE(ctypes.c_uint8, word, word)(addr)
            sign = 1 << (bits - 1)
            inputs = sorted({0, 1, sign - 1, sign, sign + 1, 2 * sign - 1, word(0xffffffff).value, word(1 << 32).value})
            for left, right in product(inputs, repeat=2):
                a, b = ((v - 2 * sign if pred.startswith('s') and v >= sign else v) for v in (left, right))
                expected = comparisons[pred[-2:]](a, b)
                assert fn(left, right) == (255 if expected else 0)
                checks['all_set' if expected else 'all_clear'] += 1
    finally:
        if engine:
            llvm.lib.LLVMDisposeExecutionEngine(engine)
        llvm.lib.LLVMContextDispose(context)
    return checks


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    _, spans = observe_instruction_ranges(dll, image, RANGES)
    cases = []
    for local in (False, True):
        probe = MachineComparison(image, local)
        cases.extend(probe.inspect(*args) for args in product((32, 64), (4, 5), range(4), (False, True)))
    ir = BroadcastAudit(image)
    controls = [typed_comparison(ir, *args) for args in product((32, 64), range(32, 42), (False, True))]
    return dict(sha256=REFERENCE_SHA256, ranges=spans, machine_outcomes=Counter(c['outcome'] for c in cases),
                typed_mask_calls=check_typed_masks(controls), typed_controls=controls, machine_cases=cases,
                scope=['Intel module driver on supplied decoded helpers, observed at the insertion-point selection',
                       'Intel LLVM IR builder on typed two-argument comparisons in separate functions',
                       'x86-64 execution of the transcribed typed IR graphs with the eight result bits exposed'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')
