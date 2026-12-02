"""Follow the original module allocator into the generated helper's counter, bound and count result."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_registers import X86VectorRegisterAllocator
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN, VectorizerCalleeRecurrenceProbe
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_discovery import TARGET_BUILDER
from .audit_intel_vectorizer_lift_state import SPARSE_REGISTER
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD


CONSTRUCTOR_CALL, CREATED = 0x8306D1, 0x8306ED
ALLOCATE, ALLOCATED = 0x343919, 0x343944
ZERO_COUNTER, INCREMENT_COUNTER, COMPARE_BOUND = 0x34395B, 0x343B62, 0x343C57
RANGES = {
    'create_module_target_state': (0x8306A0, 0x83071D),
    'get_first_x86_temporary': (TARGET_BUILDER[1], TARGET_BUILDER[1] + 6),
    'classify_virtual_register': (SPARSE_REGISTER, SPARSE_REGISTER + 11),
    'choose_type_allocate_counter_and_emit_xor': (0x3438EF, 0x343961),
    'emit_increment_for_same_counter': (0x343B26, 0x343B68),
    'allocate_bound_and_emit_compare': (0x343BF6, 0x343C5A),
}
PRIOR_COUNTS = (0, 1, 2, 17, 128, 513)


class TemporaryAllocationProbe(VectorizerCalleeRecurrenceProbe):
    def __init__(self, image):
        super().__init__(image)
        initialize_terminal_trap(self, image)
        for pc in (CONSTRUCTOR_CALL, CREATED, ZERO_COUNTER, INCREMENT_COUNTER, COMPARE_BOUND):
            self.machine.hook_add(UC_HOOK_CODE, self.record_allocation, begin=pc, end=pc)

    def record_allocation(self, machine, pc, size, data):
        read = machine.reg_read
        if pc == CONSTRUCTOR_CALL:
            vtable = read(x86.UC_X86_REG_RDX)
            assert self.get(vtable + 0x2F8, 'Q') == (TARGET_BUILDER[1],)
            self.constructor_calls += 1
        elif pc == CREATED:
            target = read(x86.UC_X86_REG_RBX)
            module = read(x86.UC_X86_REG_RDI)
            assert self.get(target + 0x20, '3Q') == (module, 400, 0)
            self.created = target
        else:
            counter = read(x86.UC_X86_REG_R9D)
            stack = read(x86.UC_X86_REG_RSP)
            argument, = self.get(stack + 0x20, 'H')
            type_pointer, = self.get(stack + 0x28, 'Q')
            assert self.get(type_pointer + 8, 'I') == (0x200D,)
            base, ordinal = self.get(self.created + 0x28, '2Q')
            assert base == 400
            self.builder_inputs.append((pc, counter, argument, ordinal))

    def setup_native_module(self, context, stack, *, state=None, output=None):
        module, compiler_state, main = super().setup_native_module(context, stack, state=state, output=output)
        assert self.constructor_calls == 1 and self.get(module + 0x1E0, 'Q') == (self.created,)
        self.prior_ids = []
        if self.prior_count:
            # Reserve real IDs on the module with the original allocation instructions and a private stack frame.
            frame = self.reserve(0x100) + 0x80
            saved = self.machine.context_save()
            try:
                for n in range(self.prior_count):
                    type_pointer = compiler_state + (0x848 if n % 2 == 0 else 0x728)
                    kind, = self.get(type_pointer + 8, 'B')
                    assert kind == (13 if n % 2 == 0 else 2)
                    for register, value in ((x86.UC_X86_REG_RAX, self.created), (x86.UC_X86_REG_RSI, type_pointer),
                                            (x86.UC_X86_REG_RBP, frame)):
                        self.machine.reg_write(register, value)
                    self.machine.emu_start(ALLOCATE, ALLOCATED, count=15)
                    assert self.machine.reg_read(x86.UC_X86_REG_RIP) == ALLOCATED
                    actual = self.machine.reg_read(x86.UC_X86_REG_R9D)
                    assert actual == self.reference.allocate(kind) and self.get(frame - 0x80, 'Q') == (actual,)
                    assert self.get(self.created + 0x30, 'Q') == (self.reference.next_ordinal,)
                    self.prior_ids.append(actual)
            finally:
                self.machine.context_restore(saved)
        return module, compiler_state, main

    def check(self, prior_count, taken_exit):
        self.prior_count, self.reference = prior_count, X86VectorRegisterAllocator()
        self.nested, self.supply_type = False, False
        self.builder_inputs, self.builder_calls, self.matches = [], [], []
        self.unknown_recurrences, self.materializations = [], []
        self.recurrences.clear()
        self.predicates.clear()
        self.derived.clear()
        self.constructor_calls, self.created = 0, 0
        counter, bound = 400 + prior_count * 4, 404 + prior_count * 4
        built = self.check_clone(taken_exit, 0x600, 9600, expected_counter=counter, expected_bound=bound)
        assert (built['counter_register'], built['bound_register']) == (self.reference.allocate(13), self.reference.allocate(13))
        assert self.builder_inputs == [(ZERO_COUNTER, counter, counter, prior_count + 1),
                                       (INCREMENT_COUNTER, counter, 1, prior_count + 1),
                                       (COMPARE_BOUND, counter, bound, prior_count + 2)]
        assert self.get(self.created + 0x30, 'Q') == (self.reference.next_ordinal,) and self.get(ADDOPS_INLINE_THRESHOLD, 'I') == (500,)
        lifted = self.read_tree(self.get(self.module, 'Q')[0])[self.clone]
        self.counter_phi, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, 'I') == (counter,))
        initial, increment = (self.get(slot, 'Q')[0] for slot in self.operand_slots(self.counter_phi))
        operand = self.operand_slots(increment)[0]
        assert self.get(operand, 'Q') == (initial,) and operand in self.uses(initial) and not self.uses(self.counter_phi)
        self.nested = True
        self.recurrences.clear()
        self.machine.ctl_flush_tb()
        self.machine.emu_start(NESTED_LOWER, NESTED_RETURN, count=3_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NESTED_RETURN and self.machine.reg_read(x86.UC_X86_REG_AL) == 0
        assert self.counts[1:] == [None] and self.matches == [False, False] and not self.recurrences
        assert self.unknown_recurrences == [counter, 28] and len(self.pointer_vector(self.clone + 0x3E0)) == 4
        packed = struct.pack(f'<{len(self.prior_ids)}H', *self.prior_ids)
        return dict(prior_native_allocations=prior_count, source_exit_taken=taken_exit, first_prior_ids=self.prior_ids[:4],
                    last_prior_ids=self.prior_ids[-4:], prior_ids_sha256=hashlib.sha256(packed).hexdigest(),
                    counter=counter, bound=bound, final_ordinal=self.reference.next_ordinal,
                    original_builder_inputs=self.builder_inputs, backedge_count=None, nested_return=0)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f'Unexpected Intel reference SHA-256 {digest}')
    image = pefile.PE(str(dll), fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operands in ((TARGET_BUILDER[1], 'mov', 'eax, 0x190'), (CONSTRUCTOR_CALL, 'call', 'qword ptr [rdx + 0x2f8]'),
                                     (0x8306E5, 'mov', 'qword ptr [rbx + 0x30], rdx'), (0x8306E9, 'mov', 'qword ptr [rbx + 0x28], rax'),
                                     (0x343921, 'lea', 'r12, [rcx + rdx*4]'), (0x34392C, 'cmp', 'byte ptr [rsi + 8], 0xd'),
                                     (0x343930, 'cmovne', 'r12, rcx'), (0x34393C, 'movzx', 'r9d, r12w'),
                                     (0x343C06, 'lea', 'rdx, [rax + rcx*4]'), (0x343C4B, 'mov', 'word ptr [rsp + 0x20], dx')):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands)
    assert image.get_qword_at_rva(TARGET_BUILDER[0]) == image.OPTIONAL_HEADER.ImageBase + TARGET_BUILDER[1]
    probe = TemporaryAllocationProbe(image)
    results = [probe.check(n, taken) for n in PRIOR_COUNTS for taken in (False, True)]
    return dict(sha256=digest, ranges=ranges, original_module_constructions=len(results),
                prior_native_allocations=sum(row['prior_native_allocations'] for row in results),
                native_helper_allocations=2 * len(results), results=results, fixtures=[
                    'native module initialization and automatically selected source with one generated helper',
                    'empty module or earlier reservations made by Intel allocation code using native type descriptors for kinds 13 and 2',
                    'unmodified generated operands, original nested worker through normal return and portable allocator comparison',
                ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
