"""Compare the original generated counter with physical-register controls on the same helper."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profile_branch_cleanup import TERMINAL_TRAP
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN, RELINK
from .audit_intel_vectorizer_default_pipeline import DefaultPipelineProbe
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_vectorizer_helper_propagation import LIFT_RETURN, TRAP_STORE
from .audit_intel_vectorizer_lift_state import SPARSE_REGISTER
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_vectorizer_translation_metadata import VectorizerTranslationMetadataProbe, check_buffers
from .audit_intel_vectorizer_virtual_counter import OLD_STORE, REGISTER_STORE, RELINK_RETURN
from .audit_intel_vectorizer_writer_layout import measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import MASK64, map_ranges


DENSE_RELINK, VIRTUAL_RELINK = 0x82D446, 0x82E94D
RANGES = {
    'x86_sparse_register_threshold': (SPARSE_REGISTER, 0x3A715B),
    'compare_dense_latch_input_and_relink_live_use': (0x82D402, 0x82D494),
    'preserve_sparse_local_definition': (0x82DDFC, 0x82DE48),
    'relink_sparse_header_at_phi_creation': (0x82E944, VIRTUAL_RELINK + 5),
    'nested_helper_submission': (0x344630, NESTED_RETURN),
}
COUNTERS = (400, 408, 'R11D', 'R14D')
COUNTER_SLOTS = ((0, 'XOR32rr', 0), (0, 'XOR32rr', 1), (0, 'XOR32rr', 2),
                 (2, 'ADD32ri', 0), (2, 'ADD32ri', 1), (2, 'CMP32rr', 0))


def initialize_terminal_trap(probe, image):
    map_ranges(probe.machine, image, ((TRAP_STORE, TRAP_STORE + 7),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    probe.machine.mem_protect(TERMINAL_TRAP & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    probe.machine.emu_start(TRAP_STORE, TRAP_STORE + 7, count=1)
    assert probe.get(TERMINAL_TRAP, 'B') == (1,)


class CounterStorageProbe(DefaultPipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        self.follow_lift = False
        for site in (RELINK, OLD_STORE, REGISTER_STORE, RELINK_RETURN, LIFT_RETURN):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_relink, begin=site, end=site)

    def record_lift(self, machine, address, size, data):
        super().record_lift(machine, address, size, data)
        if machine.reg_read(x86.UC_X86_REG_R8) != self.clone:
            return
        assert self.get(machine.reg_read(x86.UC_X86_REG_RSP), 'Q') == (LIFT_RETURN,)
        self.follow_lift = True
        uses = []
        for block_index, block in enumerate(self.pointer_vector(self.clone + 0x3E0)):
            start, = self.get(block, 'Q')
            for row_index, row in enumerate(self.read_block_code(block)):
                operands, = self.get(start + row_index * 32 + 0x10, 'Q')
                for operand_index, (kind, register) in enumerate(row.operands):
                    if kind != REGISTER:
                        continue
                    if register != 400:
                        root = self.roots[register] if register < REGISTER_COUNT else register
                        assert root != self.counter_root
                        continue
                    uses.append((block_index, row.opcode, operand_index))
                    field = operands + 16 * operand_index + 8
                    assert self.get(field, 'Q') == (400,)
                    if self.counter != 400:
                        self.put(field, 'Q', self.counter)
        assert tuple(uses) == COUNTER_SLOTS

    def observe_relink(self, machine, pc, size, data):
        if not self.follow_lift:
            return
        read = machine.reg_read
        if pc == LIFT_RETURN:
            assert not self.in_relink
            self.follow_lift = False
        elif pc == RELINK:
            assert not self.in_relink
            if read(x86.UC_X86_REG_R9D) == self.counter_root:
                self.in_relink = True
                ret, = self.get(read(x86.UC_X86_REG_RSP), 'Q')
                self.relinks.append((ret, read(x86.UC_X86_REG_RCX), read(x86.UC_X86_REG_RDX), read(x86.UC_X86_REG_R8)))
        elif self.in_relink:
            if pc == RELINK_RETURN:
                self.in_relink = False
            else:
                slot = read(x86.UC_X86_REG_RDX)
                self.stores.append((pc, slot, self.get(slot, 'Q')[0], read(x86.UC_X86_REG_R13)))

    def check_nested(self, taken_exit, mode):
        physical = self.counter < REGISTER_COUNT
        assert mode == ('physical_counter_default' if physical else 'raw counter')
        self.nested, self.supply_type, self.in_relink = False, False, False
        self.relinks, self.stores = [], []
        self.builder_calls.clear()
        self.recurrences.clear()
        self.predicates.clear()
        self.derived.clear()
        self.unknown_recurrences, self.materializations, self.matches = [], [], []
        self.check_clone(taken_exit, 0x600, 9600, expected_counter=self.counter)
        assert not self.follow_lift and self.visited == self.selected == [0x500]
        assert self.get(ADDOPS_INLINE_THRESHOLD, 'I') == (500,) and self.get(TERMINAL_TRAP, 'B') == (1,)
        blocks = self.pointer_vector(self.clone + 0x3E0)
        lifted = self.read_tree(self.get(self.module, 'Q')[0])[self.clone]
        by_block = self.read_tree(self.get(lifted, 'Q')[0])
        header, latch = (by_block[block] for block in blocks[1:3])
        self.counter_phi, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, 'I') == (self.counter_root,))
        phi = self.counter_phi
        initial, increment = (self.get(slot, 'Q')[0] for slot in self.operand_slots(phi))
        add_slot = self.operand_slots(increment)[0]
        assert self.get(add_slot, 'Q') == ((phi if physical else initial),)
        assert self.uses(phi) == ({add_slot} if physical else set())
        assert (add_slot in self.uses(initial)) == (not physical)
        if physical:
            assert self.read_vector(latch + 0x28)[self.counter_root] == phi
            assert self.read_vector(latch + 0x40)[self.counter_root] == increment
            expected_call = (DENSE_RELINK + 5, latch, initial, phi)
        else:
            assert self.read_tree(self.get(latch + 0x58, 'Q')[0])[self.counter] == phi
            assert self.read_tree(self.get(latch + 0x68, 'Q')[0])[self.counter] == increment
            expected_call = (VIRTUAL_RELINK + 5, header, 0, phi)
        assert self.relinks == [expected_call]
        assert self.stores == ([(OLD_STORE, add_slot, initial, phi)] if physical else [])

        self.nested = True
        self.recurrences.clear()
        self.machine.ctl_flush_tb()
        stop = SCAFFOLD_RETURN if physical else NESTED_RETURN
        self.machine.emu_start(NESTED_LOWER, stop, count=3_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == stop and not self.builder_calls and not self.locked
        expected_count = ('add', (('integer', 64, MASK64), ('extend', 64, ('register', 404)))) if physical else None
        assert self.counts[1:] == [expected_count] and self.predicates == [33, 33]
        assert self.derived[1:] == ([expected_count] if physical else [])
        assert self.matches == ([True] if physical else [False, False])
        recurrences = [self.get(node + 0x110, 'I')[0] for node, _ in self.recurrences]
        assert recurrences == ([self.counter_root] if physical else [])
        assert self.unknown_recurrences == ([28] if physical else [self.counter, 28])
        block_count = len(self.pointer_vector(self.clone + 0x3E0))
        assert block_count == (8 if physical else 4)
        if not physical:
            assert self.machine.reg_read(x86.UC_X86_REG_AL) == 0
        self.counter_report = dict(counter_id=self.counter, register_key=self.counter_root, original_counter_id=400,
                                   supplied_operand_changes=6 if self.counter != 400 else 0, relink_caller_rva=expected_call[0] - 5,
                                   relink_block='latch' if physical else 'header', relink_prior='entry XOR' if physical else None,
                                   latch_stores=len(self.stores), phi_uses=int(physical), latch_incoming='header phi',
                                   latch_add_input='header phi' if physical else 'entry XOR', backedge_count=expected_count,
                                   matched_recurrence=bool(recurrences), blocks_after_count=block_count)
        return self.counter_report

    def check_counter(self, name, taken_exit, load):
        self.counter = self.register_ids[name] if isinstance(name, str) else name
        physical = self.counter < REGISTER_COUNT
        self.counter_root = self.roots[self.counter] if physical else self.counter
        self.fixture_relinks = 0
        if physical:
            driver = self.check_return(taken_exit, load, count_mode='physical_counter_default')
            assert driver['caller_blocks'] == 10 and driver['helper_blocks'] == 1
            assert driver['selected'] == [0x500] and self.helper_report['cache_hits'] == 2
            output = self.helper_report['final_rows']
        else:
            self.visited, self.selected = [], []
            self.helper_load = load
            self.body_rows, self.final_helper, self.cache_hits = (), 0, 0
            self.check_nested(taken_exit, 'raw counter')
            driver, output = None, None
        assert self.fixture_relinks == 0
        return dict(source_exit_taken=taken_exit, source_helper_load=load, counter=name, **self.counter_report,
                    driver=driver, final_helper_opcodes=output)


def compare(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f'Unexpected Intel reference SHA-256 {digest}')
    image = pefile.PE(str(dll), fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site in (DENSE_RELINK, VIRTUAL_RELINK):
        assert instructions[site].mnemonic == 'call' and instructions[site].operands[0].imm == RELINK
    assert instructions[SPARSE_REGISTER].op_str == 'rdx, 0x190'
    assert instructions[0x82D43A].op_str == 'qword ptr [rdi + rax], rbx' and instructions[0x82D43E].op_str == '0x82d44f'
    probe, baseline = CounterStorageProbe(image), DefaultPipelineProbe(image)
    initialize_terminal_trap(probe, image)
    initialize_terminal_trap(baseline, image)
    encoder, writer = EmissionProbe(image), VectorizerTranslationMetadataProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    results, controls, totals = [], {}, Counter()
    for taken_exit in (False, True):
        baseline.fixture_relinks = 0
        baseline.check_return(taken_exit, 'VMOVSSrm', count_mode='relinked_default')
        assert baseline.fixture_relinks == 1
        blocks = measure_blocks(baseline, encoder)
        controls[taken_exit] = check_buffers(baseline, encoder, writer, decoder, blocks, taken_exit, region_hashes=True)
        for load, name in product(LOADS, COUNTERS):
            row = probe.check_counter(name, taken_exit, load)
            if row['driver'] and load == 'VMOVSSrm':
                blocks = measure_blocks(probe, encoder)
                output = check_buffers(probe, encoder, writer, decoder, blocks, taken_exit, region_hashes=True)
                assert output == controls[taken_exit]
                row['matching_code_and_metadata_layouts'] = len(output)
                totals.update(compared_layouts=len(output), compared_code_regions=3 * len(output))
            results.append(row)
            totals.update(helper_lifts=1, unchanged_counters=name == 400, completed_drivers=bool(row['driver']),
                          rejected_helper_counts=row['backedge_count'] is None)
    return dict(sha256=digest, ranges=ranges, totals=dict(totals), results=results,
                relink_control_outputs=[item for buffers in controls.values() for item in buffers], fixtures=[
                    'native selected signature, native generated four-block helper, two source exit polarities and two callee load types',
                    'unchanged virtual counter 400, alternate virtual 408, or six raw operand identifiers changed before lifting to an unused physical register',
                    'native arithmetic defaults, counter use lists, recurrence, lowering and complete driver for admitted physical-register controls',
                    'separate previous explicit-latch-relink control for comparison of emitted code and relocation metadata',
                ])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(compare(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
