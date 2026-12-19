"""Replay Intel's scratch-register and padding choices for aligned integer saves."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_read_loop import plan_integer_stack_alignment
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_register_interference import class_tables
from .audit_intel_x86_native_decode import NativeX86Decoder, RETURN
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE


SAVE, RESTORE = 0x852F20, 0x8531D0
BITSET, SCRATCH, SAVE_DELTA, RESTORE_TEST, RESTORE_DELTA = 0x852FE0, 0x8530E0, 0x853113, 0x853232, 0x85325C
ALIASES, MASKS, WIDTHS, FIXTURE = 0x7200000, 0x7210000, 0x7220000, 0x7230000
RANGES = {
    'measure_saved_register_bytes': (0x852F44, 0x852F9B),
    'choose_first_unused_wide_register': (BITSET, 0x8530A7),
    'prepend_alignment_frame_and_append_padding': (0x8530D9, 0x853119),
    'restore_padding_before_registers': (0x853224, 0x85327E),
    'choose_signed_stack_adjustment': (0x3AAB20, 0x3AAC02),
}


def observe(path, image):
    rows, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, target in ((0x638, 0x39FCE0), (0x668, 0x3A01C0), (0x870, 0x3AAB20)):
        assert image.get_qword_at_rva(VTABLE + slot) == image.OPTIONAL_HEADER.ImageBase + target
    for site, mnemonic, operands in (
        (0x852F95, 'and', 'edi, 0xf'), (0x853034, 'bsf', 'rbx, r8'),
        (0x85306F, 'call', 'qword ptr [rax + 0x668]'), (0x853082, 'call', '0x3b8340'),
        (SCRATCH, 'call', 'qword ptr [rax + 0x868]'), (SAVE_DELTA, 'call', 'qword ptr [rax + 0x870]'),
        (0x853256, 'neg', 'r8d'), (0x853279, 'call', '0x332430'),
        (0x3AAB4B, 'mov', 'qword ptr [r11 - 0x48], 0x127d'),
        (0x3AAB9C, 'mov', 'qword ptr [rsp + 0x40], 0x26a'),
    ):
        assert (rows[site].mnemonic, rows[site].op_str) == (mnemonic, operands), hex(site)
    return ranges


class AlignmentProbe(NativeX86Decoder):
    def __init__(self, image):
        super().__init__(image)
        names, aliases, _ = decode_aliases(image)
        widths = {r: w & 255 for _, _, _, w, registers in register_classes(image) for r in registers}
        self.names, self.word_count = names, (len(names) + 63) // 64
        self.vm.mem_map(ALIASES, 0x40000)
        builder, register_info, self.context, self.instructions, self.saved, self.storage = (
            FIXTURE + i for i in (0, 0x250, 0x300, 0x800, 0x830, 0x850)
        )
        self.put(builder, 'Q', self.base + VTABLE)
        self.put(builder + 0x1A8, 'Q', ALIASES)
        self.put(builder + 0x1D8, 'Q', WIDTHS)
        self.put(self.context + 0x3E8, '2Q', builder, register_info)
        self.put(register_info + 8, 'I', len(names))
        self.vm.mem_write(WIDTHS, bytes(widths.get(i, 0) for i in range(len(names))))
        for register, group in aliases.items():
            start = MASKS + 8 * self.word_count * register
            mask = sum(1 << bit for bit in group)
            self.put(ALIASES + 72 * register, 'QII48xI', start, self.word_count, self.word_count, len(names))
            self.vm.mem_write(start, mask.to_bytes(8 * self.word_count, 'little'))
        for site, callback in ((0x170A900, self.allocate), (0x1708BA0, self.release)):
            address = self.base + site
            self.vm.mem_write(address, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for site in (BITSET, SCRATCH, SAVE_DELTA, RESTORE_TEST, RESTORE_DELTA):
            address = self.base + site
            self.vm.hook_add(UC_HOOK_CODE, self.trace, site, begin=address, end=address)

    def trace(self, vm, address, size, site):
        if site == BITSET:
            pointer, = self.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x58, 'Q')
            mask = int.from_bytes(vm.mem_read(pointer, self.word_count * 8), 'little')
            self.candidates = tuple(i for i in range(len(self.names)) if mask >> i & 1)
            return
        value = vm.reg_read(x86.UC_X86_REG_R8) & 0xFFFFFFFF
        self.calls[site] = value - (1 << 32) if value >> 31 else value
        if site == SCRATCH:
            # Resume at the padding builder with the scratch choice captured.
            vm.reg_write(x86.UC_X86_REG_RIP, self.base + 0x853103)
        elif site != RESTORE_TEST or value == 0:
            vm.reg_write(x86.UC_X86_REG_RIP, RETURN)

    def replay(self, saved):
        self.put(self.saved, '2Q', self.storage, self.storage + len(saved) * 8)
        if saved:
            self.put(self.storage, f'{len(saved)}Q', *saved)
        self.calls = {}
        self.call(SAVE, self.instructions, self.saved, self.context)
        scratch, padding = (self.calls[at] for at in (SCRATCH, SAVE_DELTA))
        self.calls.clear()
        self.call(RESTORE, self.instructions, self.saved, self.context)
        assert self.calls[RESTORE_TEST] == padding
        return scratch, padding, self.calls.get(RESTORE_DELTA, 0)


def compare(image):
    probe = AlignmentProbe(image)
    registers = class_tables(image)[0]
    ordered = tuple(sorted(registers))
    positive = tuple(probe.names.index(name) for name in ('RCX', 'RDI', 'RDX', 'R15'))
    vectors = (*[ordered[:n] for n in range(len(ordered))], positive, ordered[:4][::-1], (ordered[0], ordered[2]))
    cases = []
    for saved in vectors:
        expected = plan_integer_stack_alignment(registers, saved)
        scratch, padding, restored = probe.replay(saved)
        assert probe.candidates == ordered and (scratch, padding, restored) == (*expected, -expected.padding)
        cases.append(dict(saved=[probe.names[i] for i in saved], scratch=probe.names[scratch],
                          save_delta=padding, restore_delta=restored))
    return dict(candidates=[probe.names[i] for i in ordered], cases=cases)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    raw = args.dll.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(data=raw, fast_load=True)
    result = dict(dll_sha256=REFERENCE_SHA256, ranges=observe(args.dll, image), **compare(image),
                  scope='The original workers use supplied integer save lists and register metadata. '
                        'The replay records native arguments before MC instruction construction.')
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
