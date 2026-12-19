"""Unwind the generated GS tail jump at the actual call site of both AMD64 Wine dispatch wrappers."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_handler_layout import REFERENCE_SHA256, build_encoder, compare as original_layout
from .audit_intel_retained_stack_unwind import DIRECTORY, IMAGE_SIZE, NAMES, TRIPLE, XMM
from .check_guarded_stack_unwind import INITIAL, REGISTERS, WineLookup
from .check_prefetch_unwind import API_STACK, APP_STACK, CONTEXT, MEMORY, STOP, WINE_NTDLL


WRAPPERS = {
    'search': (0xf70c, 0xf710, bytes.fromhex('4883ec28ff542450904883c428c3')),
    'unwind': (0xf7a8, 0xf7b1, bytes.fromhex('4883ec284c894c2420ff542450904883c428c3')),
}
ARGS = (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8, reg.UC_X86_REG_R9)
ABI = (*REGISTERS, *XMM)
XMM_VALUES = tuple((0xabcde1234500 + i) << 64 | (0x789012fea000 + i) for i in range(len(XMM)))


class HandlerUnwinder(WineLookup):
    def __init__(self, wine):
        super().__init__(wine)
        image = pefile.PE(str(wine))
        self.wine_base = image.OPTIONAL_HEADER.ImageBase
        self.exports = {s.name: self.wine_base + s.address for s in image.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        for begin, _, expected in WRAPPERS.values():
            assert image.get_data(begin, len(expected)) == expected
        self.vm.hook_add(UC_HOOK_CODE, self.copy_xmm, begin=self.api, end=self.api)

    def copy_xmm(self, vm, pc, size, data):
        vm.mem_write(CONTEXT + 0x200, b''.join(v.to_bytes(16, 'little') for v in self.xmm))

    def write_region(self, address, data):
        low, high = address & ~4095, (address + len(data) + 4095) & ~4095
        if not any(lo <= low and high - 1 <= hi for lo, hi, _ in self.vm.mem_regions()):
            self.vm.mem_map(low, high - low)
        self.vm.mem_write(address, data)

    def call_wrapped(self, name, entry):
        begin, call, _ = WRAPPERS[name]
        vm = self.vm
        stack = APP_STACK - 0x200
        vm.mem_write(stack, b''.join(struct.pack('<Q', MEMORY + 0x19000 + 8*i) for i in range(192)))
        self.put(APP_STACK, STOP)
        self.put(APP_STACK + 0x28, entry)
        vm.reg_write(reg.UC_X86_REG_RSP, APP_STACK)
        for rn, val in zip((*ABI, *ARGS), (*INITIAL, *XMM_VALUES, *(MEMORY + 0x3000 + i*0x100 for i in range(4))), strict=True):
            vm.reg_write(rn, val)
        caller = []
        def at_call(vm, pc, size, data):
            caller.append((vm.reg_read(reg.UC_X86_REG_RSP), pc + size, *(vm.reg_read(r) for r in ABI)))
        hook = vm.hook_add(UC_HOOK_CODE, at_call, begin=self.wine_base + call, end=self.wine_base + call)
        try:
            vm.ctl_flush_tb()
            vm.emu_start(self.wine_base + begin, entry, count=2 if name == 'search' else 3)
        finally:
            vm.hook_del(hook)
        expected, = caller
        rsp = vm.reg_read(reg.UC_X86_REG_RSP)
        live = tuple(vm.reg_read(r) for r in ABI)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == entry and expected == (rsp + 8, self.word(rsp), *live)
        return expected, rsp, live

    def register_rows(self, address, count, base):
        # Supply Wine's process-heap allocation. Wine initializes, locks and searches its own table list.
        tib, peb, heap, node = (MEMORY + n for n in (0x6000, 0x7000, 0x7200, 0x7800))
        self.put(self.module_tree, 0)
        self.put(tib + 0x48, 4)
        self.put(tib + 0x60, peb)
        self.put(peb + 0x30, heap)
        allocations = []
        def allocate(vm, pc, size, data):
            args = tuple(vm.reg_read(r) for r in ARGS[:3])
            assert args == (heap, 0, 0x40) and not allocations
            allocations.append(args)
            rsp = vm.reg_read(reg.UC_X86_REG_RSP)
            vm.reg_write(reg.UC_X86_REG_RAX, node)
            vm.reg_write(reg.UC_X86_REG_RIP, self.word(rsp))
            vm.reg_write(reg.UC_X86_REG_RSP, rsp + 8)
        allocator = self.exports[b'RtlAllocateHeap']
        hook = self.vm.hook_add(UC_HOOK_CODE, allocate, begin=allocator, end=allocator)
        try:
            self.put(API_STACK, STOP)
            self.vm.reg_write(reg.UC_X86_REG_RSP, API_STACK)
            for rn, val in zip(ARGS, (address, count, base, 0), strict=True):
                self.vm.reg_write(rn, val)
            self.vm.emu_start(self.exports[b'RtlAddFunctionTable'], STOP, count=5000)
        finally:
            self.vm.hook_del(hook)
        assert self.vm.reg_read(reg.UC_X86_REG_RIP) == STOP and self.vm.reg_read(reg.UC_X86_REG_RAX) & 0xff == 1
        assert len(allocations) == 1

    def load_section(self, image, base, placement, static, payload, table):
        directory = base + DIRECTORY
        self.write_region(directory, b''.join(TRIPLE.pack(*r) for r in table))
        if static:
            header = bytearray(image.header[:image.OPTIONAL_HEADER.SizeOfHeaders])
            struct.pack_into('<I', header, image.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'), IMAGE_SIZE)
            struct.pack_into('<2I', header, image.OPTIONAL_HEADER.DATA_DIRECTORY[3].get_file_offset(), DIRECTORY, 12 * len(table))
            self.write_region(base, bytes(header))
            self.load_image(base, pefile.PE(data=bytes(header), fast_load=True), bytes(header))
        else:
            self.register_rows(directory, len(table), base + placement)
        self.write_region(base + placement, payload)
        self.vm.ctl_flush_tb()

    def load_source_handler(self, image, base, handler):
        directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        data = image.get_data(directory.VirtualAddress, directory.Size)
        self.write_region(base + directory.VirtualAddress, data)
        header = image.header[:image.OPTIONAL_HEADER.SizeOfHeaders]
        self.write_region(base, header)
        self.load_image(base, image, header)
        (begin, end, unwind), = (r for r in TRIPLE.iter_unpack(data) if r[0] <= handler < r[1])
        assert begin == handler and image.get_data(unwind, 8) == bytes.fromhex('0104010004420000')
        self.write_region(base + unwind, image.get_data(unwind, 8))
        self.write_region(base + begin, image.get_data(begin, end - begin))
        row = self.find_row(base + handler, base)
        assert row and TRIPLE.unpack(self.vm.mem_read(row, 12)) == (begin, end, unwind)
        return row

    def restore(self, base, row, pc, rsp, live, expected):
        self.xmm = live[len(REGISTERS):]
        sp, ip, gprs = self.unwind_context(base, row, pc, rsp, live[:len(REGISTERS)])
        raw = self.vm.mem_read(CONTEXT + 0x200, 16 * len(XMM))
        xmm = tuple(int.from_bytes(raw[i:i+16], 'little') for i in range(0, len(raw), 16))
        actual = (sp, ip, *gprs, *xmm)
        return {k: {'caller': want, 'restored': got} for k, want, got in zip(NAMES, expected, actual, strict=True) if got != want}


def section_rows(payload, ranges):
    rows = sorted(TRIPLE.unpack_from(payload, start) for hot, hot_end, cold, cold_end in ranges
                  for start, end in ((hot, hot_end), (cold, cold_end)) if end > start)
    assert all(x[1] <= y[0] for x, y in zip(rows, rows[1:]))
    return rows


def check_image(wine, image, case, placement, base, static, payload, ranges, layout):
    rows = section_rows(payload, ranges)
    probe = HandlerUnwinder(wine)
    probe.load_section(image, base, placement, static, payload, rows)
    table_base = base if static else base + placement
    owner = case['function_order'].index(layout['last_cold_function'])
    hot, _, cold, _ = ranges[owner]
    cold_row = TRIPLE.unpack_from(payload, cold)
    hot_row = TRIPLE.unpack_from(payload, hot)
    assert payload[cold+12:cold+16] == bytes.fromhex('21000000') and TRIPLE.unpack_from(payload, cold+16) == hot_row
    entry, pointer = (base + layout[k] for k in ('entry_rva', 'pointer_rva'))
    assert cold_row[0] < entry - table_base < cold_row[1] == pointer - table_base
    table_address = base + DIRECTORY + 12 * rows.index(cold_row)
    for pc in (entry, pointer - 1):
        assert probe.find_row(pc, table_base) == table_address
    # The dynamic table's overall end is exclusive. A miss there clears Wine's returned base.
    assert probe.find_row(pointer, base if static else 0) == 0
    phases = []
    padding = (5, 6) if static else (6,)
    for phase in WRAPPERS:
        expected, rsp, live = probe.call_wrapped(phase, entry)
        assert expected[1] == probe.wine_base + WRAPPERS[phase][1] + 4
        samples = []
        for offset in (0, *padding):
            pc = entry + offset
            assert pc < pointer and probe.find_row(pc, table_base) == table_address
            different = probe.restore(table_base, table_address, pc, rsp, live, expected)
            samples.append(dict(offset=offset, different=different))
        phases.append(dict(phase=phase, wrapper_return_rva=expected[1] - probe.wine_base, caller_rsp=expected[0], samples=samples))
    handler = layout['handler_rva']
    source_row = probe.load_source_handler(image, base, handler)
    for phase in phases:
        expected, rsp, live = probe.call_wrapped(phase['phase'], entry)
        probe.vm.emu_start(entry, base + handler, count=1)
        assert probe.vm.reg_read(reg.UC_X86_REG_RIP) == base + handler
        assert (probe.vm.reg_read(reg.UC_X86_REG_RSP), *(probe.vm.reg_read(r) for r in ABI)) == (rsp, *live)
        phase['at_source_handler'] = probe.restore(base, source_row, base + handler, rsp, live, expected)
        assert not phase['at_source_handler']
    return dict(eighths=case['eighths'], placement_rva=placement, static=static,
                image_sha256=hashlib.sha256(payload).hexdigest(), lookup_base=table_base, cold_owner=layout['last_cold_function'],
                cold_row=cold_row, chained_hot_row=hot_row, entry_rva=layout['entry_rva'], pointer_rva=layout['pointer_rva'],
                pointer_row=None, phases=phases)


def compare(wine, image, encoder):
    cases = []
    def placed(case, placement, base, static, payload, ranges, details):
        cases.append(check_image(wine, image, case, placement, base, static, payload, ranges, details))
    layout = original_layout(image, encoder, after_relocation=placed)
    reference = (EVIDENCE / 'retained-handler-layout.json').read_bytes()
    assert json.loads(json.dumps(layout)) == json.loads(reference)
    totals, states = Counter(), []
    def state_id(differences):
        if differences not in states:
            states.append(differences)
        return states.index(differences)
    for case in cases:
        mode = 'static' if case['static'] else 'runtime'
        totals[mode + '_images'] += 1
        for phase in case['phases']:
            phase['at_source_handler'] = state_id(phase['at_source_handler'])
            totals[mode + '_source_handler_exact'] += 1
            for row in phase['samples']:
                kind = 'entry' if row['offset'] == 0 else 'padding_control'
                diff = row.pop('different')
                row['state'] = state_id(diff)
                totals[mode + '_' + kind + ('_different' if diff else '_exact')] += 1
    return dict(sha256=REFERENCE_SHA256, wine_sha256=WINE_NTDLL, layout_sha256=hashlib.sha256(reference).hexdigest(),
                registers=NAMES, totals=dict(totals), state_differences=states, cases=cases,
                scope=['Search and unwind wrapper machine code establishes the actual caller state at the jump entry',
                       'Wine reads a PE exception directory for static images and registers relative tables for runtime images',
                       'The emulated environment supplies process-heap storage to Wine during dynamic table registration',
                       'Padding positions are counterfactual control PCs with the same frame. The CPU never reaches them in ordinary dispatch',
                       'After the actual jump, Wine reads the original handler row in the packaged PE exception directory',
                       'The comparisons use Wine 10 AMD64 unwind behavior. The original handler body is outside this measurement'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--wine', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temp:
        result = compare(args.wine, image, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
