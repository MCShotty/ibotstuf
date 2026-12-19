"""Record live solver frames and compare Wine's AMD64 unwinder on the original and emitted metadata."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import x86_const as x86

from .audit_intel_ext_tsp_layout import DEFAULT_PARAMETERS
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, solver_inputs
from .audit_intel_retained_execution import ExecutionProbe
from .audit_intel_retained_linked_sections import compare as link_region
from .check_guarded_stack_unwind import REGISTERS, WineLookup
from .check_prefetch_unwind import BASES, CONTEXT, WINE_NTDLL
from .llvm19_mc import build_encoder


FUNCTION, END = 0x86d460, 0x86d55f
SAVE, BODY, RESTORE = 0x86d4e1, 0x86d500, 0x86d53e
SITES = (SAVE, BODY, RESTORE)
XMM = tuple(getattr(x86, f'UC_X86_REG_XMM{i}') for i in range(6, 16))
NAMES = ('rsp', 'rip', 'rbx', 'rbp', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15', *(f'xmm{i}' for i in range(6, 16)))
DIRECTORY, IMAGE_SIZE = 0x3380000, 0x3390000
TRIPLE = struct.Struct('<3I')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def registers(vm):
    return tuple(vm.reg_read(reg) for reg in (*REGISTERS, *XMM))


class Frames:
    def __init__(self, probe, positions, placement, snapshots):
        self.snapshots = snapshots
        self.sites = {}
        for label in (FUNCTION, *SITES):
            pc = placement + positions[label] if placement else label
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc, user_data=label)
            if label in SITES:
                self.sites[label] = dict(rva=pc, code=bytes(probe.machine.mem_read(pc, 48)).hex())

    def observe(self, vm, pc, size, label):
        sp = vm.reg_read(x86.UC_X86_REG_RSP)
        if label == FUNCTION:
            self.caller = (sp + 8, struct.unpack('<Q', vm.mem_read(sp, 8))[0], *registers(vm))
            return
        if label in self.samples:
            return
        assert self.caller is not None
        current = registers(vm)
        if label != SAVE and current[3] == self.caller[5]:
            return
        assert 0 < self.caller[0] - sp <= 0x100 and self.caller[1] == struct.unpack('<Q', vm.mem_read(self.caller[0] - 8, 8))[0]
        stack = bytes(vm.mem_read(sp, self.caller[0] + 0x40 - sp))
        frame = dict(caller=self.caller, rsp=sp, registers=current, stack=stack.hex())
        key = digest(json.dumps(frame, separators=(',', ':')).encode())
        assert self.snapshots.setdefault(key, frame) == frame
        self.samples[label] = key

    def run(self, probe, workloads):
        cases = []
        for eighths, graph, expected in workloads:
            self.samples, self.caller = {}, None
            result = probe.run_input(graph, DEFAULT_PARAMETERS)
            assert tuple(result.order) == tuple(expected) and set(self.samples) == set(SITES)
            cases.append(dict(input_eighths=eighths, order=result.order, frames=self.samples))
        return dict(sites=self.sites, cases=cases)


def capture(image, encoder):
    linked = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    emission = json.loads((EVIDENCE / 'retained-unwind-emission.json').read_bytes())
    assert linked['sha256'] == emission['sha256'] == REFERENCE_SHA256
    expected_outputs = {(c['eighths'], c['placement_rva']): c for c in emission['cases']}
    workloads = list(solver_inputs(image))
    snapshots = {}
    positions = {r: r for r in (FUNCTION, *SITES)}
    source = ExecutionProbe(image, {FUNCTION: END}, positions)
    baseline = Frames(source, positions, 0, snapshots).run(source, workloads)
    del source
    outputs = []

    def measure(eighths, placement, code, functions, blocks):
        meta = expected_outputs[eighths, placement]
        run = next(r for r in meta['runs'] if r['binding'] == 'original')
        assert digest(code + bytes.fromhex(run['metadata_hex'])) == run['image_sha256']
        positions = {b['label']: b['offset'] for b in blocks if b['function'] == FUNCTION and b['label'] in (FUNCTION, *SITES)}
        assert set(positions) == {FUNCTION, *SITES} and FUNCTION in functions
        placed = ExecutionProbe(image, {FUNCTION: END}, positions, code=code, placement=placement)
        result = Frames(placed, positions, placement, snapshots).run(placed, workloads)
        assert result['cases'] == baseline['cases']
        outputs.append(dict(layout_eighths=eighths, placement=placement, image_sha256=run['image_sha256'], **result))
        del placed
        gc.collect()

    assert json.loads(json.dumps(link_region(image, encoder, after_section=measure))) == linked
    return dict(sha256=REFERENCE_SHA256, function=FUNCTION, register_order=NAMES, snapshots=snapshots,
                source=baseline, outputs=outputs,
                scope=['Original solver and five recorded input graphs; only the selected function entry is directed to its translated body',
                       'Caller state recorded on entry, machine state recorded at the save, body and restore instructions before execution',
                       'Body and restore samples use the first visit with live RDI distinct from caller RDI; stack bytes and all ABI-preserved GPR/XMM values captured'])


class FrameUnwinder(WineLookup):
    def __init__(self, wine, image, snapshots):
        super().__init__(wine)
        self.image = image
        for base in BASES:
            self.vm.mem_map(base + 0x200000, IMAGE_SIZE - 0x200000)
        low = min(s['rsp'] for s in snapshots.values()) & ~4095
        high = max(s['rsp'] + len(bytes.fromhex(s['stack'])) for s in snapshots.values())
        self.vm.mem_map(low, ((high + 4095) & ~4095) - low)
        self.vm.hook_add(UC_HOOK_CODE, self.copy_xmm, begin=self.api, end=self.api)
        self.load_image(BASES[0], image, image.get_memory_mapped_image())

    def copy_xmm(self, vm, pc, size, data):
        vm.mem_write(CONTEXT + 0x200, b''.join(value.to_bytes(16, 'little') for value in self.xmm))

    def load_translation(self, rows, output, meta):
        # Wine indexes these actual emitted rows through an in-memory PE directory.
        header = bytearray(self.image.header[:self.image.OPTIONAL_HEADER.SizeOfHeaders])
        struct.pack_into('<I', header, self.image.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'), IMAGE_SIZE)
        struct.pack_into('<2I', header, self.image.OPTIONAL_HEADER.DATA_DIRECTORY[3].get_file_offset(), DIRECTORY, len(rows) * 12)
        pe = pefile.PE(data=bytes(header), fast_load=True)
        base = BASES[1]
        self.load_image(base, pe, bytes(header))
        self.vm.mem_write(base + DIRECTORY, b''.join(TRIPLE.pack(*r) for r in rows))
        run, = [r for r in meta['runs'] if r['binding'] == 'original']
        self.vm.mem_write(base + output['placement'] + meta['code_bytes'], bytes.fromhex(run['metadata_hex']))
        windows = []
        for site in output['sites'].values():
            addr = base + site['rva']
            raw = bytes.fromhex(site['code'])
            self.vm.mem_write(addr, raw)
            windows.append((addr, addr + len(raw)))
        def check_code_read(vm, access, addr, size, value, data):
            assert any(a <= addr and addr + size <= b for a, b in windows), hex(addr)
        start = base + output['placement']
        return self.vm.hook_add(UC_HOOK_MEM_READ, check_code_read, begin=start, end=start + meta['code_bytes'] - 1)

    def unwind(self, base, table, pc, snapshot):
        self.vm.mem_write(snapshot['rsp'], bytes.fromhex(snapshot['stack']))
        regs = snapshot['registers']
        self.xmm = regs[len(REGISTERS):]
        sp, ip, gprs = self.unwind_context(base, table, base + pc, snapshot['rsp'], regs[:len(REGISTERS)])
        vector = self.vm.mem_read(CONTEXT + 0x200, 16 * len(XMM))
        xmm = tuple(int.from_bytes(vector[at:at + 16], 'little') for at in range(0, len(vector), 16))
        actual = (sp, ip, *gprs, *xmm)
        diff = [name for name, value, want in zip(NAMES, actual, snapshot['caller'], strict=True) if value != want]
        return dict(different=diff, caller_rdi=snapshot['caller'][5], live_rdi=regs[3], restored_rdi=actual[5])


def check_wine(wine, image, frames, frames_sha):
    assert frames['sha256'] == REFERENCE_SHA256
    emission = json.loads((EVIDENCE / 'retained-unwind-emission.json').read_bytes())
    assert emission['sha256'] == REFERENCE_SHA256
    outputs = {(c['eighths'], c['placement_rva']): c for c in emission['cases']}
    snapshots = frames['snapshots']
    oracle = FrameUnwinder(wine, image, snapshots)
    original = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    source_rows = list(TRIPLE.iter_unpack(image.get_data(original.VirtualAddress, original.Size)))
    idx = next(i for i, row in enumerate(source_rows) if row[0] == SAVE)
    source_chain = source_rows[idx]
    raw = image.get_data(source_chain[2], 8)
    assert raw == bytes.fromhex('2105020005740800') and TRIPLE.unpack(image.get_data(source_chain[2] + 8, 12)) == source_rows[idx - 1]
    totals, observations = Counter(), []

    def check(view, base, table, expected_row, placement, eighths, control=None):
        looked_up = {}
        for label in SITES:
            pc = view['sites'][str(label)]['rva']
            rowptr = oracle.find_row(base + pc, base)
            assert rowptr == table and TRIPLE.unpack(oracle.vm.mem_read(rowptr, 12)) == tuple(expected_row)
            looked_up[label] = rowptr
            totals['lookups'] += 1
        for case in view['cases']:
            for label in SITES:
                pc = view['sites'][str(label)]['rva']
                state = snapshots[case['frames'][str(label)]]
                actual = oracle.unwind(base, looked_up[label], pc, state)
                kind = 'translated' if placement else 'source'
                expect = ['rdi'] if placement and label != SAVE else []
                assert actual['different'] == expect
                if expect:
                    assert actual['restored_rdi'] == actual['live_rdi'] != actual['caller_rdi']
                totals[kind + '_frames'] += 1
                totals[kind + '_different'] += bool(expect)
                row = dict(view=kind, layout_eighths=eighths, placement=placement, input_eighths=case['input_eighths'],
                           source_rva=label, pc_rva=pc, **actual)
                if control is not None:
                    corrected = oracle.unwind(base, control, pc, state)
                    assert not corrected['different']
                    row['control_rdi'] = corrected['restored_rdi']
                    totals['control_frames'] += 1
                observations.append(row)

    check(frames['source'], BASES[0], BASES[0] + original.VirtualAddress + idx * 12, source_chain, 0, None)
    for output in frames['outputs']:
        e, placement = output['layout_eighths'], output['placement']
        meta = outputs[e, placement]
        primary = next(r for r in meta['runs'] if r['binding'] == 'original')
        assert primary['image_sha256'] == output['image_sha256']
        records = primary['records']
        hot = next(r['hot'] for r in records if r['function'] == FUNCTION)
        rows = sorted(r for record in records for r in (record['hot'], record['cold']) if r)
        hook = oracle.load_translation(rows, output, meta)
        try:
            base = BASES[1]
            sites = output['sites']
            lo = sites[str(SAVE)]['rva']
            hi = sites[str(RESTORE)]['rva'] + 1
            assert hot[0] <= lo < sites[str(BODY)]['rva'] < hi <= hot[1]
            # Counterfactual metadata only for the observed PCs. The control reuses the actual source save and emitted parent.
            control = base + DIRECTORY + 0x1000
            oracle.vm.mem_write(control, TRIPLE.pack(lo, hi, DIRECTORY + 0x100c) + raw + TRIPLE.pack(*hot))
            check(output, base, base + DIRECTORY + 12 * rows.index(hot), hot, placement, e, control)
        finally:
            oracle.vm.hook_del(hook)
    return dict(sha256=REFERENCE_SHA256, wine_ntdll_sha256=WINE_NTDLL, frames_sha256=frames_sha,
                totals=dict(totals), observations=observations,
                scope=['Wine 10 AMD64 RtlLookupFunctionEntry and RtlVirtualUnwind executed in a CPU model',
                       'Original PE directory and an in-memory directory populated with emitted runtime-function triples',
                       'Same captured machine states replayed with the source RDI save chained to the emitted hot row as a local control'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--wine', type=Path)
    parser.add_argument('--frames', type=Path)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    if args.wine or args.frames:
        if not args.wine or not args.frames:
            parser.error('--wine and --frames must be supplied together')
        states = args.frames.read_bytes()
        result = check_wine(args.wine, image, json.loads(states), digest(states))
    else:
        image.parse_data_directories(directories=[1])
        with TemporaryDirectory() as tmp:
            result = capture(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
