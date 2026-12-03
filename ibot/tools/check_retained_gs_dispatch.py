"""Call Intel's original GS handler on frames captured from ordinary hot and cold solver code."""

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

from .audit_intel_ext_tsp_layout import DEFAULT_PARAMETERS
from .audit_intel_profiled_distance_score import EVIDENCE, solver_inputs
from .audit_intel_retained_execution import ExecutionProbe
from .audit_intel_retained_handler_layout import REFERENCE_SHA256, build_encoder, compare as original_layout
from .audit_intel_retained_stack_unwind import NAMES, TRIPLE, XMM, registers
from .check_guarded_stack_unwind import REGISTERS
from .check_prefetch_unwind import APP_STACK, CONTEXT, FRAME, MEMORY, PRESERVED, STOP, WINE_NTDLL
from .check_retained_handler_unwind import ARGS, WRAPPERS, HandlerUnwinder, section_rows


FUNCTION, HANDLER, GS_HELPER, COOKIE_CHECK, CHECK_RETURN = 0x86d560, 0x44fb68, 0x44fb08, 0x3bab10, 0x3bab24
COOKIE = 0x215bec0
SITES = (0x86d5de, 0x86d632, 0x86d840)
EXCEPTION, DISPATCHER, INPUT_CONTEXT = (MEMORY + offset for offset in (0x10000, 0x10100, 0x10300))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def capture_frames(image, source_end, workloads, positions, snapshots, *, code=None, placement=0):
    probe = ExecutionProbe(image, {FUNCTION: source_end}, positions, code=code, placement=placement)
    cookie, = struct.unpack('<Q', image.get_data(COOKIE, 8))
    assert probe.get(COOKIE, 'Q') == (cookie,)
    caller, samples = [], {}
    def observe(vm, pc, size, label):
        sp = vm.reg_read(reg.UC_X86_REG_RSP)
        if label == FUNCTION:
            caller[:] = (sp + 8, probe.get(sp, 'Q')[0], *registers(vm))
            return
        if label in samples:
            return
        assert caller and 0 < caller[0] - sp < 0x200
        raw = bytes(vm.mem_read(sp, caller[0] + 0x40 - sp))
        frame = dict(rsp=sp, caller=list(caller), live=list(registers(vm)), stack=raw.hex())
        key = sha(json.dumps(frame, separators=(',', ':')).encode())
        assert snapshots.setdefault(key, frame) == frame
        samples[label] = key
    for label, offset in positions.items():
        pc = placement + offset
        probe.machine.hook_add(UC_HOOK_CODE, observe, user_data=label, begin=pc, end=pc)
    cases = []
    for eighths, graph, expected in workloads:
        samples.clear()
        caller.clear()
        result = probe.run_input(graph, DEFAULT_PARAMETERS)
        assert tuple(result.order) == tuple(expected) and set(samples) == set(SITES)
        cases.append(dict(input_eighths=eighths, frames=dict(samples)))
    return cases


class DispatchProbe(HandlerUnwinder):
    def install_handler(self, image, base):
        for start, end in ((GS_HELPER, HANDLER + 0x1d), (COOKIE_CHECK, COOKIE_CHECK + 0x30), (COOKIE, COOKIE + 8)):
            self.write_region(base + start, image.get_data(start, end - start))

    def dispatch(self, phase, image_base, pc, table, frame, handler, language):
        vm = self.vm
        # The wrappers forward these documented ABI fields. Wine produced the handler, language data and frame.
        flags = 2 if phase == 'unwind' else 0
        vm.mem_write(EXCEPTION, bytes(0x98))
        vm.mem_write(EXCEPTION, struct.pack('<IIQQI', 0xe0420001, flags, 0, pc, 0))
        vm.mem_write(DISPATCHER, struct.pack('<9QII', pc, image_base, table, frame, 0, CONTEXT, handler, language, 0, 0, 0))
        self.put(APP_STACK, STOP)
        self.put(APP_STACK + 0x28, handler)
        vm.reg_write(reg.UC_X86_REG_RSP, APP_STACK)
        for rn, val in zip(ARGS, (EXCEPTION, frame, INPUT_CONTEXT, DISPATCHER), strict=True):
            vm.reg_write(rn, val)
        before = registers(vm)
        self.visits.clear()
        vm.ctl_flush_tb()
        vm.emu_start(self.wine_base + WRAPPERS[phase][0], STOP, count=200)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == STOP and vm.reg_read(reg.UC_X86_REG_RSP) == APP_STACK + 8
        assert registers(vm) == before and tuple(self.visits) == (HANDLER, GS_HELPER, COOKIE_CHECK, CHECK_RETURN)
        disposition = vm.reg_read(reg.UC_X86_REG_RAX)
        assert disposition == 1
        return disposition

    def observe_handler(self, base):
        self.visits = []
        def entered(vm, pc, size, rva):
            self.visits.append(rva)
        for rva in (HANDLER, GS_HELPER, COOKIE_CHECK, CHECK_RETURN):
            self.vm.hook_add(UC_HOOK_CODE, entered, user_data=rva, begin=base + rva, end=base + rva)

    def measure(self, image_base, pc, row, snapshot, expected_handler, expected_language):
        sp, regs = snapshot['rsp'], snapshot['live']
        stack = bytes.fromhex(snapshot['stack'])
        self.write_region(sp, stack)
        self.vm.mem_write(INPUT_CONTEXT, bytes(0x500))
        self.vm.mem_write(INPUT_CONTEXT + 0x30, struct.pack('<I', 0x10000b))
        for off, val in zip((0x98, 0xf8, *PRESERVED), (sp, pc, *regs[:len(REGISTERS)]), strict=True):
            self.put(INPUT_CONTEXT + off, val)
        self.xmm = regs[len(REGISTERS):]
        self.vm.mem_write(INPUT_CONTEXT + 0x200, b''.join(v.to_bytes(16, 'little') for v in self.xmm))
        results = []
        for phase, handler_type in (('search', 1), ('unwind', 2)):
            (rsp, rip, gprs), handler, language = self.unwind_with_handler(image_base, row, pc, sp, regs[:len(REGISTERS)], handler_type)
            frame = self.word(FRAME)
            assert (handler, language, frame) == (expected_handler, expected_language, sp)
            vector = self.vm.mem_read(CONTEXT + 0x200, 16 * len(XMM))
            restored = (rsp, rip, *gprs, *(int.from_bytes(vector[i:i+16], 'little') for i in range(0, len(vector), 16)))
            different = [k for k, want, got in zip(NAMES, snapshot['caller'], restored, strict=True) if want != got]
            disposition = self.dispatch(phase, image_base, pc, row, frame, handler, language)
            assert bytes(self.vm.mem_read(sp, len(stack))) == stack
            results.append((disposition, different))
        assert results[0] == results[1]
        return dict(disposition=results[0][0], different_registers=results[0][1])


def measure_view(probe, image, base, table_base, positions, cases, snapshots, handler, language, words, totals, kind):
    probe.install_handler(image, base)
    probe.observe_handler(base)
    assert tuple(words) == struct.unpack('<3I', probe.vm.mem_read(language, 12))
    sites = {}
    for label in SITES:
        pc = base + positions[label]
        row = probe.find_row(pc, table_base)
        assert row
        record = TRIPLE.unpack(probe.vm.mem_read(row, TRIPLE.size))
        assert record[0] <= pc - table_base < record[1]
        outcomes = []
        for case in cases:
            key = case['frames'][label]
            result = probe.measure(table_base, pc, row, snapshots[key], handler, language)
            totals[kind + '_dispatches'] += 2
            totals[kind + ('_caller_different' if result['different_registers'] else '_caller_exact')] += 2
            outcomes.append(dict(input_eighths=case['input_eighths'], frame=key, **result))
        sites[label] = dict(pc_rva=pc - base, table_row=record, results=outcomes)
    return dict(lookup_base=table_base, handler_rva=handler - base, language_offset=language - table_base, sites=sites)


def compare(wine, image, encoder):
    intake = json.loads((EVIDENCE / 'retained-unwind-intake.json').read_bytes())
    assert intake['sha256'] == REFERENCE_SHA256
    owner = intake['indexed_objects'][str(FUNCTION)]
    sources = intake['sources'][str(FUNCTION)]
    assert owner['kind'] == 4 and owner['handler'] == HANDLER
    words = owner['language_words']
    workloads = list(solver_inputs(image))
    snapshots, totals = {}, Counter()
    source_positions = {i: i for i in (FUNCTION, *SITES)}
    source_cases = capture_frames(image, owner['end'], workloads, source_positions, snapshots)
    source_probe = DispatchProbe(wine)
    base = image.OPTIONAL_HEADER.ImageBase
    source_probe.load_source_handler(image, base, HANDLER)
    for source in sources:
        begin, end, unwind = (source[k] for k in ('begin', 'end', 'unwind'))
        source_probe.write_region(base + begin, image.get_data(begin, end - begin))
        source_probe.write_region(base + unwind, image.get_data(unwind, 80))
    source = measure_view(source_probe, image, base, base, source_positions, source_cases, snapshots,
                          base + HANDLER, base + sources[0]['language_data'], words, totals, 'source')
    outputs, placed_frames = [], {}
    def placed(case, placement, base, static, payload, ranges, details):
        positions = {b['label']: b['offset'] for b in case['blocks'] if b['function'] == FUNCTION and b['label'] in source_positions}
        fragments = {b['label']: b['fragment'] for b in case['blocks'] if b['label'] in SITES}
        assert set(positions) == set(source_positions) and tuple(fragments[s] for s in SITES) == (0, 1, 1)
        code = payload[:details['previous_cold_end']]
        key = case['eighths'], placement, sha(code)
        if key not in placed_frames:
            placed_frames[key] = capture_frames(image, owner['end'], workloads, positions, snapshots, code=code, placement=placement)
            assert placed_frames[key] == source_cases
        probe = DispatchProbe(wine)
        probe.load_section(image, base, placement, static, payload, section_rows(payload, ranges))
        table_base = base if static else base + placement
        view = measure_view(probe, image, base, table_base, {k: placement + off for k, off in positions.items()},
                            placed_frames[key], snapshots, base + details['entry_rva'],
                            base + placement + details['handler_word_offset'] + 4, words, totals, 'static' if static else 'runtime')
        outputs.append(dict(eighths=case['eighths'], placement_rva=placement, static=static, image_sha256=sha(payload), **view))
    layout = original_layout(image, encoder, after_relocation=placed)
    reference = (EVIDENCE / 'retained-handler-layout.json').read_bytes()
    assert json.loads(json.dumps(layout)) == json.loads(reference)
    return dict(sha256=REFERENCE_SHA256, wine_sha256=WINE_NTDLL, layout_sha256=sha(reference), owner_rva=FUNCTION,
                source_handler_rva=HANDLER, language_words=words, handler_visits=[HANDLER, GS_HELPER, COOKIE_CHECK, CHECK_RETURN],
                register_order=NAMES, snapshots=snapshots, source=source, outputs=outputs, totals=dict(totals),
                scope=['Three live instruction-boundary snapshots per ordinary solver workload, using the packaged cookie and an untouched solver stack',
                       'Both Wine handler masks and dispatch wrappers, with exception record and dispatcher fields assembled by the fixture',
                       'Source code and both native relocation modes run the original Intel GS language handler and validator to normal return',
                       'The exception context includes the nonvolatile state under test. Each comparison reports the caller restored by Wine separately',
                       'Wine 10 AMD64 and CPU emulation. Kernel exception delivery and Microsoft Windows dispatch are outside this replay'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--wine', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    raw = args.dll.read_bytes()
    if sha(raw) != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temp:
        result = compare(args.wine, image, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
