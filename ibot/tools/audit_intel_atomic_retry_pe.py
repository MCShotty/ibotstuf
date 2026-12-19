"""Compare the optional lock-loop pass in the Windows PE compiler against a decoded reconstruction."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import x86_const as x

from . import audit_intel_peek_cmpxchg_profile_gate as gate
from . import audit_intel_peek_cmpxchg_rewrite as rewrite
from . import audit_intel_profiled_table_addressing as f
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction


MODULE = 'atomic-retry.dll'
FIXTURES = Path(__file__).with_name('fixtures')
CHECKS = (*range(32), *range(0x7ffffffc, 0x80000004), *range(0xfffffff8, 0x100000000))
WRITER = f.compiler.writer


def expected(n, width):
    desired = ((3*n + 7) & 0xffffffff) + 13
    return ((desired & ((1 << width) - 1)) + desired + 9) & 0xffffffff


def access_kind(decoder, data, pc):
    insn = next(decoder.disasm(data, pc, count=1))
    if insn.mnemonic in ('lock cmpxchg', 'cmpxchg', 'cmp') and insn.operands[0].type == capstone.x86.X86_OP_MEM:
        assert insn.reg_name(insn.operands[0].mem.base) == 'rcx' and insn.operands[0].mem.disp == 0
        return {'lock cmpxchg': 'locked', 'cmpxchg': 'plain', 'cmp': 'peek'}[insn.mnemonic]
    return None


class SlotTrace(f.InstructionPaths):
    """Schedule competing writes to the fixture's local slot before each observed access."""

    def __init__(self, base, width, schedule, *, empty_value=0, busy_mask=None):
        super().__init__(base)
        self.width, self.schedule = width, schedule
        self.empty = empty_value & ((1 << width) - 1)
        self.busy = self.empty ^ (1 << (width - 1) if busy_mask is None else busy_mask)
        self.kinds, self.accesses, self.completed = {}, [], []

    def observe(self, vm, pc, size):
        if pc not in self.kinds:
            self.kinds[pc] = access_kind(self.decode, bytes(vm.mem_read(pc, size)), pc)
        kind = self.kinds[pc]
        if kind:
            busy_reads = self.schedule[len(self.completed)]
            if busy_reads is None:
                # The competing writer takes the slot between a free peek and the first attempted update.
                busy = ('locked' not in self.accesses and kind != 'peek') or self.accesses[-1:] == ['locked'] and kind == 'peek'
                if kind == 'plain':
                    busy = not self.accesses
            else:
                busy = len(self.accesses) < busy_reads
            value = self.busy if busy else self.empty
            vm.mem_write(vm.reg_read(x.UC_X86_REG_RCX), value.to_bytes(self.width//8, 'little'))
            self.accesses.append(kind)
        super().observe(vm, pc, size)

    def leave(self):
        super().leave()
        self.completed.append(tuple(self.accesses))
        self.accesses.clear()


def check_schedule(events, busy_reads, exchange, transformed):
    if busy_reads is None:
        expected_events = ('peek', exchange, 'peek', 'peek', exchange) if transformed else (exchange, exchange)
    else:
        expected_events = ('peek',)*(busy_reads+1) + (exchange,) if transformed else (exchange,)*(busy_reads+1)
    assert events == expected_events, (events, expected_events)


class RetryCompiler(WRITER.ModuleCompiler):
    def __init__(self, vendor, module, raw, base, threshold):
        super().__init__(vendor, module, raw, base, filename=MODULE)
        self.threshold = threshold

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        value, = self.get(options + 0x1a8, 'Q')
        assert self.get(value + 0x30, 'I') == (0,) and self.get(self.base + gate.MIN_COUNT, 'I') == (0,)
        self.put(value + 0x30, 'I', int(self.threshold is not None))
        self.put(self.base + gate.MIN_COUNT, 'I', self.threshold or 0)


def host_contention(folder, mapped, base, original, translated, width, empty_value):
    (folder/'atomic-image.bin').write_bytes(mapped)
    (folder/'atomic.S').write_text('\n'.join((
        '.section .atomic_code,"ax",@progbits', 'atomic_image:', '.incbin "atomic-image.bin"',
        '.section .rodata', '.balign 8', '.globl update_entries', 'update_entries:',
        f'.quad atomic_image+{original}, atomic_image+{translated}', '.section .note.GNU-stack,"",@progbits', '')))
    runner = folder/'contention'
    empty = empty_value & ((1 << width) - 1)
    subprocess.run(['cc', '-O2', '-pthread', '-no-pie', f'-DWIDTH={width}', f'-DEMPTY_VALUE={empty:#x}ULL',
                    f'-Wl,--section-start,.atomic_code={base:#x}',
                    '-o', runner, 'atomic.S', FIXTURES/'check_atomic_retry.c'], cwd=folder, check=True)
    result = subprocess.run([runner], stdout=subprocess.PIPE, check=True, timeout=30)
    assert int(result.stdout) == 64
    return dict(threads_per_round=4, rounds_per_image=8, source_and_translated_handoffs=64)


def execution(folder, raw, base, linked, out, ranges, exports, width, locked, transformed, *, empty_value=0, busy_mask=None):
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base).ljust(out, b'\0') + linked
    entries = [exports['driver'], out + ranges[exports['driver']][0][0]]
    exchange = 'locked' if locked else 'plain'
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    kinds, hardware, scheduled = {}, {}, {}
    for translated, entry in enumerate(entries):
        variant = 'translated' if translated else 'source'
        changed = bool(translated and transformed)
        results = trace_integer_calls(folder, mapped, [(entry,n) for n in CHECKS], fixture_base=base)
        visits = Counter()
        for n, (value, path) in zip(CHECKS, results, strict=True):
            assert value == expected(n, width)
            for pc in path:
                if pc not in kinds:
                    kinds[pc] = access_kind(decoder, mapped[pc:pc+15], pc)
            events = tuple(kinds[pc] for pc in path if kinds[pc])
            check_schedule(events, 0, exchange, changed)
            visits.update(events)
        hardware[variant] = dict(visits)
        patterns = (0, 1, 7, None)
        trace = SlotTrace(base, width, patterns, empty_value=empty_value, busy_mask=busy_mask)
        calls = [(n, 0, expected(n, width)) for n in (0, 1, 0xffffffff, 0x80000003)]
        f.execute(raw, base, entry, calls, trace=trace, linked=linked if translated else None, output=out)
        for events, busy in zip(trace.completed, patterns, strict=True):
            check_schedule(events, busy, exchange, changed)
        scheduled[variant] = trace.completed
    threaded = host_contention(folder, mapped, base, exports['update_slot'], out + ranges[exports['update_slot']][0][0],
                               width, empty_value) if locked and width in (32, 64) else None
    return dict(hardware_pairs=len(CHECKS), hardware_accesses=hardware, scheduled_accesses=scheduled, contention=threaded)


def compile_profile(vendor, module, raw, section, decoded, wire, encoder, base, threshold):
    prior = f.compiler.replay(vendor, module, section, wire, decoded, base, filename=MODULE)
    p = RetryCompiler(vendor, module, raw, base, threshold)
    WRITER.initialize_handler_cache(p, vendor)
    WRITER.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    source = f.build(module, section, decoded, wire, encoder, base)
    f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
    return p, source


def compare(folder, vendor, module, raw, section, decoded, exports, wire, encoder, base,
            width, locked, threshold, retries, *, accumulator_eligible=True, empty_value=0, busy_mask=None,
            observe_pass=None):
    p, source = compile_profile(vendor, module, raw, section, decoded, wire, encoder, base, threshold)
    if observe_pass is not None:
        observe_pass(p)
    predicted = f.predict(source, encoder, cmpxchg_threshold=threshold)
    blocks, forms, order, _, decisions = predicted
    out = p.output - base
    built, ranges = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, out)
    context, = p.get(FRAME + 0x820, 'Q')
    counts, admitted, rewritten = [], [], []
    def observe(vm, pc, size, site):
        if site == gate.CHECK:
            loop, = p.get(vm.reg_read(x.UC_X86_REG_R13), 'Q')
            counts.append(p.get(loop + 0x98, 'Q')[0])
        elif site == gate.ADMITTED:
            admitted.append(site)
        else:
            rewritten.append(site)
    p.watch((gate.CHECK, gate.ADMITTED, rewrite.WORKER), observe)
    mode = dict(DoPeekCmpxchg=int(threshold is not None))
    passes = run_passes(p, vendor, context, instruction_shape(p, binary_functions(p, context)), settings=mode)
    enters_gate = locked and width in (32, 64) and threshold is not None
    profiled = enters_gate and retries >= threshold
    transformed = profiled and accumulator_eligible
    assert counts == ([retries] if enters_gate else []) and len(admitted) == int(profiled)
    assert len(rewritten) == int(transformed)
    decisions = decisions.get('cmpxchg_rewrites', ())
    assert [(r, n) for r, _, _, _, n in decisions] == ([(exports['update_slot'], retries)] if transformed else [])
    verified = verify_native_prediction(p, vendor, module, section, predicted, built, ranges,
                                        settings=mode, observed_passes=passes)
    return dict(backedges_at_gate=counts, transformed=transformed, pass_names=[s['name'] for s in passes['passes']],
                worker_rva=exports['update_slot'], functions=order, linked_sha256=verified['linked_sha256'],
                writer=verified['writer'], execution=execution(folder, raw, base, built[-1], out, ranges, exports,
                                                               width, locked, transformed, empty_value=empty_value,
                                                               busy_mask=busy_mask))


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results = []
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        encoder = f.build_encoder(folder)
        for width, locked, exit_first in ((32, True, False), (64, True, False), (32, True, True), (64, True, True),
                                           (8, True, False), (16, True, False), (32, False, False)):
            flags = (f'-DWIDTH={width}', f'-DLOCKED={int(locked)}', f'-DEXIT_FIRST={int(exit_first)}')
            module, raw, section, exports = f.compile_numerical_dll(folder, cc, MODULE, FIXTURES/'profiled_atomic_retry.S',
                                                                     '', flags=flags, preferred_base=f.BASES[0])
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            learning = {}
            for name, schedule in (('quiet', (0,)*96), ('busy', tuple(i%4 for i in range(96)))):
                calls = [(n, 0, expected(n, width)) for n in range(96)]
                wire, trace, _ = f.measure_profile(raw, module, exports, calls, filename=MODULE,
                                                    trace_factory=lambda base: SlotTrace(base, width, schedule))
                for events, busy in zip(trace.completed, schedule, strict=True):
                    check_schedule(events, busy, 'locked' if locked else 'plain', False)
                learning[name] = wire, sum(schedule)
            trials = (('busy', None), ('quiet', 0), ('quiet', 1), ('busy', 144), ('busy', 145))
            if not locked or width < 32:
                trials = (('busy', 0),)
            for name, threshold in trials:
                wire, retries = learning[name]
                placements = []
                for base in f.BASES:
                    placements.append(compare(folder, vendor, module, raw, section, decoded, exports, wire, encoder, base,
                                              width, locked, threshold, retries))
                    gc.collect()
                assert placements[0] == placements[1]
                results.append(dict(width=width, locked=locked, exit_first=exit_first, pe_sha256=f.compiler.sha(raw),
                                    profile=name, profile_sha256=f.compiler.sha(wire), scheduled_retries=retries,
                                    threshold=threshold, **placements[0]))
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, load_addresses=f.BASES, results=results,
                scope='Direct zero-accumulator retry loops from ordinary PEs. Intel compiles under modeled Windows services. '
                      'The CPU runs the source and translated entries, including concurrent publishers on one word. '
                      'The branch profiles and controlled access schedules use emulation.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
