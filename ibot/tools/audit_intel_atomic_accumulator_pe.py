"""Check constant propagation and the full-width equality tested by Intel's linked retry loops."""

import argparse
from dataclasses import dataclass
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from . import audit_intel_atomic_retry_pe as atomic
from . import audit_intel_peek_cmpxchg_alternate as alternate
from . import audit_intel_profiled_table_addressing as f
from .audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes


WRITER = atomic.WRITER
MASK64 = (1 << 64) - 1
INITIALIZERS = ('xor', 'mov_eax', 'mov_rax_sign_extended', 'movabs_rax')
SCHEDULE = tuple(n % 4 for n in range(96))


@dataclass(frozen=True)
class Case:
    width: int
    init: str
    value: int
    compare_width: int
    outcome: str


CASES = (
    Case(32, 'mov_eax', 5, 0, 'direct'),
    Case(32, 'mov_eax', 0x80000000, 0, 'direct'),
    Case(64, 'mov_eax', 5, 0, 'direct'),
    Case(64, 'movabs_rax', -5, 0, 'direct'),
    Case(64, 'movabs_rax', -0x80000000, 0, 'direct'),
    Case(64, 'xor', 0, 64, 'rewrite'),
    Case(64, 'mov_eax', 5, 64, 'rewrite'),
    Case(64, 'mov_eax', 40000, 64, 'rewrite'),
    Case(64, 'movabs_rax', 0x7fffffff, 64, 'rewrite'),
    Case(32, 'mov_eax', 5, 32, 'full_register'),
    Case(32, 'xor', 0, 64, 'accumulator'),
    Case(64, 'mov_eax', 5, 32, 'accumulator'),
    Case(64, 'mov_rax_sign_extended', -5, 64, 'known_value'),
    Case(64, 'movabs_rax', -5, 64, 'immediate'),
    Case(64, 'mov_eax', 0x80000000, 0, 'narrowed'),
    Case(64, 'movabs_rax', 0x100000005, 0, 'narrowed'),
)


def compiled_comparison(p, section, vendor, owner):
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    stages = run_passes(p, vendor, context, instruction_shape(p, functions), settings=dict(DoPeekCmpxchg=1))
    order = stages['final_rank_order']
    p.vm.mem_map(p.output, (section.Misc_VirtualSize + 4095) & -4096, UC_PROT_READ | UC_PROT_WRITE)
    p.run(WRITER.DISPATCH_RETURN, WRITER.WRITER_RETURN)
    meta = p.output_metadata
    lo, hi = WRITER.vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi - lo))
    layout, _ = WRITER.relocation_rows(p, meta, 0xf0)
    external, _ = WRITER.relocation_rows(p, meta, 0xd8)
    linked = WRITER.relocate(p, meta, body, layout, external)
    records = WRITER.function_records(p, meta, len(body), {rva: rank for rank, rva in enumerate(order)})
    record, = (row for row in records['rows'] if row[0] == owner)
    low, high = record[3:5]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    rows = list(decoder.disasm(linked[low:high], low))
    compare, = (row for row in rows if atomic.access_kind(decoder, bytes(row.bytes), row.address) == 'peek')
    mem, imm = compare.operands
    assert (mem.size, mem.mem.index, mem.mem.segment, imm.type) == (8, 0, 0, capstone.x86.X86_OP_IMM)
    return f.compiler.sha(linked), compare


def check_operand(folder, instruction, source_value):
    encoded = bytes(instruction.bytes)
    peek_value = instruction.operands[1].imm & MASK64
    (folder/'linked-comparison.bin').write_bytes(encoded)
    runner = folder/'check-operand'
    subprocess.run(['cc', f'-DSOURCE_VALUE={source_value:#x}', f'-DPEEK_VALUE={peek_value:#x}',
                    '-o', runner, atomic.FIXTURES/'check_atomic_operand.S'], cwd=folder, check=True)
    equality = subprocess.run([runner], timeout=5).returncode
    assert source_value != peek_value and equality == 2
    return dict(bytes=encoded.hex(), memory_width=instruction.operands[0].size,
                source_value=hex(source_value), compared_value=hex(peek_value),
                cpu_equal_on_source_value=bool(equality & 1), cpu_equal_on_compared_value=bool(equality & 2))


def run_case(folder, vendor, module, raw, section, decoded, exports, wire, encoder, base, case, busy_mask):
    args = (folder, vendor, module, raw, section, decoded, exports, wire, encoder, base, case.width, True)
    runtime = dict(empty_value=case.value, busy_mask=busy_mask)
    if case.outcome == 'narrowed':
        # Compare the independent translation to Intel's disabled control and execute both images.
        control = atomic.compare(*args, None, sum(SCHEDULE), **runtime)
        p, source = atomic.compile_profile(vendor, module, raw, section, decoded, wire, encoder, base, 0)
        blocks, forms, order, _, decisions = f.predict(source, encoder, cmpxchg_threshold=0)
        assert not decisions['cmpxchg_rewrites']
        built, _ = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, p.output - base)
        assert f.compiler.sha(built[-1]) == control['linked_sha256']
        native_hash, cmp = compiled_comparison(p, section, vendor, exports['update_slot'])
        assert native_hash != control['linked_sha256']
        return dict(reconstruction='source_equality_preserved', intel_enabled_sha256=native_hash,
                    intel_comparison=check_operand(folder, cmp, case.value & MASK64), control=control)

    seen = []
    def watch(p):
        p.watch(tuple(alternate.STAGES), lambda vm, pc, size, site: seen.append(alternate.STAGES[site]))
    data = atomic.compare(*args, 0, sum(SCHEDULE), accumulator_eligible=case.outcome in ('rewrite', 'direct'),
                          observe_pass=watch, **runtime)
    expected = list(alternate.STAGES.values())
    assert seen == (expected[:expected.index(case.outcome)+1] if case.compare_width else [])
    return dict(reconstruction='matches_intel', separate_compare_checks=seen, comparison=data)


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results = []
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        encoder = f.build_encoder(folder)
        for case in CASES:
            for exit_first in (False, True):
                flags = (f'-DWIDTH={case.width}', '-DLOCKED=1', f'-DEXIT_FIRST={int(exit_first)}',
                         f'-DINITIALIZER={INITIALIZERS.index(case.init)}', f'-DEMPTY_VALUE={case.value}',
                         f'-DCOMPARE_WIDTH={case.compare_width}')
                module, raw, section, exports = f.compile_numerical_dll(
                    folder, cc, atomic.MODULE, atomic.FIXTURES/'profiled_atomic_retry.S', '', flags=flags,
                    preferred_base=f.BASES[0])
                decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                        section.VirtualAddress)
                busy_mask = (1 << (case.width - 1)) | 1
                calls = [(n, 0, atomic.expected(n, case.width)) for n in range(len(SCHEDULE))]
                trace_factory = lambda base: atomic.SlotTrace(base, case.width, SCHEDULE, empty_value=case.value,
                                                              busy_mask=busy_mask)
                wire, trace, _ = f.measure_profile(raw, module, exports, calls, filename=atomic.MODULE, trace_factory=trace_factory)
                for events, busy in zip(trace.completed, SCHEDULE, strict=True):
                    atomic.check_schedule(events, busy, 'locked', False)
                placements = []
                for base in f.BASES:
                    placements.append(run_case(folder, vendor, module, raw, section, decoded, exports, wire, encoder,
                                               base, case, busy_mask))
                    gc.collect()
                assert placements[0] == placements[1]
                results.append(dict(**vars(case), exit_first=exit_first, pe_sha256=f.compiler.sha(raw),
                                    profile_sha256=f.compiler.sha(wire), **placements[0]))
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, load_addresses=f.BASES, calls_per_profile=len(SCHEDULE),
                backedges_per_profile=sum(SCHEDULE), results=results,
                scope='Intel compiles with modeled Windows services. Linked routines run on x86-64. '
                      'For narrowed values the CPU executes the linked comparison in isolation and the preserved '
                      'control loop in full. Branch profiles and scheduled races use emulation.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
