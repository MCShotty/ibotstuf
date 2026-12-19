"""Compare register tail calls, unresolved jumps and signed switches on Windows AMD64 PEs."""

import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import U64_MAX
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import INDEX_REGISTER, TableRelativeSwitch, build
from .register_tail_order import observe_inline_order, observe_profiled_register_tail
from .zlib_workload import BranchTrace


NAME = 'register-tail.dll'
FIXTURES = Path(__file__).with_name('fixtures')
SWITCH_RESULTS = (19, 31, 47, 59)


def compile_fixture(directory, cc, *, guarded, framed, call_adjust, restore_first=None, profile_indirect=False,
                    executable=False):
    path = directory / ('preset-numerics.exe' if executable else NAME)
    flags = ['-fno-omit-frame-pointer'] if framed else []
    fixtures = [FIXTURES / 'register_tail.c']
    if restore_first is not None:
        flags.extend(('-DCFG_ORDER_CONTROL', f'-DRESTORE_FIRST={int(restore_first)}'))
        fixtures.append(FIXTURES / 'register_tail_cfg_order.S')
    if profile_indirect:
        flags.append('-DPROFILE_INDIRECT_DISPATCH=1')
    fixtures.append(FIXTURES / 'register_tail_switch.S')
    link_mode = [] if executable else ['-shared']
    subprocess.run([cc, '-O2', *link_mode, '-nostdlib', f'-DGUARDED={int(guarded)}',
                    f'-DRESTORE_REGISTER={int(framed)}', f'-DCALL_ADJUST={int(call_adjust)}', *flags,
                    '-Wl,--entry,tail_driver,--image-base,0x240000000,--no-insert-timestamp,--strip-all,--export-all-symbols',
                    '-o', path, *fixtures], check=True)
    raw = path.read_bytes()
    module = pefile.PE(data=raw)
    text, = (section for section in module.sections if section.IMAGE_SCN_MEM_EXECUTE)
    exports = {symbol.name.decode().removeprefix('tail_'): symbol.address
               for symbol in module.DIRECTORY_ENTRY_EXPORT.symbols}
    expected = {'driver', 'dispatch', 'low', 'high', 'switch'}
    if profile_indirect:
        expected.update(('complete', 'invoke'))
    assert exports.keys() == expected
    assert module.OPTIONAL_HEADER.AddressOfEntryPoint == exports['driver']
    return module, raw, text, exports


def callback_result(choose, argument):
    return ((argument * 5 - 9) ^ 23) if choose else ((argument * 3 + 5) ^ 17)


def workload(*, guarded, cold, framed, call_adjust, profile_indirect=False):
    rows = []
    for index in range(96):
        choose = int(index % 5 != 0)
        negative = cold or (guarded and (index % 4 != 0 if framed else index % 7 == 0))
        value = -index - 1 if negative else index
        if guarded and value < 0:
            result = value + 2
        else:
            arg = ((value * 3 + 5) ^ 42) if call_adjust else value + 1
            result = callback_result(choose, arg)
        if profile_indirect:
            second = result if value & 3 else callback_result(choose, value + 2)
            result += second + 1
        rows.append((choose, value, (result + SWITCH_RESULTS[value & 3]) & 0xffffffff))
    return rows


def execute(raw, base, entry, inputs, *, trace=None, linked=b'', output=0):
    module = pefile.PE(data=raw)
    guest = Uc(UC_ARCH_X86, UC_MODE_64)
    guest.mem_map(base, module.OPTIONAL_HEADER.SizeOfImage)
    guest.mem_write(base, module.get_memory_mapped_image(ImageBase=base))
    if linked:
        guest.mem_map(base + output, (len(linked) + 4095) & -4096)
        guest.mem_write(base + output, linked)
    stop = 0x33330000
    sp = stop + 0x8008
    guest.mem_map(stop, 0x10000)
    guest.mem_write(sp, struct.pack('<Q', stop))
    visits = Counter()

    def observe(vm, pc, size, _):
        visits['linked' if linked and pc >= base + output else 'source'] += 1
        if trace is not None:
            trace.observe(vm, pc, size)

    guest.hook_add(UC_HOOK_CODE, observe)
    results = []
    for choose, value, expected in inputs:
        guest.reg_write(x.UC_X86_REG_RSP, sp)
        guest.reg_write(x.UC_X86_REG_ECX, choose)
        guest.reg_write(x.UC_X86_REG_EDX, value & 0xffffffff)
        guest.emu_start(base + entry, stop, count=200)
        result = guest.reg_read(x.UC_X86_REG_EAX)
        assert (guest.reg_read(x.UC_X86_REG_RIP), guest.reg_read(x.UC_X86_REG_RSP), result) == (stop, sp + 8, expected)
        results.append(result)
        if trace is not None:
            trace.leave()
    return dict(checked_returns=len(results), returns_sha256=z.sha(struct.pack(f'<{len(results)}I', *results)),
                instructions=dict(visits))


def normalized_targets(source, row, loaded):
    return [(source.symbols[entry.symbol].function if entry.symbol else entry.address - loaded,
             'function' if entry.symbol else 'source', entry.count, entry.misses)
            for entry in source.profile_entries(row)]


def measure_profile(raw, module, exports, inputs, *, filename=NAME, trace_factory=BranchTrace):
    base = module.OPTIONAL_HEADER.ImageBase
    trace = trace_factory(base)
    measured = execute(raw, base, exports['driver'], inputs, trace=trace)
    branches = [(src, dst, n, 0) for (src, dst), n in sorted(trace.branches.items())]
    ranges = [(src, end, n) for (src, end), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), branches, ranges)
    return wire, trace, dict(measured=measured, branches=branches, ranges=ranges)


def compare(image, module, raw, text, decoded, exports, wire, trace, inputs, tool, loaded, *, guarded, framed, call_adjust):
    source = build(module, text, decoded, wire, tool, loaded)
    machine, native, _ = z.initialize_compiler(image, module, raw, text, wire, decoded, loaded, filename=NAME)
    assert source.evidence['candidates'] == native['scan']['candidates']
    assert source.evidence['admitted'] == native['workers']['admitted']
    assert source.evidence['selected'] == native['filters']['frequency_retained']
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    hf_sort = observe_profiled_register_tail(machine) if call_adjust else None
    inline_order = observe_inline_order(machine) if call_adjust else None

    extents = dict(exception_function_extents(module, text))
    owner = exports['dispatch']
    dispatch = source.functions[owner]
    block, = (b for b in dispatch.blocks if b.dynamic_branch)
    jump = block.code[-1]
    restored = framed or call_adjust
    tail = not guarded or restored
    assert owner <= jump.location < extents[owner] and not block.successors
    assert jump.opcode == ('JMP32r' if tail else 'JMP64r') and dispatch.translatable == tail
    assert annotation_value(jump, 4) == (1 if tail else None) and annotation_value(jump, INDEX_REGISTER) is None
    assert (len(dispatch.blocks) == 1) == (not guarded)
    frame_restore = [row.opcode for row in block.code if row.opcode in ('POP64r', 'LEAVE64')]
    assert bool(frame_restore) == restored
    samples = {dst: n for (pc, dst), n in trace.branches.items() if pc == jump.location}
    assert set(samples) <= {exports['low'], exports['high']}
    targets = normalized_targets(source, jump, loaded)
    assert targets == [(dst, 'function' if dst in source.functions else 'source', n, 0)
                       for dst, n in sorted(samples.items())]
    assert dispatch.count == len(inputs) and dispatch.blocks[0].count == len(inputs)
    assert all((b.count == U64_MAX) != tail for b in dispatch.blocks[1:])

    switch, = source.image_switches.values()
    assert isinstance(switch, TableRelativeSwitch) and len(switch.targets) == 3
    assert source.discovery['retained_table_jumps'] == native['compiler']['retained_table_jumps'] == [switch.jump]
    table, = native['compiler']['tables_after_frequency']
    assert table['owner'] == exports['switch'] and table['relative_base_rva'] == switch.address
    switch_block, = (b for b in source.functions[table['owner']].blocks if b.dynamic_branch)
    switch_jump = switch_block.code[-1]
    assert switch_jump.opcode == 'JMP64r' and annotation_value(switch_jump, 4) is None
    assert annotation_value(switch_jump, INDEX_REGISTER) == switch.jump
    assert tuple(edge.target for edge in switch_block.successors) == switch.targets
    recorded_edges = [(e.target, e.samples, e.misses) for e in switch_block.successors]
    assert normalized_targets(source, switch_jump, loaded) == [(dst, 'source', n, m) for dst, n, m in recorded_edges]

    predicted_visits = []
    predicted = predict(source, tool, observe_inline_order=predicted_visits.extend)
    blocks, forms, order, _, _ = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    result = verify_native_prediction(machine, image, module, text, predicted, built, ranges)
    linked_entry = output + ranges[exports['driver']][0][0]
    execution = execute(raw, loaded, linked_entry, inputs, linked=built[-1], output=output)
    receipt = dict(selected=sorted(source.functions), dispatch_rva=owner, dispatch_end=extents[owner],
                   jump_rva=jump.location, opcode=jump.opcode, tail_call=tail, complete_cfg=dispatch.translatable,
                   block_counts=[(b.label, None if b.count == U64_MAX else b.count) for b in dispatch.blocks],
                   dynamic_branch=block.dynamic_branch, successors=[], frame_restore=frame_restore, target_profile=targets,
                   signed_switch=dict(jump=switch.jump, address=switch.address, targets=recorded_edges),
                   native_passes=len(result['stages']) - 1, function_order=result['function_order'],
                   linked_sha256=result['linked_sha256'], execution=execution)
    if hf_sort is not None:
        assert (owner, exports['high']) in inline_order['edges']
        assert inline_order['visits'] == predicted_visits
        receipt['native_inliner'] = inline_order
        assert hf_sort.keys() == {'before', 'after', 'calls', 'nodes'}
        assert dict(caller=owner, callee=exports['high'], samples=65, offset=31) in hf_sort['calls']
        assert all(rank is None for rank in hf_sort['before'].values())
        assert tuple(sorted(hf_sort['after'], key=hf_sort['after'].get)) == result['function_order']
        receipt['native_hf_sort'] = hf_sort
    return receipt


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    cases = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        for guarded, framed, call_adjust in ((False, False, False), (True, False, False), (True, True, False), (True, False, True)):
            module, raw, text, exports = compile_fixture(directory, cc, guarded=guarded, framed=framed,
                                                         call_adjust=call_adjust)
            decoded = z.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
            for cold in ((False, True) if guarded and not (framed or call_adjust) else (False,)):
                inputs = workload(guarded=guarded, framed=framed, call_adjust=call_adjust, cold=cold)
                wire, trace, profile = measure_profile(raw, module, exports, inputs)
                runs = []
                for loaded in z.BASES:
                    runs.append(compare(image, module, raw, text, decoded, exports, wire, trace, inputs, tool, loaded,
                                        guarded=guarded, framed=framed, call_adjust=call_adjust))
                    gc.collect()
                assert runs[0] == runs[1]
                row = runs[0]
                assert row['execution']['returns_sha256'] == profile['measured']['returns_sha256']
                assert bool(row['target_profile']) != cold
                if not guarded:
                    assert [entry[1:3] for entry in row['target_profile']] == [('source', 20), ('function', 76)]
                if call_adjust:
                    label = 'epilogue_with_call'
                elif framed:
                    label = 'epilogue'
                else:
                    label = 'cold_guarded' if cold else 'guarded' if guarded else 'single_block'
                cases[label] = dict(module_sha256=z.sha(raw), exports=exports, profile_sha256=z.sha(wire), **profile, **row)
    compiler = subprocess.check_output([cc, '--version'], text=True).splitlines()[0]
    return dict(dll_sha256=z.REFERENCE_SHA256, compiler=compiler, llvm_version=llvm, load_addresses=z.BASES, cases=cases,
                scope='Profiles and return values come from x86-64 emulation of ordinary Windows x64 calls.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
