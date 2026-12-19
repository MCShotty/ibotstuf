"""Compare Intel's optional forward vectorizer on a measured, linked Windows PE."""

import argparse
from collections import Counter
from functools import partial
import gc
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import x86_const as x86

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.decoded_module import remove_decoded_nops
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.x86_shortening import prime_operand_count
from . import audit_intel_competing_read_loops as competing
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_compiled_vectorizer_admission import SOURCE as KERNELS, compile_image, decode_graph
from .audit_intel_indexed_vectorizer_filter import RETURNS as FILTERS
from .audit_intel_pass_dispatch import observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_module_discovery import independent_decode
from .audit_package_mono_optimization_passes import FRAME, block_vector, run_passes
from .check_profiled_scalar_image import require_avx_host
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder, register_aliases
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .vector_read_paths import check_paths
from .vector_read_profile import verify_source_profile


FIXTURE = Path(__file__).with_name('fixtures') / 'vectorizer_read_pe.S'
MODULE = 'vectorizer-read.dll'
WORKLOAD = ((0, 0, 0, 16), (64, 16, 16, 96), (32, 16, 16, 32))
PASS, SETTING, SLOT = 'AngelFireVect', 'DoVect', 0x190
CALL, RETURN = 0x17659A, 0x17659D
LOWER, PLAN, LOWER_RETURN, CLEAR_PLAN = 0x346770, 0x34685F, 0x347D82, 0x347D8B
STACK_ALIGNMENT = 0x21D5B28
FRAME_CALLS = {0x8522F2: 'save', 0x85242B: 'save', 0x85279D: 'restore', 0x852D42: 'restore'}


def observe_stack_option(dll, image):
    rows, ranges = observe_instruction_ranges(dll, image, {
        'initialize_register_save_alignment': (0x232226, 0x23227F),
        'align_stack_for_each_save': (0x852418, 0x852430),
        'recover_stack_after_each_restore': (0x852D2F, 0x852D47),
        'calculate_frame_padding': (0x852F44, 0x852F98),
        'read_first_integer_candidate': (0x853034, 0x85303D),
        'skip_saved_integer_candidate': (0x853060, 0x8530A7),
    })
    name = image.get_string_at_rva(rip_target(rows[0x232226], 1)).decode()
    assert name == 'ibt-vec-save-restore-align-stack'
    assert rows[0x232274].operands[1].imm == 1
    assert all(rip_target(rows[site], 0) == STACK_ALIGNMENT for site in (0x232274, 0x852418, 0x852D2F))
    assert rows[0x85242B].op_str == '0x852f20' and rows[0x852D42].op_str == '0x8531d0'
    assert (rows[0x852F90].op_str, rows[0x852F95].op_str) == ('edi', 'edi, 0xf')
    assert (rows[0x853034].mnemonic, rows[0x853034].op_str) == ('bsf', 'rbx, r8')
    assert rows[0x85306F].op_str == 'qword ptr [rax + 0x668]' and rows[0x853082].op_str == '0x3b8340'
    return dict(name=name, default=1, option_rva=STACK_ALIGNMENT, ranges=ranges)


def compile_pe(directory, cc, *, defines=()):
    objects = ['kernels-win.o', 'leaf-win.o']
    subprocess.run([cc, '-mavx2', '-mfma', '-O2', '-fno-tree-vectorize', '-DHELPER_LOADS=16',
                    '-fno-ident', '-c', KERNELS, '-o', objects[0]], cwd=directory, check=True)
    subprocess.run(['objcopy', '--globalize-symbol=twice', *objects], cwd=directory, check=True)
    subprocess.run([cc, '-shared', '-nostdlib', '-Wl,--entry,read_both,--image-base,0x240000000',
                    '-Wl,--no-insert-timestamp,--export-all-symbols,--strip-all', *(f'-D{name}' for name in defines),
                    FIXTURE, objects[1], '-o', MODULE],
                   cwd=directory, check=True)
    raw = (directory / MODULE).read_bytes()
    module = pefile.PE(data=raw)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    symbols = {e.name.decode(): e.address for e in module.DIRECTORY_ENTRY_EXPORT.symbols}
    sizes = {row.struct.BeginAddress: row.struct.EndAddress - row.struct.BeginAddress for row in module.DIRECTORY_ENTRY_EXCEPTION}
    assert module.OPTIONAL_HEADER.AddressOfEntryPoint == symbols['read_both']
    assert all(symbols[name] in sizes for name in ('read_both', 'twice'))
    assert len(module.DIRECTORY_ENTRY_BASERELOC) == 1
    return module, raw, section, symbols, sizes


def host_probe(directory):
    compile_image(directory, 16, False, False)
    subprocess.run(['objcopy', '--globalize-symbol=twice', 'kernels.o', 'leaf.o'], cwd=directory, check=True)
    return competing.NumericalCaller(directory)


def profiled_path(caller, helper, count, first, second):
    """Expand this workload's measured caller path to its real PE instruction addresses."""
    path = (0, 8) if not count else (0, 1, *(2,) * count, 3, *(4,) * first, 5, *(6,) * second, 7)
    for src, dst in zip(path, path[1:]):
        assert dst in caller.successors[src]
    for block in path:
        for row in caller.blocks[block]:
            yield row
            if row.instruction.opcode == 'CALL64pcrel32':
                assert row.direct_target() == helper.blocks[0][0].address
                yield from helper.blocks[0]


def measure_profile(raw, host, caller, helper):
    visits, edges = host.measure('read_both', WORKLOAD, caller)
    branch_counts, range_counts, observed = Counter(), Counter(), Counter()
    for count, first, second, repetitions in WORKLOAD:
        instructions = (*profiled_path(caller, helper, count, first, second), None)
        begin = instructions[0].address
        for row, following in zip(instructions, instructions[1:]):
            observed[row.address] += repetitions
            name = row.instruction.opcode
            if name in ('CALL64pcrel32', 'RET64') or (name.startswith('JCC_') and row.direct_target() == following.address):
                range_counts[begin, row.address] += repetitions
                if following is not None:
                    if not name.startswith('RET'):
                        assert row.direct_target() == following.address
                    branch_counts[row.address, following.address] += repetitions
                    begin = following.address
            else:
                assert row.address + row.size == following.address
    assert all(observed[row.address] == visits[i] for i, rows in enumerate(caller.blocks) for row in rows)
    assert all(observed[row.address] == 3 * visits[2] for row in helper.blocks[0])
    for (source, target), count in edges.items():
        last = caller.blocks[source][-1]
        if last.direct_target() == caller.blocks[target][0].address:
            assert branch_counts[last.address, last.direct_target()] == count
    branches = [(a, b, n, 0) for (a, b), n in sorted(branch_counts.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(range_counts.items())]
    wire = write_file_hash_profile(MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(block_visits=list(visits.values()), branches=branches, intervals=intervals,
                      executed_instructions=sum(observed.values()), profile_sha256=compiler.sha(wire))


class NativeTrace:
    def __init__(self, machine, image, owner):
        self.machine, self.owner = machine, owner
        self.capture = EarlyBlocks(machine, image)
        self.before, self.after, self.filters, self.events, self.frames = None, None, [], [], []
        self.hooks = machine.watch((CALL, RETURN, *FILTERS, LOWER, PLAN, LOWER_RETURN, CLEAR_PLAN, *FRAME_CALLS), self.visit)

    def visit(self, vm, pc, size, site):
        if site in (CALL, RETURN):
            self.capture.register_blocks()
            offsets = {}

            def read_offsets(address, block, index, annotations):
                for kind, value in annotations:
                    if kind == 2 and value >> 56 == 6:
                        offsets[address, block, index] = value & ((1 << 56) - 1)

            state = self.capture.snapshot(read_offsets)
            state['offsets'] = offsets
            state['mc_locations'] = {
                address: tuple(tuple(self.machine.get(inst + 8, 'Q')[0] for inst in range(*self.machine.get(b, '2Q'), 32))
                               for b in block_vector(self.machine, fn + 0x3E0))
                for address, fn in self.capture.functions.items()
            }
            if site == CALL:
                self.before = state
            else:
                self.after = state
        elif site in FILTERS:
            self.filters.append((FILTERS[site], vm.reg_read(x86.UC_X86_REG_AL)))
        elif site == LOWER:
            loop = vm.reg_read(x86.UC_X86_REG_RDX)
            block, = self.machine.get(self.machine.get(loop + 0x20, 'Q')[0], 'Q')
            self.events.append(('lower', self.capture.labels[self.owner][block]))
        else:
            label = next(label for event, label in reversed(self.events) if event == 'lower')
            if site == CLEAR_PLAN:
                self.events.append(('clear', label))
            elif site in FRAME_CALLS:
                self.frames.append((label, FRAME_CALLS[site], site))
            else:
                self.events.append(('accepted' if site == PLAN else 'returned', vm.reg_read(x86.UC_X86_REG_AL)))

    def finish(self):
        for hook in self.hooks:
            self.machine.vm.hook_del(hook)


def compare_stage(graph, headers, snapshot, external, *, bind_sources=False):
    assert graph.keys() == snapshot['functions'].keys()
    counts = Counter()
    for address, fn in graph.items():
        count, quality, cfg, state, excluded, layout, blocks = snapshot['functions'][address]
        assert (fn.count, fn.profile_quality, fn.translatable, fn.state, fn.excluded) == (count, quality, cfg, state, excluded)
        indices = {block.label: i for i, block in enumerate(fn.blocks)}
        assert list(map(indices.__getitem__, fn.layout)) == layout
        local = {symbol: ordinal for ordinal, symbol, *_ in blocks}
        for block, observed, locations in zip(fn.blocks, blocks, snapshot['mc_locations'][address], strict=True):
            ordinal, _, _, offset, visits, targets, weights, forms = observed
            assert (indices[block.label], headers[block.label].offset, block.count) == (ordinal, offset, visits)
            assert [(indices[e.target], e.samples, e.misses) for e in block.successors] == [
                (target, *weight) for target, weight in zip(targets, weights, strict=True)]
            for i, (row, form, location) in enumerate(zip(block.code, forms, locations, strict=True)):
                opcode, mc_flags, operands = snapshot['forms'][form]
                assert (row.opcode, row.flags, location) == (opcode, mc_flags, 0)
                for (kind, value), (native_kind, native_value) in zip(
                        row.operands[:prime_operand_count(row.operands)], operands, strict=True):
                    assert kind == native_kind
                    if kind != 5:
                        assert value == native_value
                    elif value in indices:
                        assert indices[value] == local[native_value]
                    else:
                        assert native_value not in local
                        if bind_sources:
                            external.setdefault(value, native_value)
                        assert external[value] == native_value
                source_offset = annotation_value(row, 6)
                assert source_offset == snapshot['offsets'].get((address, ordinal, i))
                if source_offset is not None:
                    assert row.location == address + source_offset
                    counts['source_offsets'] += 1
                counts['mc_rows'] += 1
            counts.update(blocks=1, edges=len(targets))
    return dict(counts)


def check_graph(trace, source, graph, headers, decisions, symbols, *, expected_widened=(4, 6), align_stack=True):
    address = symbols['read_both']
    before = {r: remove_decoded_nops(fn) for r, fn in source.functions.items()}
    ordinals = {b.label: i for i, b in enumerate(before[address].blocks)}
    candidates = tuple(ordinals[loop['header']] for loop in decisions)
    widened = tuple(ordinals[loop['header']] for loop in decisions if loop['widened'])
    assert candidates == (2, 4, 6) and widened == expected_widened
    assert trace.filters == [test for loop in decisions for test in loop['filters']]
    assert [pair for pair in trace.events if pair[0] in ('lower', 'clear')] == [
        (event, head) for head in widened for event in ('lower', 'clear')]
    assert [pair for pair in trace.events if pair[0] in ('accepted', 'returned')] == [
        ('accepted', 1), ('returned', 1)] * len(widened)
    external = {}
    compared = dict(before=compare_stage(before, source.headers, trace.before, external, bind_sources=True),
                    after=compare_stage(graph, headers, trace.after, external))
    old, new = (snapshot['functions'][address][-1] for snapshot in (trace.before, trace.after))
    forms = trace.after['forms']
    assert trace.before['functions'][symbols['twice']] == trace.after['functions'][symbols['twice']]
    assert len(old) == 9 and len(new) == len(old) + 6 * len(widened)
    for rva, fn in graph.items():
        for original, block in zip(before[rva].blocks, fn.blocks):
            assert block.code[:len(original.code)] == original.code
            assert all(row.location == 0 for row in block.code[len(original.code):])
        assert all(row.location == 0 for block in fn.blocks[len(before[rva].blocks):] for row in block.code)
    expected_frames = {(n, op): 2 for n in widened for op in ('save', 'restore')} if align_stack else {}
    assert Counter((head, kind) for head, kind, _ in trace.frames) == expected_frames
    packed = []
    for block, row in zip(graph[address].blocks, new, strict=True):
        for form in row[7]:
            op, _, operands = forms[form]
            if op == 'VMOVDQUYrm' and operands[3][1]:
                packed.append(dict(block=row[0], operands=operands, samples=block.count))
    assert len(packed) == len(widened)
    return dict(filters=trace.filters, lowering_events=trace.events, stack_frame_calls=trace.frames,
                blocks_before=len(old), blocks_after=len(new),
                loop_headers=[dict(block=n, rva=address + old[n][3], visits=old[n][4]) for n in candidates],
                graph_profiles=[[row[0], row[3], row[4], row[5], row[6]] for row in new], packed_loads=packed,
                compared=compared)


def run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, source, target, enabled, *,
             check_vectorization=None, align_stack=True, trace_type=NativeTrace):
    predicted_stage = []
    prediction = predict(source, tool, vector_target=target if enabled else None, vector_align_stack=align_stack,
                         observe_vectorization=lambda graph, headers: predicted_stage.append((graph, dict(headers))))
    blocks, forms, order, _, decisions = prediction
    machine, discovery, initial = compiler.initialize_compiler(vendor, module, raw, section, wire, decoded, base, filename=MODULE)
    compare_entry(source, InlineGraph(machine, vendor), module, base)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    assert set(source.functions) == {symbols['read_both'], symbols['twice']}
    settings, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + SLOT, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,)
    assert machine.get(machine.base + STACK_ALIGNMENT, 'B') == (1,)
    if not align_stack:
        machine.put(machine.base + STACK_ALIGNMENT, 'B', 0)
    if enabled:
        machine.put(option + 0x30, 'I', 1)
    context, = machine.get(FRAME + 0x820, 'Q')
    trace = trace_type(machine, vendor, symbols['read_both'])
    passes = run_passes(machine, vendor, context, initial['compiler']['dispatch_input'], settings={SETTING: int(enabled)})
    trace.finish()
    assert len(passes['passes']) == 13 + enabled and all(not step['returned_error'] for step in passes['passes'])
    stages = [(step['name'], step['changed_function_rvas']) for step in passes['passes'] if step['changed_function_rvas']]
    if enabled:
        assert stages[0] == (PASS, [symbols['read_both']])
        (stage, headers), = predicted_stage
        check = check_vectorization or partial(check_graph, align_stack=align_stack)
        transform = check(trace, source, stage, headers, decisions['vectorization'], symbols)
    else:
        assert not predicted_stage and trace.before is None and trace.after is None and not (trace.events or trace.filters or trace.frames)
        transform = None
    output_rva = machine.output - base
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output_rva)
    verified = verify_native_prediction(machine, vendor, module, section, prediction, built, ranges, observed_passes=passes)
    return dict(changed_stages=stages, vectorization=transform, output_rva=output_rva, ranges=ranges,
                linked_sha256=verified['linked_sha256'], writer=verified['writer'],
                checked_passes=len(verified['stages']) - 1, symbolic_inputs_sha256=verified['symbolic_inputs_sha256'],
                portable_decisions=verified['decisions']), built[-1]


def hardware_check(directory, module, linked, report, host, rva):
    start = report['output_rva']
    memory = bytearray(start + len(linked))
    source = module.get_memory_mapped_image()
    assert len(source) <= start
    memory[:len(source)] = source
    memory[start:] = linked
    translated = start + report['ranges'][rva][0][0]
    return competing.execute(directory, host, memory, {'read_both': [rva, translated]})


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    require_avx_host()
    assert {'avx2', 'fma'} <= set(Path('/proc/cpuinfo').read_text().split())
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    scopes = competing.observe(dll, vendor)
    stack_option = observe_stack_option(dll, vendor)
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        assert subprocess.check_output([tool, '--version'], text=True).strip() == '19.1.7'
        module, raw, section, symbols, sizes = compile_pe(directory, cc)
        code = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
        decoded = independent_decode(code, section.VirtualAddress)
        decoder, cs = NativeX86Decoder(vendor), Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        caller, helper = (decode_graph(tool, decoder, cs, module, symbols[name], sizes[symbols[name]])
                          for name in ('read_both', 'twice'))
        host_dir = directory / 'hardware-profile'
        host_dir.mkdir()
        host = host_probe(host_dir)
        wire, measurements = measure_profile(raw, host, caller, helper)
        source_trace = directory / 'source-trace'
        source_trace.mkdir()
        measured = verify_source_profile(source_trace, module, raw, WORKLOAD, wire, measurements, filename=MODULE)
        target = target_registers(vendor, llvm_lift_tables(tool), register_aliases(tool))
        cases = {}
        for enabled in (False, True):
            key = 'enabled' if enabled else 'default'
            runs = []
            for index, base in enumerate(compiler.BASES):
                source = build(module, section, decoded, wire, tool, base)
                result, linked = run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, source,
                                          target, enabled)
                execution_dir = directory / f'{key}-{index}'
                execution_dir.mkdir()
                result['hardware_calls'] = hardware_check(execution_dir, module, linked, result, host, symbols['read_both'])
                paths = execution_dir / 'paths'
                paths.mkdir()
                result['linked_paths'] = check_paths(paths, module, linked, result['output_rva'],
                                                     result['ranges'][symbols['read_both']][0], enabled=enabled)
                runs.append((result, linked))
                gc.collect()
            assert runs[0] == runs[1]
            cases[key] = runs[0][0]
        assert cases['default']['linked_sha256'] != cases['enabled']['linked_sha256']
    return dict(dll_sha256=compiler.REFERENCE_SHA256, pe_sha256=compiler.sha(raw),
                symbols={name: symbols[name] for name in ('read_both', 'twice')}, bases=compiler.BASES, driver_sites=scopes,
                stack_option=stack_option,
                measured_workload=WORKLOAD, measurements=measurements, source_profile_trace=measured, cases=cases,
                scope=['The unmodified linked PE supplies both function bodies, Windows unwind metadata, a DIR64 relocation, and the decoder inputs.',
                       'Hardware counters measure block visits in the instrumented equivalent source. An instruction trace of the original PE confirms every branch, interval and file-hash profile byte.',
                       'Native startup, discovery, profile intake, both dispatch settings, all scheduled passes and the writer run in emulation.',
                       'The portable pipeline starts from independent PE intake and predicts every pass, the raw vectorizer graph, the final symbolic graph and the complete linked image.',
                       'The original PE entry and each resulting linked entry execute on hardware through the Windows x64 ABI.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')


if __name__ == '__main__':
    main()
