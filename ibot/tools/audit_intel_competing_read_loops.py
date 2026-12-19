"""Replay Intel's forward vectorizer on two independently profiled reads in one numerical caller."""

import argparse
from collections import Counter
import ctypes
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_loop_driver import lower_surviving_loops
from ibot.reference.vector_read_allocation import ReadCallee, allocate_float_read
from ibot.reference.vector_read_loop import assign_float_read, plan_float_read
from .audit_intel_application_overrides import DEFAULTS, ApplicationOverrideProbe, observe as observe_overrides
from .audit_intel_application_presets import READY
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_read_reconstruction import compare_profiles, place, source_function
from .audit_intel_compiled_sibling_loads import CompiledSiblings, PE_BASE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest, expected_byte
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import DEFAULT_INITIALIZERS, OPTIONS_GLOBAL
from .audit_intel_vector_carried_filter import predict_selected_loop
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_context import ENTER
from .audit_intel_vectorizer_loop_filter import SURVIVORS
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import RETURN, map_ranges
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags, register_aliases


SOURCE = Path(__file__).with_name('fixtures') / 'vectorizer_competing_loops.S'
MODES = ('read_both', 'keep_first', 'keep_second', 'keep_both', 'unsigned_first', 'unsigned_second',
         'flag_first', 'flag_second', 'flag_both')
WORKLOADS = {
    'balanced': ((0, 0, 0, 2), (64, 16, 16, 12), (32, 16, 16, 4)),
    'first_hot': ((0, 0, 0, 2), (64, 64, 1, 12), (32, 32, 1, 4)),
    'second_hot': ((0, 0, 0, 2), (64, 1, 64, 12), (32, 1, 32, 4)),
    'zero_trip': ((0, 0, 0, 18),),
}
INPUTS = tuple((i % 43 + 1) / 32 for i in range(96))
READ_LENGTHS = (1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65)
ALIGNMENTS = (0, 4, 12, 28)
CANARY = b'\xa5'
CLEANUP, END_LOWERING = 0x347e62, 0x347da5
RANGES = {'forward_vectorizer_constructor': DEFAULT_INITIALIZERS[0x190][:2],
          'forward_vectorizer_setting': (0x1764de, 0x17659e),
          'require_an_admitted_plan_before_widening': (0x34685a, 0x34687a),
          'filter_and_compact_candidates': (0x3479a2, 0x347bf7),
          'visit_survivors_and_clear_cached_plans': (0x347ce4, 0x347da8)}


def observe(dll, image):
    code, spans = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operands in ((0x1764e5, 'mov', 'rcx, qword ptr [rax + 0x190]'),
                                     (0x1764f0, 'je', '0x1765c8'), (0x17659a, 'call', 'qword ptr [rax + 0x20]'),
                                     (0x34685a, 'call', '0x83de80'), (0x346866, 'je', '0x346e97'),
                                     (0x347ce4, 'xor', 'dil, dil'), (0x347d7d, 'call', '0x346770'),
                                     (0x347d82, 'or', 'dil, al'), (0x347d85, 'je', '0x347d90'),
                                     (0x347d8b, 'call', '0x8375a0'), (0x347d90, 'add', 'rbx, 8'),
                                     (0x347d97, 'jne', '0x347d00')):
        assert (code[site].mnemonic, code[site].op_str) == (mnemonic, operands), hex(site)
    vtable = rip_target(code[0x176512], 1)
    assert image.get_qword_at_rva(vtable + 0x20) - image.OPTIONAL_HEADER.ImageBase == ENTER
    _, _, option_name, store = DEFAULT_INITIALIZERS[0x190]
    assert image.get_string_at_rva(rip_target(code[option_name], 1)) == b'Settings::DoVect'
    assert code[store].mnemonic == 'mov' and code[store].operands[1].imm == 0
    assert rip_target(code[0x1764de], 1) == OPTIONS_GLOBAL
    assert DEFAULT_SETTINGS['DoVect'] == 0
    return spans


def preset_gates(dll, image):
    _, applications, indices, literals = observe_overrides(dll, image)
    probe = ApplicationOverrideProbe(image, applications, indices, literals)
    vm = probe.machine
    map_ranges(vm, image, (RANGES['forward_vectorizer_setting'], (0x1765c8, 0x1765c9)),
               UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    vm.mem_map(OPTIONS_GLOBAL & -4096, 4096)
    slot = 0x80 + 8 * indices['Settings::DoVect']
    assert slot == 0x190
    callbacks = {}
    for app in applications:
        if app['callback_rva']:
            callbacks.setdefault(app['callback_rva'], []).append(app['name'])
    cases = []
    for callback, names in callbacks.items():
        decisions = []
        for initial in (0, 1):
            context, _ = probe.seed_options(DEFAULTS, False)
            option, = probe.get(context + slot, 'Q')
            probe.put(option + 0x30, 'I', initial)
            writes = []
            watch = vm.hook_add(UC_HOOK_MEM_WRITE, lambda _, access, addr, size, val, data: writes.append(addr),
                                begin=option + 0x30, end=option + 0x33)
            try:
                probe.call(callback, READY, context)
            finally:
                vm.hook_del(watch)
            assert not writes and probe.get(context + slot, 'Q') == (option,)
            probe.put(OPTIONS_GLOBAL, 'Q', context)
            vm.emu_start(0x1764de, 0, count=4)
            pc = vm.reg_read(reg.UC_X86_REG_RIP)
            assert pc == (0x1764f6 if initial else 0x1765c8)
            decisions.append(pc == 0x1764f6)
        cases.append(dict(callback_rva=callback, applications=names, admitted_after_default=decisions[0],
                          admitted_after_enabled=decisions[1]))
    assert len(cases) == 15 and len(applications) == 57
    return dict(registered_names=len(applications), names_with_callback=sum(map(len, callbacks.values())), cases=cases)


class NumericalCaller:
    def __init__(self, directory):
        wrapper = directory / 'invoke.c'
        wrapper.write_text('#include <stdint.h>\n'
                           'typedef uint64_t (__attribute__((ms_abi)) *Kernel)(void *, void *, uint64_t, void *);\n'
                           'uint64_t invoke(Kernel f, void *out, void *input, uint64_t n, void *record) {\n'
                           '    return f(out, input, n, record);\n}\n')
        subprocess.run(['gcc', '-O2', '-shared', '-fPIC', '-Wl,-Bsymbolic', '-DMEASURE_VISITS',
                        SOURCE, 'leaf.o', wrapper, '-o', 'measured.so'], cwd=directory, check=True)
        self.library = ctypes.CDLL(str(directory / 'measured.so'))
        self.invoke = self.library.invoke
        ptr = ctypes.c_void_p
        self.invoke.argtypes, self.invoke.restype = (ptr, ptr, ptr, ctypes.c_uint64, ptr), ctypes.c_uint64
        self.counters = (ctypes.c_uint64 * 9).in_dll(self.library, 'visit_counts')
        fmaf = ctypes.CDLL('libm.so.6').fmaf
        fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
        self.expected = bytes(expected_byte(x, 16, fmaf, arithmetic=True) for x in INPUTS)
        self.input_bytes = struct.pack('<96f', *INPUTS)

    def check(self, address, mode, count, first, second, alignment):
        assert 0 <= count <= 96 and (not count or 1 <= min(first, second) <= max(first, second) <= 96)
        size = 96 + len(self.input_bytes)
        array = ctypes.create_string_buffer(CANARY * size, size)
        prefix = 32 + (alignment - ctypes.addressof(array)) % 32
        ctypes.memmove(ctypes.byref(array, prefix), self.input_bytes, len(self.input_bytes))
        assert (ctypes.addressof(array) + prefix) % 32 == alignment
        raw_input = array.raw
        out = ctypes.create_string_buffer(CANARY * 128, 128)
        record = ctypes.create_string_buffer(CANARY * 80, 80)
        struct.pack_into('<2Q', record, 32, first, second)
        expected_record = bytearray(record.raw)
        struct.pack_into('<2Q', expected_record, 16, first if count else 0, second if count else 0)
        if count and mode in ('keep_first', 'keep_both'):
            struct.pack_into('<f', expected_record, 48, INPUTS[first - 1])
        if count and mode in ('keep_second', 'keep_both'):
            struct.pack_into('<f', expected_record, 52, INPUTS[second - 1])
        returned = self.invoke(address, ctypes.byref(out, 16), ctypes.byref(array, prefix), count, ctypes.byref(record, 16))
        assert returned == (second if count else 0) and record.raw == expected_record, (mode, count, first, second, returned)
        assert out.raw == CANARY * 16 + self.expected[:count] + CANARY * (112 - count) and array.raw == raw_input

    def measure(self, mode, workload, graph):
        assert graph.successors == ((8, 1), (2,), (2, 3), (4,), (4, 5), (6,), (6, 7), (), ())
        address = ctypes.cast(getattr(self.library, mode), ctypes.c_void_p).value
        self.counters[:] = (0,) * 9
        expected = Counter()
        for count, first, second, repetitions in workload:
            for _ in range(repetitions):
                self.check(address, mode, count, first, second, 0)
            path = (1, count > 0, count, count > 0, first, count > 0, second, count > 0, count == 0)
            for block, number in enumerate(path):
                expected[block] += repetitions * number
        visits = dict(enumerate(self.counters))
        assert visits == expected
        edges = {}
        for block, targets in enumerate(graph.successors):
            for target in targets:
                if target == block:
                    edges[block, target] = visits[block] - visits[block + 1]
                elif len(targets) == 1:
                    edges[block, target] = visits[block]
                else:
                    edges[block, target] = visits[target]
        assert all(sum(edges[p, b] for p in graph.predecessors[b]) == visits[b] for b in range(1, 9))
        assert all(sum(edges[b, t] for t in targets) == visits[b] for b, targets in enumerate(graph.successors) if targets)
        return visits, edges


class CompetingLoops(CompiledSiblings):
    roles = {2: 'signature', 4: 'first', 6: 'second'}

    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.end_lowering, begin=END_LOWERING, end=END_LOWERING)
        self.machine.hook_add(UC_HOOK_CODE, self.after_plan_check, begin=0x34685f, end=0x34685f)

    def stop_empty(self, vm, pc, size, data):
        self.filter_results.append(pc)
        if pc == SURVIVORS:
            first, end = (vm.reg_read(r) for r in (reg.UC_X86_REG_R13, reg.UC_X86_REG_R12))
            self.survivors = [self.blocks.index(block) for block in self.get(first, f'{(end - first) // 8}Q')]

    def record_lowering(self, vm, pc, size, data):
        state, loop, module, nested = (vm.reg_read(r) for r in (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX,
                                                                reg.UC_X86_REG_R8, reg.UC_X86_REG_R9))
        assert (state, module, nested) == (self.state, self.module, 0)
        member, = self.read_vector(loop + 0x20)
        head = self.blocks.index(member)
        self.lifted = self.read_tree(self.get(module, 'Q')[0])[self.function]
        self.function_analysis, = self.get(self.function + 0xb0, 'Q')
        self.backend, self.plan_cache = self.get(state + 0x20, '2Q')
        assert self.get(self.backend + 0x580, '4Q') == (module, self.function_analysis, self.context, self.lifted)
        assert self.get(self.plan_cache + 0x18, '2Q') == (self.backend, module)
        self.preheader = self.blocks[head - 1]
        self.events.append(('lower', head))
        self.attempts.append(dict(head=head, earlier_success=vm.reg_read(reg.UC_X86_REG_DIL),
                                  cached_before=self.get(self.plan_cache + 8, 'I')[0]))
        self.count_start, self.predicate_start = len(self.counts), len(self.predicates)

    def after_plan_check(self, vm, pc, size, data):
        self.attempts[-1]['plan_accepted'] = vm.reg_read(reg.UC_X86_REG_AL)

    def record_result(self, vm, pc, size, data):
        super().record_result(vm, pc, size, data)
        attempt = self.attempts[-1]
        attempt.update(returned=self.results[-1], cached_after=self.get(self.plan_cache + 8, 'I')[0],
                       backedge_counts=self.counts[self.count_start:], predicates=self.predicates[self.predicate_start:])
        if self.results[-1]:
            self.lowered_heads.append(attempt['head'])

    def record_invalidation(self, vm, pc, size, data):
        super().record_invalidation(vm, pc, size, data)
        self.events.append(('clear', self.attempts[-1]['head']))
        self.attempts[-1]['cleared_entries'] = self.invalidations[-1]

    def end_lowering(self, vm, pc, size, data):
        self.changed = bool(vm.reg_read(reg.UC_X86_REG_DIL))
        assert self.get(self.plan_cache + 8, 'I')[0] == (0 if self.changed else self.attempts[-1]['cached_after'])

    def run(self, caller, helper, rvas, name, profile, selection, filters):
        self.survivors, self.attempts, self.events, self.changed = [], [], [], False
        self.run_linked(caller, helper, rvas, name, selection=selection, until=CLEANUP, instruction_limit=30_000_000,
                        block_profile=profile)
        self.machine.emu_start(CLEANUP, RETURN, count=2_000_000)
        assert self.machine.reg_read(reg.UC_X86_REG_RIP) == RETURN and self.module not in self.allocations and not self.locked
        assert self.get(self.machine.reg_read(reg.UC_X86_REG_RAX), 'Q') == (0,)
        assert self.visited == self.selected == [rvas[name]] and self.lift_order == [self.helper, self.function]
        assert self.candidates == [selection.blocks] and self.survivors == [h for h, decision in filters.items() if decision.survives]
        assert self.returned_gates == [gate for h in selection.blocks for gate in filters[h].returns]
        assert [a['head'] for a in self.attempts] == self.survivors
        return dict(candidates=selection.blocks, filters={h: f.returns for h, f in filters.items()},
                    survivors=self.survivors, lowering=self.attempts, widened=self.lowered_heads, changed=self.changed)


def predict(caller, helper, rvas, name, tables, registers, roots, flags, opcodes, target, image, cs, block_profile):
    hrva, frva = rvas['twice'], rvas[name]
    assert helper.screen_callee(flags).admitted
    selection = caller.select_loops(flags, opcodes, {hrva})
    h, f, uses = linked_models(tables, helper, caller, hrva, frva)
    filters, bindings = {}, {}
    source = source_function(caller, hrva, block_profile=block_profile)
    for head in selection.blocks:
        _, _, _, decision = predict_selected_loop(helper, caller, h, f, uses, image, cs, roots, opcodes, flags, members=(head,))
        filters[head] = decision
        if not decision.survives:
            continue
        rows = caller.blocks[head]
        # Both conditions end in a backedge. Only a direct CMP/JNE supplies the supported count on these callers.
        if rows[-2].instruction.opcode != 'CMP64rr' or rows[-1].instruction.operands[1] != (2, 5):
            continue
        plan = plan_float_read(source, head - 1, head, registers)
        analysis = allocate_float_read(plan, target, frva, f.settled, dict(enumerate(f.parents)), f.calls,
                                       {hrva: ReadCallee(h.settled, h.outputs, h.decoded)})
        assert analysis.allocation is not None
        bindings[head] = analysis.allocation
    return selection, filters, bindings


def model_driver(source, filters, bindings, registers):
    graph = source
    events = []
    entries = 0
    attempts = []

    def lower(head):
        nonlocal graph, entries
        events.append(('lower', head))
        before = entries
        entries += 1
        admitted = head in bindings
        attempts.append((head, before, entries, admitted))
        if admitted:
            plan = plan_float_read(graph, head - 1, head, registers)
            graph = assign_float_read(plan, registers, bindings[head], replay_original_saves=True)
        return admitted

    def clear():
        nonlocal entries
        events.append(('clear', attempts[-1][0]))
        entries = 0

    changed = lower_surviving_loops((head for head, gate in filters.items() if gate.survives), lower, clear)
    return fix_guarded_branches(graph), changed, events, attempts


def execute(directory, host, memory, entries):
    (directory / 'outputs.bin').write_bytes(memory)
    (directory / 'outputs.S').write_text('.text\n.p2align 12\n.globl numerical_image\n'
                                         '.type numerical_image,@function\nnumerical_image:\n.incbin "outputs.bin"\n'
                                         '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(['gcc', '-shared', '-nostdlib', 'outputs.S', '-o', 'outputs.so'], cwd=directory, check=True)
    library = ctypes.CDLL(str(directory / 'outputs.so'))
    base = ctypes.cast(library.numerical_image, ctypes.c_void_p).value
    inputs = [(0, 0, 0), *((max(a, b), a, b) for a in READ_LENGTHS for b in READ_LENGTHS)]
    count = 0
    for mode, positions in entries.items():
        for offset in positions:
            for length, a, b in inputs:
                for alignment in ALIGNMENTS:
                    host.check(base + offset, mode, length, a, b, alignment)
                    count += 1
    return count


def audit(dll, directory, tool):
    raw = dll.read_bytes()
    if digest(raw) != REFERENCE_SHA256:
        raise ValueError('Expected Intel translator 1.0.10072.1125')
    require_avx_host()
    assert {'avx2', 'fma'} <= set(Path('/proc/cpuinfo').read_text().split())
    vendor = pefile.PE(data=raw, fast_load=True)
    spans = observe(dll, vendor)
    presets = preset_gates(dll, vendor)
    binary, image, rvas, sizes = link(directory, source=SOURCE, modes=MODES)
    host = NumericalCaller(directory)
    native = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    helper = decode_graph(tool, native, cs, image, rvas['twice'], sizes['twice'])
    tables, flags = llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    registers = {name: int(number) for number, name in (ln.split() for ln in subprocess.check_output(
        [tool, '--registers'], text=True).splitlines())}
    roots = {name: tables[0][number] for name, number in registers.items()}
    target = target_registers(vendor, tables, register_aliases(tool))
    encoder, writer, probe = EmissionProbe(vendor), BranchFixupProbe(vendor), CompetingLoops(vendor)
    initialize_terminal_trap(probe, vendor)
    mapped = image.get_memory_mapped_image()
    high = (PE_BASE + len(mapped) + 4095) & -4096
    memories = {k: bytearray(high + len(MODES) * 0x400) for k in WORKLOADS}
    for memory in memories.values():
        memory[PE_BASE:PE_BASE + len(mapped)] = mapped
    entries, report, profiles, counts = {k: {} for k in WORKLOADS}, {}, {}, Counter()
    for index, name in enumerate(MODES):
        caller = decode_graph(tool, native, cs, image, rvas[name], sizes[name])
        measurements = {key: host.measure(name, calls, caller) for key, calls in WORKLOADS.items()}
        selection, filters, bindings = predict(caller, helper, rvas, name, tables, registers, roots, flags, opcodes,
                                               target, image, cs, measurements['balanced'])
        cases = {}
        for workload, calls in WORKLOADS.items():
            visits, edges = measurements[workload]
            measured = dict(input_calls=calls, block_visits=list(visits.values()),
                            edge_counts=[(i, j, n) for (i, j), n in edges.items()])
            assert profiles.setdefault(workload, measured) == measured
            source = source_function(caller, rvas['twice'], block_profile=(visits, edges))
            modeled, changed, events, attempts = model_driver(source, filters, bindings, registers)
            case = probe.run(caller, helper, rvas, name, (visits, edges), selection, filters)
            assert probe.changed == changed and events == probe.events
            assert [(a['head'], a['cached_before'], a['cached_after'], a['returned']) for a in probe.attempts] == attempts
            prior = False
            for attempt in probe.attempts:
                assert attempt['earlier_success'] == prior
                assert attempt['plan_accepted'] == attempt['returned']
                prior |= bool(attempt['returned'])
                assert ('cleared_entries' in attempt) == prior
                if prior:
                    assert attempt['cleared_entries'] == attempt['cached_after']
            assert probe.lowered_heads == list(bindings)
            exact_profiles = compare_profiles(probe, modeled)
            layout = check_layout(writer, cs, measure_blocks(probe, encoder), False, 1, True)
            positions, outputs = [PE_BASE + rvas[name]], []
            for placement in (0x1000, high):
                entry = placement + index * 0x400
                rebuilt = place(modeled, entry, rvas['twice'], tool)
                original = probe.emit(encoder, cs, entry, PE_BASE + rvas['twice'], layout)
                observed = bytes.fromhex(original['code'])
                if rebuilt != observed:
                    at = next((i for i, (a, b) in enumerate(zip(rebuilt, observed)) if a != b), min(len(rebuilt), len(observed)))
                    raise AssertionError((name, workload, hex(at), len(rebuilt), len(observed),
                                          rebuilt[at:at+16].hex(), observed[at:at+16].hex(), bindings, probe.stack_ops))
                assert len(rebuilt) < 0x400 and (entry + len(rebuilt) <= PE_BASE or entry >= high)
                memories[workload][entry:entry + len(rebuilt)] = rebuilt
                positions.append(entry)
                outputs.append(dict(entry=entry, size=len(rebuilt), sha256=digest(rebuilt), packed_loads=original['packed_loads']))
            entries[workload][name] = positions
            case.update(output=outputs, block_profiles=exact_profiles)
            counts.update(driver_runs=1, candidates=len(selection.blocks), passed_filters=len(probe.survivors),
                          widened=len(probe.lowered_heads), cache_clears=len(probe.invalidations),
                          compared_blocks=len(exact_profiles), compared_placements=len(outputs),
                          compared_bytes=sum(o['size'] for o in outputs), measured_source_calls=visits[0])
            cases[workload] = case
        assert all(case['output'] == cases['balanced']['output'] for case in cases.values())
        report[name] = dict(source_rva=rvas[name], source_sha256=digest(image.get_data(rvas[name], sizes[name])), cases=cases)
    for workload, memory in memories.items():
        subdir = directory / workload
        subdir.mkdir()
        counts['hardware_checks'] += execute(subdir, host, memory, entries[workload])
    return dict(dll_sha256=REFERENCE_SHA256, source_pe_sha256=digest(binary), ranges=spans,
                pass_setting='Settings::DoVect', enabled_by_default=False, preset_dispatch=presets, workloads=profiles, functions=report,
                hardware_inputs=dict(independent_positive_lengths=READ_LENGTHS, zero_trip_control=True, alignments_mod_32=ALIGNMENTS),
                totals=dict(counts), scope=[
                    'Measured block visits on instrumented copies of the source functions. Reconstructed edge counts follow from these CFGs',
                    'Original forward vectorizer run on decoded PE functions with measured counts. Emulated compiler allocations and Windows runtime services',
                    'Scalar source, Intel output and reconstructed bytes checked on an x86-64 AVX2/FMA host using the Windows calling convention',
                ])


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + '\n')
