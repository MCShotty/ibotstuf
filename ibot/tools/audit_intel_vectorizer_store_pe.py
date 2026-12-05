"""Compare memory-store decisions and an equivalent scalar store on measured Windows PEs."""

import argparse
from functools import partial
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x86

from ibot.reference.decoded_module import remove_decoded_nops
from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_vectorizer_read_pe as read_pe
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vectorizer_caller_opcodes import ADMITTED, NO_FALLBACK as SECOND_SPECIALIZED_PATH, REQUEST
from .audit_intel_vectorizer_driver_prefix import AFTER_LOOPS
from .audit_intel_vectorizer_loop_filter import SURVIVORS
from .audit_intel_x86_shortening import OPCODE_TEXT
from .audit_intel_zlib_compilation import BASES, REFERENCE_SHA256, sha
from .audit_package_mono_compiler_intake import DISPATCH_START
from .audit_package_mono_module_discovery import independent_decode
from .check_profiled_scalar_image import require_avx_host
from .decoded_read_vectorizer import apply_read_vectorizer
from .llvm19_mc import build_encoder, register_aliases
from .vector_read_profile import measure_source_profile
from .vector_store_paths import check_store_paths, trace_store_calls


WORKLOAD = ((0, 0, 0, 8), (32, 7, 8, 48), (48, 9, 9, 24), (64, 16, 17, 16))
FIRST_PREDICATE, SECOND_PREDICATE, GENERIC = 0x842D9A, 0x842EE3, 0x84307B
SECOND_LOOKUP = 0x842F31
VARIANTS = {
    'indexed_square': ('FIRST_READ_SQUARE', 'FIRST_READ_STORE_INDEXED'),
    'indexed_copy': ('FIRST_READ_STORE_INDEXED',),
    'computed_base_square': ('FIRST_READ_SQUARE', 'FIRST_READ_STORE_COMPUTED'),
}


def observe_builder(dll, vendor):
    rows, spans = read_pe.observe_instruction_ranges(dll, vendor, {
        'packed_membership_and_lookup': (0x842539, 0x8425A9),
        'test_first_specialized_path': (0x842D86, 0x842DA9),
        'test_second_specialized_path': (SECOND_SPECIALIZED_PATH, 0x842EEB),
    })
    for site, target in ((0x84254A, 'qword ptr [rax + 0x348]'), (REQUEST, 'qword ptr [rax + 0x350]'),
                         (0x842D94, 'qword ptr [rax + 0x770]'), (0x842EDD, 'qword ptr [rax + 0x278]')):
        assert (rows[site].mnemonic, rows[site].op_str) == ('call', target)
    assert rows[0x842DA3].op_str == hex(SECOND_SPECIALIZED_PATH) and rows[0x842EE5].op_str == hex(GENERIC)
    return spans


class StoreDecisionTrace(read_pe.NativeTrace):
    def __init__(self, machine, vendor, owner, *, stop_at_generic=True):
        super().__init__(machine, vendor, owner)
        self.vendor = vendor
        self.selected, self.surviving = (), ()
        self.store_active = False
        self.stop_at_generic = stop_at_generic
        self.decisions = []
        self.hooks += machine.watch((AFTER_LOOPS, SURVIVORS, ADMITTED, REQUEST, SECOND_LOOKUP,
                                     FIRST_PREDICATE, SECOND_PREDICATE, GENERIC), self.observe)

    def ordinals(self, begin, end):
        assert 0 <= end - begin <= 8 * len(self.capture.labels[self.owner]) and (end - begin) % 8 == 0
        blocks = self.machine.get(begin, f'{(end - begin) // 8}Q') if begin != end else ()
        return tuple(self.capture.labels[self.owner][block] for block in blocks)

    def observe(self, vm, pc, size, site):
        if site == AFTER_LOOPS:
            self.selected = self.ordinals(*self.machine.get(vm.reg_read(x86.UC_X86_REG_RBP) - 0x70, '2Q'))
        elif site == SURVIVORS:
            self.surviving = self.ordinals(vm.reg_read(x86.UC_X86_REG_R13), vm.reg_read(x86.UC_X86_REG_R12))
        elif site == ADMITTED:
            recipe = vm.reg_read(x86.UC_X86_REG_R13)
            node, = self.machine.get(recipe + 0xA8, 'Q')
            instruction, = self.machine.get(node + 0x38, 'Q')
            opcode, = self.machine.get(instruction, 'I')
            self.store_active = self.vendor.get_string_at_rva(OPCODE_TEXT + self.capture.offsets[opcode]) == b'VMOVSSmr'
            if self.store_active:
                self.decisions.append(('packed_membership', site, vm.reg_read(x86.UC_X86_REG_AL)))
        elif self.store_active:
            if site == GENERIC:
                self.decisions.append(('generic_builder_entry', site))
                if self.stop_at_generic:
                    vm.emu_stop()
            elif site in (FIRST_PREDICATE, SECOND_PREDICATE):
                self.decisions.append(('specialized_predicate', site, vm.reg_read(x86.UC_X86_REG_AL)))
            else:
                self.decisions.append(('packed_lookup', site))


def compare_indexed(vendor, module, raw, section, wire, decoded, base, tool, source, target, caller):
    graph = {rva: remove_decoded_nops(fn) for rva, fn in source.functions.items()}
    headers = dict(source.headers)
    unchanged, decisions = apply_read_vectorizer(graph, headers, source.symbols, source.opcodes, tool, target,
                                                 selection_only=True)
    assert unchanged == graph and headers == source.headers
    indexes = {block.label: i for i, block in enumerate(graph[caller].blocks)}
    selected = tuple(indexes[loop['header']] for loop in decisions)
    surviving = tuple(indexes[loop['header']] for loop in decisions if loop['survives'])
    assert (selected, surviving) == ((2, 4, 6), (4, 6))
    (rva, opcode, member), = decisions[1]['store_membership']
    assert (opcode, member) == ('VMOVSSmr', False)

    machine, discovery, _ = read_pe.compiler.initialize_compiler(
        vendor, module, raw, section, wire, decoded, base, filename=read_pe.MODULE,
    )
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    settings, = machine.get(machine.base + read_pe.OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + read_pe.SLOT, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,)
    assert machine.get(machine.base + read_pe.STACK_ALIGNMENT, 'B') == (1,)
    machine.put(option + 0x30, 'I', 1)
    trace = StoreDecisionTrace(machine, vendor, caller)
    machine.vm.emu_start(machine.base + DISPATCH_START, machine.base + read_pe.RETURN, count=6_000_000)
    trace.finish()
    assert machine.vm.reg_read(x86.UC_X86_REG_RIP) == machine.base + GENERIC
    assert (trace.selected, trace.surviving) == (selected, surviving)
    assert trace.filters == [record for loop in decisions for record in loop['filters']]
    assert trace.events == [('lower', 4), ('accepted', 1)]
    assert trace.decisions == [('packed_membership', ADMITTED, int(member)),
                               ('specialized_predicate', FIRST_PREDICATE, 0),
                               ('specialized_predicate', SECOND_PREDICATE, 0),
                               ('generic_builder_entry', GENERIC)]
    stats = read_pe.compare_stage(graph, headers, trace.before, {}, bind_sources=True)
    return dict(selected=selected, surviving=surviving, filter_returns=trace.filters, lowering_events=trace.events,
                store_instruction_rva=rva, store_opcode=opcode, store_builder=trace.decisions, source_graph=stats)


def checked_paths(directory, image, entry, size, *, square):
    result = check_store_paths(directory, image, entry, size, square=square)
    assert result['matching_cases'] == len(result['cases'])
    assert result['expected_memory_sha256'] == result['actual_memory_sha256']
    ((_, words),) = result['store_slots']
    assert words == 1 and all(case['store_visits'] == [case['words_checked']] for case in result['cases'])
    return result


def compare_variant(directory, cc, tool, vendor, target, flags):
    square = 'FIRST_READ_SQUARE' in flags
    computed = 'FIRST_READ_STORE_COMPUTED' in flags
    module, raw, section, symbols, sizes = read_pe.compile_pe(directory, cc, defines=flags)
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    trace_calls = partial(trace_store_calls, square=square)
    wire, _, _, profile = measure_source_profile(directory, module, raw, WORKLOAD, filename=read_pe.MODULE,
                                                trace_calls=trace_calls)
    source_image = module.get_memory_mapped_image()
    caller = symbols['read_both']
    source_paths = checked_paths(directory, source_image, caller, sizes[caller], square=square)
    results = []
    for base in BASES:
        source = read_pe.build(module, section, decoded, wire, tool, base)
        if computed:
            checker = partial(read_pe.check_graph, expected_widened=(6,))
            result, linked = read_pe.run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, source,
                                              target, True, check_vectorization=checker)
            assert result['portable_decisions']['vectorization'][1]['filters'] == (('memory_bases', 0),)
            offset = result['output_rva']
            begin, end = result['ranges'][caller][0]
            assert len(source_image) <= offset
            image = source_image.ljust(offset, b'\0') + linked
            paths = checked_paths(directory, image, offset + begin, end - begin, square=square)
            assert paths['actual_memory_sha256'] == source_paths['actual_memory_sha256']
            result.update(linked_bytes=len(linked), linked_paths=paths)
            results.append((result, linked))
        else:
            result = compare_indexed(vendor, module, raw, section, wire, decoded, base, tool, source, target, caller)
            results.append((result, None))
        gc.collect()
    assert results[0] == results[1]
    return dict(pe_sha256=sha(raw), source_profile=profile, source_paths=source_paths, comparison=results[0][0])


def audit(dll, cc):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    require_avx_host()
    assert {'avx2', 'fma'} <= set(Path('/proc/cpuinfo').read_text().split())
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    builder = observe_builder(dll, vendor)
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        target = target_registers(vendor, llvm_lift_tables(tool), register_aliases(tool))
        cases = {}
        for name, flags in VARIANTS.items():
            folder = directory / name
            folder.mkdir()
            cases[name] = compare_variant(folder, cc, tool, vendor, target, flags)
    return dict(dll_sha256=REFERENCE_SHA256, bases=BASES, setting={read_pe.SETTING: 1}, builder_ranges=builder,
                indexed_boundary=GENERIC, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')


if __name__ == '__main__':
    main()
