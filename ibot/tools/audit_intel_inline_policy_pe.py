"""Compare Intel's inliner options through linked execution of a profiled Windows call chain."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.inline_module import InlineOptions
from ibot.reference.inline_traversal import POP_OPCODES, PUSH_OPCODES
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.pe_switch_profile import exception_function_extents
from . import audit_intel_register_tail as numerics
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_inline_candidates import NON_LEAF
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import ALLOW_TAIL, CASCADE, IGNORE_TRAMPOLINES
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_intel_zlib_inlining import InlineGraph, compare_pass
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import DISPATCH_START, FRAME
from .audit_package_mono_module_discovery import fingerprint
from .audit_package_mono_optimization_passes import DISPATCH_RETURN, run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .nt_store_profile import FixtureText
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


FILENAME = 'inline-policy.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'inline_policy.S'
INLINE_SLOT, RETURN = 0x188, 0x1768DD
OPTIONS = dict(top_down=TOP_DOWN, cascade=CASCADE, inline_non_leaf=NON_LEAF,
               ignore_trampolines=IGNORE_TRAMPOLINES, allow_stack_at_tail=ALLOW_TAIL)
POLICIES = {
    'disabled': None,
    'stock': InlineOptions(),
    'non_leaf': InlineOptions(inline_non_leaf=True),
    'non_leaf_top_down': InlineOptions(inline_non_leaf=True, top_down=True),
    'non_leaf_no_cascade': InlineOptions(inline_non_leaf=True, cascade=False),
    'keep_stack_calls': InlineOptions(allow_stack_at_tail=False),
    'top_down_keep_stack_calls': InlineOptions(inline_non_leaf=True, top_down=True, allow_stack_at_tail=False),
    'include_trampolines': InlineOptions(ignore_trampolines=False),
}
CHECK_INPUTS = (0, 1, 2, 3, 0x7ffffffc, 0x7ffffffd, 0x7ffffffe, 0x7fffffff,
                0xfffffffc, 0xfffffffd, 0xfffffffe, 0xffffffff)


def expected(n):
    return (3 * n + 7 + (29, 15, 16, 4)[n & 3]) & 0xffffffff


def stack_operations(image):
    """Read the two x86 builder size switches, including their zero-valued entries."""
    offsets = struct.unpack(f'<{OPCODE_COUNT}I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT))
    names = image.get_data(OPCODE_TEXT, max(offsets) + 256)
    result = {}
    for family, start, wanted in (('POP', 0x39e240, POP_OPCODES), ('PUSH', 0x39e2e0, PUSH_OPCODES)):
        selector = image.get_data(start, 0x27)
        assert selector[:3] == b'\x8b\x02\x05' and selector[7:9] == b'\x83\xf8'
        first = -struct.unpack_from('<i', selector, 3)[0]
        count = selector[9] + 1
        cases, = struct.unpack_from('<I', selector, 0x17)
        targets, = struct.unpack_from('<I', selector, 0x1e)
        choices = image.get_data(cases, count)
        widths = {}
        for index, choice in enumerate(choices, first):
            offset = offsets[index]
            name = names[offset:names.index(b'\0', offset)].decode('ascii')
            target, = struct.unpack('<I', image.get_data(targets + 4*choice, 4))
            code = image.get_data(target, 6)
            if code[:3] == b'\x33\xc0\xc3':
                width = 0
            else:
                assert code[0] == 0xb8 and code[5] == 0xc3
                width, = struct.unpack_from('<I', code, 1)
                assert width in (2, 4, 8)
            widths[name] = width
        assert {name for name, width in widths.items() if width} == wanted
        result[family] = dict(worker_rva=start, first_opcode=first, widths=widths)
    return result


def compile_numerical_dll(directory, cc, filename, assembly, prefix, *, flags=(), preferred_base=0x240000000):
    target = directory / filename
    subprocess.run([cc, '-shared', '-nostdlib', *flags, f'-Wl,--entry,{prefix}driver,--image-base,{preferred_base:#x}',
                    '-Wl,--no-insert-timestamp,--strip-all,--export-all-symbols', assembly, '-o', target], check=True)
    raw = target.read_bytes()
    module = pefile.PE(data=raw)
    text, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    exports = {e.name.decode().removeprefix(prefix): e.address for e in module.DIRECTORY_ENTRY_EXPORT.symbols}
    assert module.OPTIONAL_HEADER.AddressOfEntryPoint == exports['driver']
    return module, raw, text, exports


def compile_fixture(directory, cc, *, short_window=8):
    assert short_window in (0, 7, 8)
    module, raw, text, exports = compile_numerical_dll(directory, cc, FILENAME, FIXTURE, 'policy_',
                                                      flags=(f'-DSHORT_WINDOW={short_window}',))
    assert set(exports) == {'driver', 'outer', 'plain', 'stack', 'tail', 'bounce', 'leaf', 'stack_bits', 'argument_bits'}
    return module, raw, text, exports


class InstructionPaths(BranchTrace):
    """Keep the ordered module-relative instruction addresses for each call."""

    def __init__(self, base):
        super().__init__(base)
        self.paths, self.current = [], []

    def observe(self, vm, pc, size):
        self.current.append(pc - self.base)
        super().observe(vm, pc, size)

    def leave(self):
        super().leave()
        self.paths.append(tuple(self.current))
        self.current.clear()

    def compare(self, other):
        assert self.paths == other.paths
        assert (self.branches, self.intervals, self.visits) == (other.branches, other.intervals, other.visits)

    def digest(self):
        return compiler.sha(b''.join(struct.pack(f'<I{len(path)}I', len(path), *path) for path in self.paths))


def hardware_paths(directory, image, entry, inputs, expected_result=expected, *, fixture_base=None):
    trace = InstructionPaths(0)
    view = FixtureText(0, image)
    reached = Counter()
    results = trace_integer_calls(directory, image, [(entry, n) for n in inputs], fixture_base=fixture_base)
    for n, (value, path) in zip(inputs, results, strict=True):
        assert value == expected_result(n)
        reached.update(path)
        for pc in path:
            size = trace.instructions[pc][1] if pc in trace.instructions else next(
                trace.decode.disasm(image[pc:pc+15], pc, count=1)).size
            trace.observe(view, pc, size)
        trace.leave()
    return trace, reached


def configure(machine, policy):
    settings, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    gate, = machine.get(settings + INLINE_SLOT, 'Q')
    assert machine.get(gate + 0x30, 'I') == (1,)
    machine.put(gate + 0x30, 'I', int(policy is not None))
    for name, slot in OPTIONS.items():
        original, = machine.get(machine.base + slot, 'B')
        assert original == getattr(InlineOptions(), name)
        if policy is not None and getattr(policy, name) != original:
            machine.put(machine.base + slot, 'B', int(getattr(policy, name)))
    return dict(DEFAULT_SETTINGS, DoInline=int(policy is not None))


def original_inline_dispatch(machine, vendor, tool, initial_shape, policy):
    """Compare the inliner's candidate maps and clone decisions inside a complete original dispatch."""
    settings = configure(machine, policy)
    comparison = {}

    def execute():
        if policy is None:
            machine.run(DISPATCH_START, DISPATCH_RETURN)
        else:
            comparison.update(compare_pass(machine, vendor, tool, options=policy, include_candidates=True))
            machine.run(RETURN, DISPATCH_RETURN)

    context, = machine.get(FRAME + 0x820, 'Q')
    passes = run_passes(machine, vendor, context, initial_shape, execute=execute, settings=settings)
    return settings, passes, comparison


def compare_policy(directory, vendor, module, raw, text, exports, wire, decoded, failures, loaded, source, tool, policy,
                   *, filename=FILENAME, expected_result=expected, report_untranslated=False):
    visits = []
    predicted = predict(source, tool, inline_options=policy, observe_inline_order=visits.extend)
    blocks, forms, order, stages, _ = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    machine, native, _ = compiler.initialize_compiler(vendor, module, raw, text, wire, decoded, loaded, filename=filename)
    assert native['scan']['failure_positions'] == fingerprint(failures)
    assert native['scan']['candidates'] == source.evidence['candidates']
    assert native['workers']['admitted'] == source.evidence['admitted']
    assert native['filters']['frequency_retained'] == source.evidence['selected']
    assert native['filters']['decoded']['count'] == native['workers']['worker_return_values'].get('1', 0)
    graph = InlineGraph(machine, vendor)
    compare_entry(source, graph, module, loaded)
    settings, observed, comparison = original_inline_dispatch(machine, vendor, tool, stages[0]['shape'], policy)
    result = verify_native_prediction(machine, vendor, module, text, predicted, built, ranges,
                                      settings=settings, observed_passes=observed)
    clones = comparison.get('clone_sites', ())
    assert tuple(visits) == comparison.get('visit_order', ()) and result['decisions']['inlined_sites'] == len(clones)
    linked = built[-1]
    entry = output + ranges[exports['driver']][0][0]
    inputs = [(n, 0, expected_result(n)) for n in CHECK_INPUTS]
    guest = InstructionPaths(loaded)
    execution = numerics.execute(raw, loaded, entry, inputs, trace=guest, linked=linked, output=output)
    memory = module.get_memory_mapped_image().ljust(output, b'\0') + linked
    hardware, reached = hardware_paths(directory, memory, entry, CHECK_INPUTS, expected_result)
    hardware.compare(guest)
    names = {rva: name for name, rva in exports.items()}
    visits_by_name = {name: dict(source=reached[rva], linked=reached[output + ranges[rva][0][0]])
                      for name, rva in exports.items() if rva in ranges}
    if report_untranslated:
        execution['paths_sha256'] = hardware.digest()
        visits_by_name.update((name, dict(source=reached[rva], linked=None))
                              for name, rva in exports.items() if rva not in ranges)
    driver = exports['driver']

    def named_candidates(which):
        return {names[r]: dict(bytes=n, tail_only=tail) for r, (n, tail) in comparison.get(which, {}).items()}

    return dict(settings=policy._asdict() if policy is not None else None,
                pass_names=[stage['name'] for stage in stages[1:]],
                initial_candidates=named_candidates('before'), final_candidates=named_candidates('after'),
                visit_order=[names[r] for r in visits], clones=[(names[a], names[b]) for a, _, _, b in clones],
                blocks_returned_by_clones=comparison.get('cascade_registrations', 0),
                candidate_input=native['workers']['admitted']['count'],
                decode_outcomes=native['workers']['worker_return_values'], retained=sorted(source.functions),
                driver_placement=dict(initial=built[3][driver, 0][-1], final=built[2][driver, 0],
                                      size=built[3][driver, 0][2], budget=blocks[driver][0].padding_budget),
                function_order=order, linked_bytes=len(linked),
                linked_sha256=compiler.sha(linked), entry_visits=visits_by_name, execution=execution)


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        switches = stack_operations(vendor)
        values, short = range(128), ('tail', 'bounce', 'leaf')
        windows = {}
        for width in (0, 7, 8):
            module, raw, section, exports = compile_fixture(directory, cc, short_window=width)
            code = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            failure_positions = []
            decoded = compiler.independent_decode(code, section.VirtualAddress, failures=failure_positions)
            wire, guest, profile = numerics.measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in values],
                                                          filename=FILENAME, trace_factory=InstructionPaths)
            if not windows:
                first_code, first_profile, first_exports, first_raw = code, profile, exports, raw
                hardware, reached = hardware_paths(directory, module.get_memory_mapped_image(), exports['driver'], values)
            else:
                field_offsets = [module.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')]
                field_offsets.extend(row.struct.get_field_absolute_offset('EndAddress') for row in module.DIRECTORY_ENTRY_EXCEPTION
                                     if row.struct.BeginAddress in {exports[n] for n in short})
                allowed = {i for field in field_offsets for i in range(field, field+4)}
                assert len(field_offsets) == 4
                assert all(a == b or i in allowed for i, (a, b) in enumerate(zip(first_raw, raw, strict=True)))
            assert (code, profile, exports) == (first_code, first_profile, first_exports)
            hardware.compare(guest)
            extents = dict(exception_function_extents(module, section))
            lengths = {name: extents[exports[name]] - exports[name] for name in short}
            assert tuple(lengths.values()) == ((2, 3, 5) if width == 0 else (width,)*3)
            cases = {}
            for loaded in compiler.BASES:
                source = build(module, section, decoded, wire, tool, loaded, decoder_failures=failure_positions)
                rejected = source.evidence.get('short_decode_windows', ())
                assert dict(rejected) == ({exports[n]: extents[exports[n]] for n in short} if width < 8 else {})
                assert set(source.functions) == set(exports.values()).difference(dict(rejected))
                for name, config in (POLICIES if width == 8 else {'stock': InlineOptions()}).items():
                    result = compare_policy(directory, vendor, module, raw, section, exports, wire, decoded,
                                            failure_positions, loaded, source, tool, config)
                    assert result['decode_outcomes'] == ({'0': 3, '1': 6} if width < 8 else {'1': 9})
                    assert cases.setdefault(name, result) == result, (width, name, loaded)
                    gc.collect()
            windows[str(width)] = dict(executable_sha256=compiler.sha(raw), profile_sha256=compiler.sha(wire),
                                       declared_window_bytes=lengths, cases=cases)
        assert windows['0']['cases'] == windows['7']['cases']
        stock, disabled, top = (cases[k] for k in ('stock', 'disabled', 'non_leaf_top_down'))
        assert stock['initial_candidates']['stack_bits'] == dict(bytes=7, tail_only=True)
        assert stock['initial_candidates']['argument_bits'] == dict(bytes=7, tail_only=False)
        assert all(stock['initial_candidates'][n]['tail_only'] for n in ('plain', 'outer', 'stack'))
        assert stock['clones'] == [('driver', 'argument_bits'), ('driver', 'tail')]
        assert top['visit_order'] == list(reversed(stock['visit_order']))
        assert top['clones'] == [('tail', 'stack'), ('driver', 'argument_bits')]
        assert ('tail', 'stack') not in cases['top_down_keep_stack_calls']['clones']
        assert ('driver', 'bounce') in cases['include_trampolines']['clones']
        assert disabled['clones'] == [] and len(disabled['pass_names']) == 12 and len(stock['pass_names']) == 13
        assert disabled['driver_placement'] == dict(initial=192, final=178, size=11, budget=11)
        assert disabled['entry_visits']['argument_bits']['linked'] == stock['entry_visits']['stack_bits']['linked'] == 3
        assert stock['entry_visits']['argument_bits']['linked'] == 0
        assert cases['non_leaf']['linked_sha256'] == stock['linked_sha256'] != disabled['linked_sha256']
    return dict(dll_sha256=compiler.REFERENCE_SHA256, load_addresses=compiler.BASES, exports=exports,
                text_sha256=compiler.sha(code), source_profile=first_profile, stack_opcode_widths=switches,
                source_entry_visits={name: reached[rva] for name, rva in exports.items()},
                execution_inputs=CHECK_INPUTS, windows=windows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
