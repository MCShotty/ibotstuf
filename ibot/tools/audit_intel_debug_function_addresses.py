"""Verify Intel's address-based function exclusion on initialized options and compiler indexes."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.debug_function_addresses import (
    PREFERRED_TEXT, debug_address_list, debug_excluded_functions, preferred_debug_address,
)
from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_register_tail import execute as execute_at_base
from .audit_intel_retained_unwind_intake import DONE
from .audit_intel_speculative_filter_pe import _call_bindings, _execute_fixture, compile_fixture, measure_source
from .audit_intel_thunk_overlap import MARKED
from .audit_intel_x86_native_decode import RETURN
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import DISPATCH_START, FACTORY, ExceptionReaders, Handoff
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, independent_decode
from .audit_package_mono_optimization_passes import ModuleCompiler
from .compiler_application_preset import apply_application_preset
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace, MODULE, MODULE_SHA256


SETTING = 'DebugNoOptimizeFuncAddresses'
SETTING_SLOT = 0x118
FIRST_TEXT, FIRST_TEXT_READY, LOADED_TEXT = 0x1811BD, 0x1811D2, 0x22542B0
FILTER, FILTER_DONE = 0x184506, 0x1848B0
PARSE, PARSED, LOOKUP, QUEUE, DESTROY, ERASE = 0x17F6D0, 0x184544, 0x1845EF, 0x184606, 0x18474E, 0x18476E
FUNCTION_CTOR, INDEX_INSERT = 0x19CE40, 0x141110
NEW, DELETE, ASSIGN_STRING = 0x3BA2AC, 0x3BA304, 0x88E30
CRT_C_LOCALE, CRT_THREAD, CRT_API_PAGE = 0x16F14C8, 0x1712F20, 0x2366000
SERVICES = ('LoadLibraryExW', 'GetProcAddress', 'VirtualProtect', 'AreFileApisANSI', 'EncodePointer',
            'FlsAlloc', 'FlsGetValue', 'FlsSetValue', 'SetLastError')
PATHS = (r'C:\Tests\ExtentLab.exe', r'D:/Tests/hOLLOW kNIGHT sILKSONG.ExE', r'D:/Tests/hOGWARTSlEGACY.ExE')
MODULE_NAME = 'numeric-debug-list.dll'


def inspect(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {
        'install_first_code_section_start': (FIRST_TEXT, FIRST_TEXT_READY),
        'parse_hexadecimal_address_fields': (PARSE, 0x17FC9A),
        'select_and_remove_exact_function_starts': (FILTER, FILTER_DONE),
        'construct_pre_lift_function_object': (FUNCTION_CTOR, 0x19CF9C),
    })
    assert rip_target(code[FILTER], 1) == OPTIONS_GLOBAL
    assert code[0x18450D].operands[1].mem.disp == SETTING_SLOT
    assert code[0x184587].operands[1].imm == PREFERRED_TEXT
    assert rip_target(code[0x1845D7], 1) == rip_target(code[0x1811CB], 0) == LOADED_TEXT
    assert code[0x17F73B].operands[1].imm == ord(',') and code[0x17F8AA].operands[1].imm == 0x800
    for site, target in ((0x18453F, PARSE), (LOOKUP, 0x3B8340), (QUEUE, 0x16D7B0),
                         (DESTROY, 0x1AF350), (0x18475F, DELETE), (ERASE, 0x19D450)):
        assert code[site].op_str == hex(target)
    return ranges


class AddressFilterCompiler(ModuleCompiler):
    def __init__(self, image, module, raw, loaded, *, filename=MODULE, configured=None):
        super().__init__(image, module, raw, loaded, filename=filename)
        self.vendor, self.configured = image, configured
        self.fls_value = 0
        self.libraries = {}
        self.services = {}
        imports = {i.name.decode(): i.address for lib in image.DIRECTORY_ENTRY_IMPORT for i in lib.imports if i.name}
        for i, name in enumerate(SERVICES):
            stub = RETURN + 0x8a0 + 8 * i
            self.services[name] = stub
            self.vm.mem_write(stub, b'\xc3')
            self.put(imports[name], 'Q', stub)
            self.vm.hook_add(UC_HOOK_CODE, self.locale_service, name, begin=stub, end=stub)
        assert self.call(CRT_C_LOCALE) & 0xff == 1
        assert self.call(CRT_THREAD) & 0xff == 1

    def locale_service(self, vm, pc, size, name):
        first, second, third, fourth = (vm.reg_read(r) for r in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX,
                                                               x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        if name == 'LoadLibraryExW':
            library = bytes(vm.mem_read(first, 128)).decode('utf-16-le').split('\0', 1)[0]
            assert not second and third == 0x800 and (library == 'kernel32' or library.startswith('api-ms-win-'))
            value = self.libraries.setdefault(library, 0x7700 + len(self.libraries))
        elif name == 'GetProcAddress':
            assert first in self.libraries.values()
            symbol = bytes(vm.mem_read(second, 128)).split(b'\0', 1)[0].decode('ascii')
            value = self.services.get(symbol, 0) if symbol == 'AreFileApisANSI' else 0
        elif name == 'VirtualProtect':
            assert (first, second) == (self.base + CRT_API_PAGE, 0x100) and third in (2, 4)
            permissions = {2: UC_PROT_READ, 4: UC_PROT_READ | UC_PROT_WRITE}
            current = next(prot for start, end, prot in vm.mem_regions() if start <= first <= end)
            previous, = (mode for mode, flags in permissions.items() if flags == current)
            self.put(fourth, 'I', previous)
            vm.mem_protect(first, 0x1000, permissions[third])
            value = 1
        elif name == 'EncodePointer':
            value = first
        elif name == 'SetLastError':
            self.last_error, value = first & 0xffffffff, 0
        elif name == 'FlsAlloc':
            assert first == self.base + 0x1713124
            value = 7
        elif name == 'FlsGetValue':
            assert first == 7
            value = self.fls_value
        elif name == 'FlsSetValue':
            assert first == 7
            self.fls_value, value = second, 1
        else:
            assert name == 'AreFileApisANSI'
            value = 1
        vm.reg_write(x.UC_X86_REG_RAX, value)

    def borrowed_string(self, text):
        data = text.encode('ascii')
        addr = self.reserve(32)
        if len(data) < 16:
            self.put(addr, '16s2Q', data, len(data), 15)
        else:
            buf = self.reserve(len(data) + 1)
            self.vm.mem_write(buf, data + b'\0')
            self.put(addr, 'Q8x2Q', buf, len(data), len(data) | 15)
        return addr

    def settings(self):
        super().settings()
        if self.configured is not None:
            options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
            target, = self.get(options + SETTING_SLOT, 'Q')
            self.call(ASSIGN_STRING, target + 0x30, self.borrowed_string(self.configured))

    def install_first_text(self, vector):
        frame = self.vm.context_save()
        self.put(FRAME + 0xae8, 'Q', vector)
        self.vm.reg_write(x.UC_X86_REG_RBP, FRAME)
        self.run(FIRST_TEXT, FIRST_TEXT_READY)
        self.vm.context_restore(frame)
        return self.get(self.base + LOADED_TEXT, 'Q')[0]

    def prepare_discovery(self, *args):
        result = super().prepare_discovery(*args)
        self.install_first_text(result[0])
        return result

    def parse(self, text):
        vector = self.reserve(24)
        self.call(PARSE, self.borrowed_string(text), vector)
        result = qwords(self, vector)
        start, _, limit = self.get(vector, '3Q')
        if start:
            self.call(DELETE, start, limit - start)
        return result

    def seed_index(self, addresses):
        tree = FRAME + 0xc0
        shared, key = self.reserve(16), self.reserve(8)
        head = self.call(NEW, 0x30)
        self.put(head, '3QH', head, head, head, 0x101)
        self.put(tree, '2Q', head, 0)
        objects = {}
        for address in reversed(addresses):
            obj = self.call(NEW, 0x198)
            assert self.call(FUNCTION_CTOR, obj, shared) == obj
            self.put(obj, '2Q', address, 1)
            self.put(key, 'Q', address)
            self.put(self.call(INDEX_INSERT, tree, key), 'Q', obj)
            objects[address] = obj
        assert dict(self.read_index(tree)) == objects
        return objects


def qwords(machine, vector):
    first, end, limit = machine.get(vector, '3Q')
    assert first <= end <= limit and (end - first) % 8 == 0
    return machine.get(first, f'{(end - first) // 8}Q') if end != first else ()


def compare_index(machine, addresses, text, loaded_text):
    original = machine.seed_index(addresses)
    parsed, looked_up, queued, destroyed, erased = [], [], [], [], []

    def observe(vm, pc, size, rva):
        if rva == PARSED:
            parsed.extend(qwords(machine, FRAME + 0x600))
        elif rva == LOOKUP:
            looked_up.append(vm.reg_read(x.UC_X86_REG_R8))
        elif rva == QUEUE:
            queued.append(machine.get(vm.reg_read(x.UC_X86_REG_R8), 'Q')[0])
        elif rva == DESTROY:
            destroyed.append(vm.reg_read(x.UC_X86_REG_RCX))
        else:
            erased.append(vm.reg_read(x.UC_X86_REG_RDX))

    machine.vm.reg_write(x.UC_X86_REG_RBP, FRAME)
    machine.vm.reg_write(x.UC_X86_REG_RSP, FRAME - 0x80)
    hooks = machine.watch((PARSED, LOOKUP, QUEUE, DESTROY, ERASE), observe)
    machine.vm.ctl_flush_tb()
    try:
        machine.run(FILTER, FILTER_DONE)
    finally:
        for hook in hooks:
            machine.vm.hook_del(hook)
    excluded = debug_excluded_functions(addresses, loaded_text, text)
    remaining = {addr: original[addr] for addr in addresses if addr not in excluded}
    assert tuple(parsed) == debug_address_list(text)
    assert looked_up == ([preferred_debug_address(a, loaded_text) for a in addresses] if text else [])
    assert tuple(queued) == tuple(erased) == excluded
    assert destroyed == [original[a] for a in excluded]
    assert all(obj not in machine.allocations for obj in destroyed)
    assert dict(machine.read_index(FRAME + 0xc0)) == remaining
    return dict(parsed=parsed, comparisons=len(looked_up), destroyed=len(destroyed),
                excluded_rvas=[a - machine.loaded for a in excluded],
                retained_rvas=[a - machine.loaded for a in remaining])


def compare_presets(image, module, raw, catalog):
    policies = [process_preset(path, *catalog) for path in PATHS]
    targets = {a for policy in policies for a in debug_address_list(policy['settings'][SETTING])}
    preferred = sorted({PREFERRED_TEXT + 0x80, PREFERRED_TEXT + 0xa0} |
                       {a + delta for a in targets for delta in (-1, 0, 1)})
    controls = ('', '0x140001100,140001101, +0X140001102-terminator', 'xyz,0x,+1,-1',
                '0xffffffffffffffff,0x10000000000000000', '0x140001100,, \t,0x140001102,',
                '0x140001100 0x140001102')
    cases, parsing = {}, []
    for loaded in BASES:
        machine = AddressFilterCompiler(image, module, raw, loaded)
        vector, selected = machine.sections(module, module.get_data(0, module.OPTIONAL_HEADER.SizeOfHeaders), loaded)
        loaded_text = machine.install_first_text(vector)
        assert loaded_text == selected[0][0]
        addresses = tuple(loaded_text + a - PREFERRED_TEXT for a in preferred)
        records = []
        for path, policy in zip(PATHS, policies, strict=True):
            machine.settings()
            native = apply_application_preset(machine, image, path)
            assert native['settings_after'] == policy['settings'] and native['callback_rva'] == policy['callback_rva']
            text = native['settings_after'][SETTING]
            records.append(dict(path=path, callback_rva=native['callback_rva'], text=text,
                                **compare_index(machine, addresses, text, loaded_text)))
        assert [len(row['excluded_rvas']) for row in records] == [0, 1, 4]
        cases[loaded] = dict(text_rva=loaded_text-loaded, presets=records)
        result = [dict(text=text, addresses=machine.parse(text)) for text in controls]
        assert all(row['addresses'] == debug_address_list(row['text']) for row in result)
        assert not parsing or parsing == result
        parsing = result
    assert cases[BASES[0]] == cases[BASES[1]]
    return dict(preferred_candidates=preferred, load_addresses=BASES, result=cases[BASES[0]], parsing=parsing)


def lift_numerical_module(machine, module, section, wire, decoded, baseline, retained):
    machine.apply_image_relocations(module)
    start = section.VirtualAddress
    vector, root, outgoing, incoming, _ = machine.prepare_discovery(module, wire, start, start + section.Misc_VirtualSize)
    loaded = machine.loaded
    outcomes = {a-loaded: {b-loaded: count for b, count in group.items()} for a, group in outgoing.items()}
    windows, failures, _ = machine.scan(module, section, outcomes, {a-loaded for a in incoming}, decoded)
    machine.decode(windows, failures)
    assert machine.select(root)['tables_after_frequency'] == 0
    machine.run(FILTERED, MARKED)
    assert list(machine.functions()) == baseline
    machine.handoff(vector, module)
    machine.run(MARKED, FILTER_DONE)
    functions = machine.functions()
    assert list(functions) == retained

    readers = ExceptionReaders(machine, machine.vendor, module, dict(exception_function_extents(module, section)))
    machine.run(FILTER_DONE, DONE)
    readers.finish(functions)
    machine.run(DONE, FACTORY)
    handoff = Handoff(machine, {'compiler': {'retained_table_jumps': [], 'tables_after_frequency': []}}, functions)
    machine.run(FACTORY, DISPATCH_START)
    handoff.finish(module, section)


def evaluate_at_placement(raw, loaded, entries, expected, *, linked=b'', output_rva=0):
    driver_trace = BranchTrace(loaded)
    returns = 0
    for name, entry in entries.items():
        inputs = [(arg & 0xffffffff, 0, result)
                  for arg, result in zip(expected['arguments'], expected['returns'][name], strict=True)]
        trace = driver_trace if name == 'driver' else None
        result = execute_at_base(raw, loaded, entry, inputs, trace=trace, linked=linked, output=output_rva)
        returns += result['checked_returns']
    return returns, driver_trace.branches


def compare_numerical_case(image, directory, module, raw, section, exports, wire, decoded, loaded, setting, tool, profile):
    source = build(module, section, decoded, wire, tool, loaded, debug_no_optimize_func_addresses=setting)
    baseline = sorted(exports.values())
    removed = debug_excluded_functions(baseline, section.VirtualAddress, setting)
    retained = [rva for rva in baseline if rva not in removed]
    assert list(source.functions) == retained
    if setting:
        assert source.evidence['debug_address_filter'] == dict(first_text_rva=section.VirtualAddress, removed=list(removed))
    else:
        assert 'debug_address_filter' not in source.evidence
    machine = AddressFilterCompiler(image, module, raw, loaded, filename=MODULE_NAME, configured=setting)
    initialize_handler_cache(machine, image)
    lift_numerical_module(machine, module, section, wire, decoded, baseline, retained)
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    bindings = _call_bindings(source, exports['driver'])
    expected = [(pc, 'function' if dst in retained else 'source', dst) for pc, dst, _ in profile['driver_calls']]
    assert bindings == expected

    predicted = predict(source, tool)
    blocks, forms, order, _, _ = predicted
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    assert machine.output == loaded + output_rva
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    compiler = verify_native_prediction(machine, image, module, section, predicted, built, ranges)
    linked = built[-1]
    assert set(ranges) == set(retained)
    entries = {name: output_rva + ranges[rva][0][0] for name, rva in exports.items() if rva in ranges}
    count, branch_edges = evaluate_at_placement(raw, loaded, entries, profile, linked=linked, output_rva=output_rva)
    source_image = module.get_memory_mapped_image()
    assert len(source_image) <= output_rva
    _, execution = _execute_fixture(directory, source_image.ljust(output_rva, b'\0') + linked, entries)
    assert execution['returns'] == {name: profile['returns'][name] for name in entries}
    assert execution['hardware_invocations'] == count
    source_calls = [(pc, dst, n) for pc, dst, n in execution['driver_calls'] if dst < output_rva]
    assert sorted(dst for _, dst, _ in source_calls) == sorted(removed)
    assert all(pc >= output_rva and n == len(profile['arguments']) for pc, _, n in source_calls)
    assert source_calls == [(pc, dst, n) for (pc, dst), n in sorted(branch_edges.items())
                            if pc >= output_rva and dst < output_rva]
    return dict(setting=setting, removed=removed, retained=retained, bindings=bindings, source=source.evidence,
                compiler=compiler, ranges=ranges, output_rva=output_rva, linked_bytes=len(linked), execution=execution,
                placement_execution=dict(returns=count, driver_source_calls=source_calls))


def compare_numerical_pe(image, directory, cc, tool):
    filename = MODULE_NAME
    module, raw, section, exports = compile_fixture(directory, cc, filename)
    wire, measured = measure_source(directory, module, raw, section, exports, filename=filename)
    profile = measured['execution']
    text = section.VirtualAddress
    decoded = independent_decode(module.get_data(text, section.Misc_VirtualSize), text)
    configured = ','.join(hex(preferred_debug_address(rva, text)) for rva in
                          (exports['exact'], exports['short_one'] + 1, exports['short_nop']))
    results, original_checks = [], []
    for loaded in BASES:
        count, branches = evaluate_at_placement(raw, loaded, exports, profile)
        assert count == profile['hardware_invocations']
        assert all(branches[pc, target] == n for pc, target, n in profile['driver_calls'])
        original_checks.append(dict(loaded=loaded, returns=count))
        records = [compare_numerical_case(image, directory, module, raw, section, exports, wire, decoded, loaded,
                                          setting, tool, profile) for setting in ('', configured)]
        assert records[1]['removed'] == (exports['exact'], exports['short_nop'])
        assert records[0]['compiler']['linked_sha256'] != records[1]['compiler']['linked_sha256']
        results.append(records)
    assert results[0] == results[1]
    return dict(source_sha256=sha256(raw).hexdigest(), exports=exports,
                profile_sha256=measured['profile_sha256'], represented_driver_calls=measured['represented_driver_calls'],
                source_execution=profile, source_placement_execution=original_checks, load_addresses=BASES, cases=results[0])


def audit(dll, source, cc, encoder=None):
    raw = source.read_bytes()
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(raw).hexdigest() == MODULE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    ranges = inspect(dll, image)
    preset_indexes = compare_presets(image, pefile.PE(data=raw, fast_load=True), raw, policy_inputs())
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = encoder or build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        numerical_pe = compare_numerical_pe(image, directory, cc, tool)
    return dict(sha256=REFERENCE_SHA256, initialized_source_sha256=MODULE_SHA256, setting=SETTING, llvm_version=llvm,
                preferred_text=PREFERRED_TEXT, first_text_global=LOADED_TEXT, ranges=ranges, index=preset_indexes,
                ordinary_pe=numerical_pe, fixture=dict(windows_services=SERVICES,
                    index='Synthetic starts in native pre-lift function objects with shipped preset settings',
                    ordinary_pe='Compiled numerical PE and measured profile with a configured local address list, '
                                'hardware execution and execution at the two emulated image placements'))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--encoder', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, module, args.cc, args.encoder), indent=2) + '\n')
