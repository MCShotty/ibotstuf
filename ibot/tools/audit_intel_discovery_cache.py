"""Follow original PE discovery from the compiler's storage gate into a fresh cache reader."""

import argparse
from collections import defaultdict
import gc
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.compiler_sections import section_at
from ibot.reference.discovery_cache import DiscoveryRange, cached_layout, discovery_ranges, read_discovery_ranges
from . import audit_intel_adjacent_table_lifting as adjacent
from . import audit_intel_profiled_table_addressing as f
from . import audit_package_mono_table_sections as warm
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_x86_native_decode import RETURN, STACK
from .audit_package_mono_compiler_intake import FACTORY


ROW_VTABLE, LOOKUP, WRITE = 0x1ec4598, 0xbbf50, 0xc1290
APPEND_FUNCTION, APPEND_TABLE, PRODUCED = 0x16994d, 0x169bc9, 0x169c9c


def instructions(dll, vendor):
    code, spans = observe_instruction_ranges(dll, vendor, {
        'storage_gate': (0x18121d, 0x18123f), 'discovery_storage': (0x18133a, 0x181392),
        'missing_descriptor': (0x186a70, 0x186a77), 'request_new_records': (0x18dc94, 0x18dca5),
        'forward_request': (0x18aa42, 0x18aa4c), 'compiler_request': (0x13903b, 0x139044),
        'test_request': (0x1698ad, 0x1698c4), 'function_range': (0x16990f, 0x169952),
        'table_extent': (0x169b81, 0x169bce), 'save_vector': (0x18b2c0, 0x18b2da),
        'serialize_row': (0xd21e7, 0xd221b), 'finish_cache_root': (0xc1d25, 0xc1d5e),
        'file_header': (0xc1eaf, 0xc1ee6), 'read_file_header': (0x187698, 0x1876b3),
        'accept_file_type': (0x1876e5, 0x1876fb), 'read_typed_row': (0x189a42, 0x189a91),
        'function_prefix': (0x18b6a0, 0x18b6ba), 'restore_extent': (0x18b70e, 0x18b73e),
        'table_suffix': (0x18cc60, 0x18cca3),
        'kind_default': (0x1f05ca, 0x1f05d1), 'factory_default': (0x139cbe, 0x139cc5),
        'decoder_store': (0x1a51b2, 0x1a51be), 'copy_read_write': (0x1ab139, 0x1ab152),
        'copy_store': (0x1ab0c0, 0x1ab0c4)})
    calls = []
    for section in vendor.sections:
        if section.IMAGE_SCN_MEM_EXECUTE:
            raw = section.get_data()[:section.Misc_VirtualSize]
            for match in re.finditer(b'[\xe8\xe9]', raw[:-4]):
                pc = section.VirtualAddress + match.start()
                target = pc + 5 + struct.unpack_from('<i', raw, match.start() + 1)[0]
                if target == 0x1f04b0:
                    assert match.group() == b'\xe8' and code[pc].op_str == hex(target)
                    calls.append(pc)
    assert calls == [0x1a51b2, 0x1ab139, 0x1ab148]
    assert code[0x1a51b8].op_str == 'dword ptr [rax], 0' and code[0x1ab0c1].op_str == 'dword ptr [rax], r15d'
    assert code[0x169b8b].op_str == 'rcx, 1' and code[0x169b8e].op_str == 'rcx, -0x80'
    assert rip_target(code[0x169ba0], 1) == ROW_VTABLE and code[0x18b2d5].op_str == hex(WRITE)
    assert vtable_class(vendor, ROW_VTABLE) == '.?AVFuncDiscoveryInfo@@'
    return dict(ranges=spans, direct_rel32_kind_accessor_sites=calls)


def native_rows(p, vector):
    first, last, capacity = p.get(vector, '3Q')
    assert first <= last <= capacity and (last - first) % 32 == 0
    rows = []
    for item in range(first, last, 32):
        vtable, rva, size, tag = p.get(item, '3QB')
        assert vtable == p.base + ROW_VTABLE and tag in (0, 1)
        rows.append(DiscoveryRange(rva, size, bool(tag)))
    return tuple(rows)


def module_descriptor(p, digest):
    assert len(digest) == 64
    descriptor = p.reserve(0xc0)
    stored = p.reserve(len(digest))
    p.vm.mem_write(stored, digest)
    p.put(descriptor + 8, 'I', 2)
    p.put(descriptor + 0x20, '3Q', stored, stored + len(digest), stored + len(digest))
    p.put(descriptor + 0x98, '16sQQ', b'', 0, 15)
    return descriptor


class CacheCompiler(f.compiler.writer.ModuleCompiler):
    def __init__(self, vendor, module, raw, loaded, filename, settings):
        super().__init__(vendor, module, raw, loaded, filename=filename)
        self.storage = settings
        self.descriptor = 0
        self.lookups, self.forwarded, self.appended = [], [], []
        self.watch((LOOKUP, FACTORY, 0x1698b4, APPEND_FUNCTION, APPEND_TABLE, PRODUCED), self.observe)

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        for offset, value in zip((0x258, 0x250), self.storage, strict=True):
            setting, = self.get(options + offset, 'Q')
            self.put(setting + 0x30, 'I', value)
        self.put(FRAME + 0xe88, 'Q', self.path)

    def observe(self, vm, pc, size, site):
        reg = vm.reg_read
        if site == LOOKUP:
            module = reg(x.UC_X86_REG_RCX)
            length, capacity = self.get(module + 0x10, '2Q')
            name = self.get(module, 'Q')[0] if capacity >= 16 else module
            assert bytes(vm.mem_read(name, length)) == self.filename.encode()
            key = reg(x.UC_X86_REG_RDX)
            assert self.get(key + 0x10, '2Q') == (0, 15)
            sp = reg(x.UC_X86_REG_RSP)
            caller, = self.get(sp, 'Q')
            self.lookups.append(caller - self.base)
            vm.reg_write(x.UC_X86_REG_RAX, self.descriptor)
            vm.reg_write(x.UC_X86_REG_RSP, sp + 8)
            vm.reg_write(x.UC_X86_REG_RIP, caller)
        elif site == FACTORY:
            self.forwarded.append(self.get(reg(x.UC_X86_REG_RSP) + 0x48, 'B')[0])
        elif site == 0x1698b4:
            self.forwarded.append(self.get(reg(x.UC_X86_REG_RAX), 'B')[0])
        elif site == PRODUCED:
            ctx, = self.get(reg(x.UC_X86_REG_RBP) + 0x1d0, 'Q')
            self.produced = native_rows(self, ctx + 8)
            assert tuple(self.appended) == self.produced
        else:
            vtable, rva, size, flag = self.get(reg(x.UC_X86_REG_RDX), '3QB')
            assert vtable == self.base + ROW_VTABLE and flag == (site == APPEND_FUNCTION)
            self.appended.append(DiscoveryRange(rva, size, bool(flag)))

    def serialize(self, raw, *, compiler_pairs=False):
        self.descriptor = module_descriptor(self, hashlib.sha512(raw).digest())
        vector = FRAME + 0x608
        assert native_rows(self, vector) == self.produced
        if compiler_pairs:
            self.outer_registers(self.loaded, self.loaded + self.image_size)
            self.run(0x18b267, 0xc1d5e)
        else:
            pairs = self.reserve(0x50)
            self.call(0x19ca40, pairs)
            stack = STACK + 0xf008
            self.put(stack, 'Q', RETURN)
            for reg, value in ((x.UC_X86_REG_RSP, stack), (x.UC_X86_REG_RCX, self.path),
                               (x.UC_X86_REG_RDX, vector), (x.UC_X86_REG_R8, pairs)):
                self.vm.reg_write(reg, value)
            self.run(WRITE, 0xc1d5e)
        builder, = self.get(self.vm.reg_read(x.UC_X86_REG_RBP) + 0x1158, 'Q')
        size, = self.get(builder + 0x38, 'I')
        address, = self.get(builder + 0x48, 'Q')
        assert self.lookups == [0x181392, 0xc12e5]
        return bytes(self.vm.mem_read(address, size))


def read_warm(vendor, module, loaded, payload, filename, digest, probes):
    p = warm.SectionCompiler(vendor, module, loaded, ())
    frame = warm.FRAME
    data = warm.SCRATCH + 0x20000
    assert len(payload) <= 0x20000
    p.vm.mem_write(data, payload)
    p.put(frame + 0x2c0, '3Q', data, data + len(payload), data + len(payload))
    p.invoke(0x19ca40, frame + 0xc00)
    assert p.run(0x187a69, 0x18a2cb, stops=(0x18a2c9,)) == 0x18a2cb
    assert p.vm.reg_read(x.UC_X86_REG_SIL) == 1
    length, capacity = p.get(frame + 0x4b0, '2Q')
    name = p.q(frame + 0x4a0) if capacity >= 16 else frame + 0x4a0
    assert bytes(p.vm.mem_read(name, length)) == filename.encode()
    start, end = p.get(frame + 0x518, '2Q')
    assert p.get(frame + 0x500, 'I') == (2,) and bytes(p.vm.mem_read(start, end - start)) == digest
    rows = native_rows(p, frame + 0xbd0)
    functions, sections = cached_layout(read_discovery_ranges(payload), loaded)
    tree = warm.SCRATCH + 0x6800
    p.put(frame + 0xe90, 'Q', loaded)
    p.put(frame + 0xbf8, 'Q', warm.SCRATCH + 0x6500)
    p.put(frame + 0xc0, '2Q', tree, 0)
    put_address_tree(p, tree, ())
    p.run(0x18b655, 0x18b8d9)
    index = FunctionDiscoveryProbe.read_index(p, frame + 0xc0)
    assert tuple(p.get(obj, '2Q') for address, obj in index) == functions
    assert tuple(address for address, _ in index) == tuple(address for address, _ in functions)
    count = p.vm.reg_read(x.UC_X86_REG_R13)
    assert count == len(sections)
    p.put(frame + 0xdb8, 'Q', count)
    p.put(frame + 0x690, 'Q', loaded)
    p.put(frame + 0x820, 'Q', warm.CTX)
    p.run(0x18cc20, 0x18ce6a)
    ordered = sorted(sections, key=lambda s: s.start)
    addresses = {loaded + rva for rva in probes}
    for section in sections:
        addresses.update((section.start - 1, section.start, section.start + section.size - 1, section.start + section.size))
    for address in addresses:
        assert p.section(address) == section_at(ordered, address)
    return rows, [[s.start - loaded, s.size, s.alignment, s.flags] for s in sections]


def run_case(vendor, module, raw, section, filename, wire, decoded, loaded, warm_base, storage, probes):
    prior = f.compiler.replay(vendor, module, section, wire, decoded, loaded, filename=filename)
    p = CacheCompiler(vendor, module, raw, loaded, filename, storage)
    f.compiler.writer.initialize_handler_cache(p, vendor)
    intake = f.compiler.writer.replay_compiler(p, vendor, module, section, wire, decoded, prior, loaded)
    request = int(storage == (0, 1))
    assert p.lookups == ([0x181392] if request else []) and p.forwarded == [request, request]
    if not request:
        assert not p.produced
        return dict(lookup=False, factory_and_lifter=p.forwarded, records=0)
    function_sizes = {rva: p.get(obj + 8, 'Q')[0] for rva, obj in p.functions().items()}
    by_owner = defaultdict(list)
    for row in prior['compiler']['tables_after_frequency']:
        by_owner[row['owner']].append((row['table'], row['slots']))
    expected = discovery_ranges(function_sizes, by_owner)
    assert p.produced == expected
    payload = p.serialize(raw)
    assert read_discovery_ranges(payload) == expected
    observed, sections = read_warm(vendor, module, warm_base, payload, filename, hashlib.sha512(raw).digest(), probes)
    assert observed == expected
    return dict(lookup=True, factory_and_lifter=p.forwarded, rows=observed, table_sections=sections,
                early_tables=[[r['owner'], r['table'], r['slots']] for r in prior['compiler']['tables_after_frequency']],
                omitted_at_lift=intake['compiler']['omitted_source_rvas'], payload_bytes=len(payload),
                payload_sha256=hashlib.sha256(payload).hexdigest())


def compare_bases(vendor, module, raw, section, name, wire, decoded, bases, probes):
    runs = []
    for loaded, warm_base in zip(bases, reversed(bases), strict=True):
        runs.append(run_case(vendor, module, raw, section, name, wire, decoded, loaded, warm_base, (0, 1), probes))
        gc.collect()
    assert runs[0] == runs[1]
    return dict(filename=name, pe_sha256=f.compiler.sha(raw), profile_sha256=f.compiler.sha(wire),
                cold_bases=bases, warm_bases=bases[::-1], **runs[0])


def audit(dll, library, cc):
    vendor, zlib, raw_zlib, zsection, zdecode = f.compiler.program_inputs(dll, library)
    spans = instructions(dll, vendor)
    cases, gate_controls = {}, {}
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for mode, name in enumerate(f.MODES):
            module, raw, section, exports = f.compile_numerical_dll(directory, cc, f.MODULE, f.FIXTURE, '',
                flags=(f'-DADDRESSING={mode}',), preferred_base=f.BASES[0])
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            args = [(n, 0, f.expected(n)) for n in f.PROFILE_INPUTS]
            wire, _, _ = f.measure_profile(raw, module, exports, args, filename=f.MODULE, trace_factory=f.InstructionPaths)
            table, _ = f.source_targets(module, mode == 0)
            cases[name] = compare_bases(vendor, module, raw, section, f.MODULE, wire, decoded, f.BASES, [table])
            assert len(cases[name]['table_sections']) == (mode == 0)
            if mode == 0:
                for storage in ((0, 0), (1, 0), (1, 1)):
                    gate_controls[str(storage)] = run_case(vendor, module, raw, section, f.MODULE, wire, decoded,
                                                           *f.BASES, storage, [table])
                    gc.collect()
        for label, same, selected in (('overlap', False, adjacent.INPUTS), ('same_owner', True, adjacent.INPUTS),
                                      ('first_only', False, [4*n + (n & 1) for n in adjacent.INPUTS])):
            flags = (f'-DSAME_OWNER={int(same)}', '-DGAP=0')
            module, raw, section, exports = f.compile_numerical_dll(directory, cc, adjacent.MODULE, adjacent.SOURCE, '',
                                                                     flags=flags, preferred_base=f.BASES[0])
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            wire, _, _ = f.measure_profile(raw, module, exports, [(n, 0, adjacent.expected(n)) for n in selected],
                                           filename=adjacent.MODULE, trace_factory=f.InstructionPaths)
            cases[label] = compare_bases(vendor, module, raw, section, adjacent.MODULE, wire, decoded, f.BASES, ())
            assert cases[label]['omitted_at_lift'] == ([exports['first']] if label == 'overlap' else [])
    wire = f.compiler.verified_workload_profile(raw_zlib)
    cases['zlib'] = compare_bases(vendor, zlib, raw_zlib, zsection, f.compiler.MODULE, wire, zdecode, f.compiler.BASES, ())
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, instructions=spans, gate_order=['all_storage', 'discovery_storage'],
                other_gate_controls=gate_controls, cases=cases,
                scope='The compiler, uncompressed cache writer, FlatBuffer verifier, row reader and section constructors '
                      'execute in the stock DLL. Module registry lookup, Windows services and the empty auxiliary map '
                      'are controlled. Each payload is consumed in a fresh machine at the opposite load address.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('zlib_dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.zlib_dll, args.cc), indent=2) + '\n')
