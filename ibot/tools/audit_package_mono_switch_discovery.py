"""Run Intel's function discovery and table section builder on four real profiled Mono functions."""

import argparse
import gc
from hashlib import sha256
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn import x86_const as x

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.compiler_sections import CompilerSection
from ibot.reference.profile_records import BRANCH, RANGE, profile_vectors
from .audit_intel_leaf_decode_windows import CONFIGURE, FRAME, SCAN_OPTIONS, STOP
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profile_section_selection import SectionProfileProbe
from .audit_intel_retained_profile_exchange import codeview
from .audit_intel_x86_native_decode import RETURN
from .audit_package_mono_table_sections import FIND_SECTION
from .audit_package_profiled_mono_image import MODULE, MODULE_HASH, TRACE
from .audit_package_trace_catalog import EVIDENCE, read_catalog
from .audit_package_translation_handoff import DEFAULT_FREQUENCY

BUILD_FRAME = FRAME - 0x4000
READ_SLOT, VALID_SLOT, SIZE_TEST = 0x1a5219, 0x1a52c2, 0x1a50d6
RANGES = {
    'ordinary_or_cached_discovery': (0x18121d, 0x181235),
    'test_separate_discovery_cache': (0x18133a, 0x18134b),
    'discovery_cache_default': (0x65fa9, 0x66009),
    'all_storage_default': (0x66009, 0x66070),
    'debug_discovery_default': (0x65949, 0x65986),
    'use_exception_records_default': (0x661e9, 0x66223),
    'strict_discovery_default': (0x662a6, 0x66337),
    'call_function_decoder': (0x181c3a, 0x181ccf),
    'set_last_readable_slot_and_test_minimum': (0x1a50a8, 0x1a50f3),
    'publish_slot_vector_and_base': (0x1a5142, 0x1a51df),
    'read_signed_slots': (0x1a51e4, 0x1a5262),
    'validate_against_instruction_starts': (0x1a5262, 0x1a52de),
    'select_discovered_functions_and_tables': (0x139ad2, 0x139b9d),
    'read_discovered_table_address': (0x139b9e, 0x139be1),
    'read_discovered_kind_and_entry_count': (0x13a30a, 0x13a357),
    'install_section': (0x13a4fb, 0x13a518),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, name in ((0x65fc8, 'EnableFDPersistentStorage'), (0x66028, 'EnableAllPersistentStorage'),
                       (0x65968, 'DebugFunctionDiscovery'), (0x66205, 'UseEHDataForDiscovery'),
                       (0x662d4, 'StrictFuncDiscovery')):
        assert image.get_string_at_rva(rip_target(code[site], 1)).decode() == 'Settings::' + name
    for pc, value in ((0x65fb0, 0), (0x66010, 1), (0x65950, 0), (0x661f0, 1), (0x66330, 0)):
        assert code[pc].operands[1].imm == value
    assert code[READ_SLOT].op_str == 'rdx, dword ptr [rdi]' and code[0x1a521c].op_str == 'rax, [r15 + rdx]'
    assert code[0x181cc8].op_str == '0x1a3400' and code[0x13a513].op_str == '0x2f7100'
    return ranges


class DiscoveryCompiler(SectionProfileProbe):
    arena_size = 48 * 1024 * 1024

    def __init__(self, image, module, loaded, *, filename=MODULE):
        super().__init__(image)
        self.filename = filename
        self.loaded = loaded
        self.image_size = module.OPTIONAL_HEADER.SizeOfImage
        # The section scanner pre-maps the first four pages at its two standard bases.
        prefix = min(self.image_size, 0x4000) if loaded in BASES else 0
        if self.image_size > prefix:
            self.vm.mem_map(loaded + prefix, self.image_size - prefix, UC_PROT_READ)
        self.vm.mem_write(loaded, module.get_memory_mapped_image())
        self.handle_queries = []
        imports = {imp.name: imp.address for library in image.DIRECTORY_ENTRY_IMPORT for imp in library.imports}
        for n, (name, implementation) in enumerate(((b'GetModuleHandleExW', self.module_handle),
                                                    (b'K32GetModuleBaseNameA', self.module_name))):
            stub = RETURN + 0x400 + 8*n
            self.put(imports[name], 'Q', stub)
            self.vm.mem_write(stub, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, implementation, begin=stub, end=stub)

    def module_handle(self, vm, pc, size, data):
        flags, address, out = (vm.reg_read(r) for r in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8))
        assert flags == 6
        present = self.loaded <= address < self.loaded + self.image_size
        self.handle_queries.append(address - self.loaded)
        if present:
            self.put(out, 'Q', self.loaded)
        vm.reg_write(x.UC_X86_REG_RAX, int(present))

    def module_name(self, vm, pc, size, data):
        process, handle, out, capacity = (vm.reg_read(r) for r in
                                          (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        name = self.filename.encode('ascii')
        assert process == 2**64 - 1 and handle == self.loaded and capacity > len(name)
        vm.mem_write(out, name + b'\0')
        vm.reg_write(x.UC_X86_REG_RAX, len(name))

    def settings(self):
        options = self.reserve(0x300)
        self.put(self.base + OPTIONS_GLOBAL, 'Q', options)
        for field, value in ((0x1c8, 0), (0x1d0, DEFAULT_FREQUENCY), (0x250, 0), (0x258, 1),
                             (0x280, 1), (0x290, 0)):
            setting = self.reserve(0x38)
            self.put(setting + 0x30, 'I', value)
            self.put(options + field, 'Q', setting)
        addresses = self.reserve(0x50)
        self.put(options + 0xf0, 'Q', addresses)
        self.put(addresses + 0x30, '16x2Q', 0, 15)
        self.run(0x18121d, 0x181235)

    def exception_tracker(self, module):
        directory = module.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        tracker = self.reserve(0x120)
        self.put(tracker + 0x88, '3Q', self.loaded, self.loaded + directory.VirtualAddress, directory.Size)
        return tracker

    def prepare_discovery(self, module, serialized, start, end):
        self.section_start = start
        self.settings()
        self.outer_registers(self.loaded, end)
        self.run(0x180be0, 0x180f6c)
        self.run(0x18121d, 0x18123f)
        self.run(0x181251, 0x18126a)
        self.put(FRAME + 0x1d8, 'Q', self.exception_tracker(module))
        self.put(FRAME + 0xe90, 'Q', self.loaded)
        self.put(FRAME + 0xbd0, 'Q', self.loaded + end)
        headers = module.get_data(0, module.OPTIONAL_HEADER.SizeOfHeaders)
        vector, selected = self.sections(module, headers, self.loaded)
        root, = struct.unpack_from('<I', serialized)
        profile, outgoing, incoming, ranges = self.read_sections(vector, serialized, root, (self.loaded,), selected)
        self.put(FRAME + 0x2a8, 'Q', profile)

        self.outer_registers(self.loaded, end)
        self.run(0x18148a, CONFIGURE)
        return vector, profile, outgoing, incoming, ranges

    def function(self, module, serialized, switch):
        start, end = switch['owner']
        vector, profile, outgoing, _, ranges = self.prepare_discovery(module, serialized, start, end)
        assert self.read_index(FRAME + 0x150) == ((self.loaded + start, self.loaded + end),)
        assert self.keys(FRAME + 0xb60, self.loaded) == (start,)
        self.run(SCAN_OPTIONS, STOP)
        self.run(0x1a1689, 0x18167a)
        assert self.keys(FRAME + 0xb60, self.loaded) == (start,)
        self.slot_reads, self.inside_targets, self.quality = [], [], []
        for pc in (READ_SLOT, VALID_SLOT, SIZE_TEST):
            self.vm.hook_add(UC_HOOK_CODE, self.observe_table, user_data=pc, begin=self.base + pc, end=self.base + pc)
        self.run(0x18167a, 0x1818bd)
        (entry, function), = self.read_index(FRAME + 0xc0)
        assert entry == self.loaded + start
        assert self.get(function + 0xb8, 'Q') == (1,)
        assert switch['table_rva'] in self.handle_queries

        self.finish_section(profile)
        self.run(0x181450, 0x183558)
        assert self.read_index(FRAME + 0xc0) == ((entry, function),)
        lo, hi = self.get(function + 0x40, '2Q')
        blocks = [self.get(i, 'Q')[0] for i in range(lo, hi, 8)]
        hottest = max(self.get(b + 0x1c0, 'Q')[0] for b in blocks)
        assert hottest > DEFAULT_FREQUENCY
        graph_edges = self.switch_edges(function, switch['site'])
        sampled = outgoing.get(self.loaded + switch['site'], {})
        counts = [(target-self.loaded, *pair) for target, pair in sorted(sampled.items())]
        stats = dict(profile_branches=sum(len(g) for g in outgoing.values()), profile_ranges=len(ranges),
                     sampled_targets=counts, exception_extent=[start, end], decoded_bytes=self.get(function + 8, 'Q')[0],
                     blocks=len(blocks), hottest_block_count=hottest, switch_edges=graph_edges)
        return vector, function, stats

    def finish_section(self, profile, *, module_frequency=DEFAULT_FREQUENCY):
        shared = self.reserve(16)
        self.put(shared, '2Q', profile, 0)
        self.put(FRAME + 0xbf8, 'Q', shared)
        self.put(FRAME + 0x2bc, 'I', module_frequency)
        self.run(0x1818bd, 0x181450)
        self.put(FRAME + 0xdc0, 'Q', self.vm.reg_read(x.UC_X86_REG_RBX))

    def observe_table(self, vm, pc, size, site):
        frame = vm.reg_read(x.UC_X86_REG_RBP)
        if site == READ_SLOT:
            address = vm.reg_read(x.UC_X86_REG_RDI)
            offset, = self.get(address, 'i')
            base = vm.reg_read(x.UC_X86_REG_R15)
            assert base == self.loaded
            self.slot_reads.append((address-self.loaded, offset))
        elif site == VALID_SLOT:
            self.inside_targets.append(vm.reg_read(x.UC_X86_REG_RAX)-self.loaded)
        else:
            self.quality.append((self.get(frame + 0x278, 'Q')[0], vm.reg_read(x.UC_X86_REG_R12B),
                                 vm.reg_read(x.UC_X86_REG_R13B)))

    def switch_edges(self, function, jump):
        graph, = self.get(function + 0x80, 'Q')
        head, = self.get(graph + 0xc8, 'Q')
        node, = self.get(head, 'Q')
        while node != head:
            block, lo, hi = self.get(node + 16, '3Q')
            first, = self.get(block, 'Q')
            last, = self.get(first + 8, 'Q')
            instruction, = self.get(last + 0x10, 'Q')
            if self.get(instruction + 0x50, 'Q') == (self.loaded + jump,):
                targets = []
                for pos in range(lo, hi, 8):
                    edge, = self.get(pos, 'Q')
                    target, _, samples = self.get(edge + 8, '3Q')
                    targets.append((self.get(target + 0x198, 'Q')[0] - self.loaded, samples))
                return targets
            node, = self.get(node, 'Q')
        raise AssertionError(f'Missing graph edges for switch at {jump:#x}')

    def compiler_context(self, vector):
        ctx, ref = self.reserve(0x500), self.reserve(8)
        self.put(ctx, 'Q', self.loaded)
        self.put(ref, 'Q', ctx)
        self.vm.reg_write(x.UC_X86_REG_RBP, BUILD_FRAME)
        self.vm.reg_write(x.UC_X86_REG_RSP, BUILD_FRAME - 0x100)
        self.run(0x18c188, 0x18c1d9)
        self.put(ctx + 0x380, 'Q', BUILD_FRAME + 0xd40)
        for register, value in ((x.UC_X86_REG_RCX, ctx), (x.UC_X86_REG_RDI, ctx), (x.UC_X86_REG_R15, 0)):
            self.vm.reg_write(register, value)
        self.run(0x2fca3c, 0x2fcb73)
        self.put(BUILD_FRAME + 0x428, 'Q', vector)
        self.put(BUILD_FRAME + 0x360, 'Q', ref)
        self.run(0x139365, 0x13943f)
        return ctx

    def build_table(self, vector, function):
        ctx = self.compiler_context(vector)
        head, = self.get(FRAME + 0xc0, 'Q')
        node, = self.get(head, 'Q')
        assert self.get(node + 0x28, 'Q') == (function,)
        self.put(BUILD_FRAME + 0x110, 'Q', head)
        self.vm.reg_write(x.UC_X86_REG_RCX, node)
        self.vm.reg_write(x.UC_X86_REG_RSI, 0x100000001b3)
        self.vm.reg_write(x.UC_X86_REG_R13, 0xcccccccccccccccd)
        self.run(0x139b30, 0x13a30e)
        jump = self.get(BUILD_FRAME + 0xd8, 'Q')[0] - self.loaded
        address, = self.get(BUILD_FRAME + 0x348, 'Q')
        vector, = self.get(BUILD_FRAME + 0xe0, 'Q')
        lo, hi = self.get(vector, '2Q')
        targets = [target - self.loaded for target, in struct.iter_unpack('<Q', self.vm.mem_read(lo, hi-lo))]
        kind = self.vm.reg_read(x.UC_X86_REG_EDI)
        self.run(0x13a30e, 0x13a518)
        handle, = self.get(BUILD_FRAME + 0x380, 'Q')
        raw, raw_len, start, size, _, alignment, section_type, flags = self.get(handle + 0x38, '5Q3I')
        text, length = self.get(handle+8, 'Q')[0], self.get(handle+0x18, 'Q')[0]
        name = bytes(self.vm.mem_read(text, length)).decode('ascii')
        assert (raw, start, raw_len, section_type) == (address, address, size, 1)
        assert CompilerSection(name, start, size, alignment, flags) == CompilerSection.decoded_table(address, len(targets), kind)
        out = self.reserve(24)
        self.call(FIND_SECTION, ctx, out, address)
        assert self.get(out, 'Q') == (handle,) and self.get(out+0x10, 'B') == (0,)
        return dict(jump_rva=jump, table_rva=address-self.loaded, targets=targets, kind=kind, section_size=size)


def audit(dll, module_path, tables, members):
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(module_path.read_bytes()).hexdigest() == MODULE_HASH
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = pefile.PE(str(module_path), fast_load=True)
    module.parse_data_directories(directories=[6])
    previous = json.loads((EVIDENCE / 'package-profiled-mono-image.json').read_bytes())
    trace = read_catalog(tables, members)[-1][TRACE + '.bin']
    profile = (members / trace['member']).read_bytes()
    assert sha256(profile).hexdigest() == previous['delivery']['response']['input_sha256']
    branches, intervals = profile_vectors(profile, struct.unpack_from('<I', profile)[0])
    switches = previous['switches']
    sites = {s['site'] for s in switches}
    retained = [row[2:] for row in BRANCH.iter_unpack(branches) if row[2] not in sites]
    control = write_codeview_profile(MODULE, *codeview(module), retained, (row[2:] for row in RANGE.iter_unpack(intervals)))
    control_branches, control_intervals = profile_vectors(control, struct.unpack_from('<I', control)[0])
    assert control_intervals == intervals and bytes(control_branches) == b''.join(BRANCH.pack(0, 0, *row) for row in retained)
    ranges = observe(dll, image)
    runs = []
    for label, payload in (('shipped', profile), ('switch_rows_removed', control)):
        placements = []
        for loaded in BASES:
            cases = []
            for switch in switches:
                p = DiscoveryCompiler(image, module, loaded)
                vector, function, result = p.function(module, payload, switch)
                desc = p.build_table(vector, function)
                start, words = switch['table_rva'], switch['slot_destinations']
                assert desc['jump_rva'] == switch['site'] and desc['table_rva'] == start and desc['targets'] == words
                assert desc['kind'] == 0 and [t for t, count in result['switch_edges']] == words
                assert p.slot_reads[:-1] == [(start + 4*i, t) for i, t in enumerate(words)]
                assert p.slot_reads[-1][0] == start + 4*len(words) and p.inside_targets == words
                assert p.quality == [(len(words), 0, 0)]
                expected = [(t['rva'], t['count'], t['misses']) for t in switch['profile_targets']] if label == 'shipped' else []
                assert result['sampled_targets'] == expected
                cases.append(dict(**result, descriptor=desc, slot_reads=p.slot_reads, in_range_matches=p.quality[0][0]))
                del p
                gc.collect()
            placements.append(cases)
        assert placements[0] == placements[1]
        runs.append(dict(profile=label, cases=placements[0]))
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=sha256(profile).hexdigest(), control_sha256=sha256(control).hexdigest(),
                load_addresses=BASES, instructions=ranges, runs=runs,
                scope=['Each run maps the complete Mono DLL and attaches the complete input profile to its selected PE section.',
                       'The original scanner and function decoder operate on one exception-owned function window per run. '
                       'The PE exception directory is complete. The optional external candidate file is absent.',
                       'The native range and frequency workers receive each decoded function before the section builder reads '
                       'the surviving native function object. The input to the builder comes directly from that object.',
                       'Win64 module queries, synchronization and allocation are modeled. No final translated image is consumed.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', required=True, type=Path)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, module, args.tables, args.members), indent=2) + '\n')


if __name__ == '__main__':
    main()
