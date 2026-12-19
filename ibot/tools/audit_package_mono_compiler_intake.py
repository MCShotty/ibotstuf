"""Follow Intel's retained Mono module through exception intake and into the optimization dispatcher."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import DISPATCH_START, REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_retained_unwind_intake import ACCEPTED, DONE, Intake, MESSAGE, READ, SET_TRANSLATOR, THROW, VALIDATE
from .audit_intel_thunk_overlap import MARKED
from .audit_intel_x86_native_decode import RETURN, STACK, TLS
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, TRACE, ModuleDiscovery, fingerprint, independent_decode
from .audit_package_profile_identity import MAP_FILE
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_trace_catalog import read_catalog


OPTION_CTOR, TRACKER_CTOR = 0x61530, 0xf4ae0
FACTORY, FACTORY_RETURN, CONTEXT_READY = 0x18aa8f, 0x18aa94, 0x139365
TABLE_VECTOR, TABLE_INSTALLED = 0x13a30e, 0x13a518
HANDOFF_STACK, HANDOFF_STACK_SIZE = 0xf0000000, 0x10000


class Compiler(ModuleDiscovery):
    def __init__(self, image, module, raw, loaded, *, filename=MODULE):
        super().__init__(image, module, loaded, filename=filename)
        self.entry = loaded + module.OPTIONAL_HEADER.AddressOfEntryPoint
        self.file_view = self.reserve(len(raw))
        self.vm.mem_write(self.file_view, raw)
        name = self.filename.encode('ascii')
        if len(name) < 16:
            self.path = self.reserve(32)
            self.put(self.path, '16s2Q', name, len(name), 15)
        else:
            capacity = len(name) | 15
            text = self.reserve(capacity + 1)
            self.vm.mem_write(text, name + b'\0')
            self.path = self.reserve(32)
            self.put(self.path, '4Q', text, 0, len(name), capacity)
        self.read_events, self.shared = [], Counter()
        imports = {imp.name: imp.address for lib in image.DIRECTORY_ENTRY_IMPORT for imp in lib.imports}
        for index, name in enumerate(('GetModuleHandleW', 'UnmapViewOfFile', 'CloseHandle',
                                      'AcquireSRWLockShared', 'ReleaseSRWLockShared')):
            stub = RETURN + 0xd80 + 8 * index
            self.put(imports[name.encode()], 'Q', stub)
            self.vm.mem_write(stub, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, self.service, begin=stub, end=stub, user_data=name)
        self.vm.mem_write(self.base + MAP_FILE, b'\xc3')
        self.vm.hook_add(UC_HOOK_CODE, self.service, begin=self.base + MAP_FILE, end=self.base + MAP_FILE,
                         user_data='map_module_file')
        self.watch((0x9405a,), self.quiet_stream)

    def service(self, vm, pc, size, name):
        first, second, third, fourth = (vm.reg_read(reg) for reg in
                                      (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        if name in ('AcquireSRWLockShared', 'ReleaseSRWLockShared'):
            if name == 'AcquireSRWLockShared':
                self.shared[first] += 1
            else:
                assert self.shared[first] > 0
                self.shared[first] -= 1
            return
        self.read_events.append(name)
        value = 1
        if name == 'GetModuleHandleW':
            requested = bytes(vm.mem_read(first, 2*(len(self.filename)+1))).decode('utf-16le').rstrip('\0')
            assert requested.casefold() == self.filename.casefold()
            value = self.loaded
        elif name == 'map_module_file':
            assert bytes(vm.mem_read(first, len(self.filename)+1)) == self.filename.encode('ascii') + b'\0'
            self.put(second, 'Q', 21)
            self.put(third, 'Q', 22)
            self.put(fourth, 'Q', self.file_view)
        elif name == 'UnmapViewOfFile':
            assert first == self.file_view
        else:
            assert name == 'CloseHandle' and first in (21, 22)
        vm.reg_write(x.UC_X86_REG_RAX, value)

    def quiet_stream(self, vm, pc, size, tag):
        # Intel has initialized the diagnostic object. Leave its optional output sink empty.
        obj = self.get(vm.reg_read(x.UC_X86_REG_RBP) - 0x18, 'Q')[0]
        assert self.get(obj + 0x30, 'Q') == (0,)
        self.put(obj + 0x29, 'B', 0)
        vm.reg_write(x.UC_X86_REG_RIP, self.base + 0x940a2)

    def settings(self):
        options = self.reserve(0x410)
        assert self.call(OPTION_CTOR, options) == options
        self.put(self.base + OPTIONS_GLOBAL, 'Q', options)
        indices = json.loads((EVIDENCE / 'application-overrides.json').read_bytes())['option_indices']
        assert all(self.get(options + 0x80 + 8*index, 'Q')[0] for index in indices.values())
        for slot, expected in ((0x1c8, 0), (0x1d0, 20), (0x238, 1), (0x240, 0), (0x248, 0),
                               (0x250, 0), (0x258, 1), (0x280, 1), (0x290, 0)):
            value, = self.get(options + slot, 'Q')
            assert self.get(value + 0x30, 'I') == (expected,)
        self.run(0x18121d, 0x181235)

    def exception_tracker(self, module):
        saved = self.vm.context_save()
        self.tracker = self.reserve(0xe8)
        sp = STACK + 0x10008
        self.put(sp, 'Q', RETURN)
        self.vm.reg_write(x.UC_X86_REG_RSP, sp)
        self.vm.reg_write(x.UC_X86_REG_RCX, self.tracker)
        self.vm.reg_write(x.UC_X86_REG_RDX, self.path)
        self.vm.emu_start(self.base + TRACKER_CTOR, RETURN)
        assert self.vm.reg_read(x.UC_X86_REG_RIP) == RETURN and self.vm.reg_read(x.UC_X86_REG_RAX) == self.tracker
        self.vm.context_restore(saved)
        directory = module.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        self.raw_rows = dict((s, (e, r)) for s, e, r in struct.iter_unpack(
            '<3I', module.get_data(directory.VirtualAddress, directory.Size)))
        assert self.get(self.tracker + 0x88, '4Q') == (
            self.loaded, self.loaded + directory.VirtualAddress, directory.Size, self.image_size)
        head, count = self.get(self.tracker + 0x18, '2Q')
        node, = self.get(head, 'Q')
        keys = set()
        while node != head:
            node, _, key = self.get(node, '3Q')
            keys.add(key - self.loaded)
        assert keys == {r for _, r in self.raw_rows.values()} and count == len(keys)
        self.unwind_keys = fingerprint(sorted(keys))
        return self.tracker

    def branch_profile(self):
        profile, = self.get(FRAME + 0x2a8, 'Q')
        mask = (1 << 64) - 1
        summary = {}
        for offset, name in ((0x10, 'outgoing'), (0x20, 'incoming')):
            tree = RecordAttachmentProbe.read_tree(self, profile + offset)
            digest = hashlib.sha256()
            edges = 0
            for source, group in sorted(tree.items()):
                for target, (count, misses) in sorted(group.items()):
                    digest.update(struct.pack('<4Q', (source-self.loaded) & mask, (target-self.loaded) & mask, count, misses))
                edges += len(group)
            summary[name] = dict(addresses=len(tree), edges=edges, sha256=digest.hexdigest())
        return summary

    def handoff(self, vector, module):
        self.profile_at_handoff = self.branch_profile()
        outer = self.vm.context_save()
        # The native PE reader nests several Win64 frames. Its callback also retains
        # the PEInfo object on this stack until the compiler has registered imports.
        self.vm.mem_map(HANDOFF_STACK, HANDOFF_STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        stack_bounds = self.get(TLS + 8, '2Q')
        self.put(TLS + 8, '2Q', HANDOFF_STACK + HANDOFF_STACK_SIZE, HANDOFF_STACK)
        frame = HANDOFF_STACK + HANDOFF_STACK_SIZE - 0x1000
        self.put(frame + 0x880, 'Q', self.reserve(0x48))
        self.put(frame + 0x890, 'Q', self.path)
        self.vm.reg_write(x.UC_X86_REG_RBP, frame)
        self.vm.reg_write(x.UC_X86_REG_RSP, frame - 0x80)
        self.run(0xa2cd2, 0xa2e26)
        assert self.get(frame + 0x488, 'Q') == (self.loaded,)
        source_base, = self.get(frame + 0x450 + 0x28, 'Q')
        assert source_base == self.loaded
        imports, count = self.get(frame + 0x450 + 0x68, '2Q')
        node, = self.get(imports, 'Q')
        self.named_imports = {}
        while node != imports:
            node, _, address, name, length = self.get(node, '5Q')
            self.named_imports[address-self.loaded] = bytes(self.vm.mem_read(name, length))
        module.parse_data_directories(directories=[1])
        entries = [entry for library in getattr(module, 'DIRECTORY_ENTRY_IMPORT', ()) for entry in library.imports]
        self.ordinal_imports = sorted(e.address-module.OPTIONAL_HEADER.ImageBase for e in entries if e.import_by_ordinal)
        assert len(self.named_imports) == count
        assert self.named_imports == {e.address-module.OPTIONAL_HEADER.ImageBase: e.name for e in entries if not e.import_by_ordinal}
        translator, = self.get(frame + 0x898, 'Q')
        # The sixth Translator argument begins with the module name. Its remaining
        # fields own the output buffers and the index of translated function records.
        self.run(0xa3e86, 0xa3e97)
        self.output_metadata = frame - 0x20
        head, count = self.get(self.output_metadata + 0x50, '2Q')
        assert count == 0 and self.get(head, '3QH') == (head, head, head, 0x101)
        self.run(0xa40ad, 0xa410e)
        callback, = self.get(frame + 0x898, 'Q')
        self.put(TLS + 8, '2Q', *stack_bounds)
        self.vm.context_restore(outer)
        assert self.profile_at_handoff == self.branch_profile()
        # Fixed model of a free, 64-KiB-aligned output region following the loaded image.
        self.output = self.loaded + ((self.image_size + 0xffff) & -0x10000)
        for offset, value in ((0xbc8, translator), (0xad8, translator + 0x18), (0xae8, vector),
                              (0xe80, callback), (0xe88, self.output_metadata),
                              (0xe90, source_base), (0xe98, self.output)):
            self.put(FRAME + offset, 'Q', value)


class ExceptionReaders:
    runtime_return = Intake.runtime_return
    exchange_translator = Intake.exchange_translator
    try_reader = Intake.try_reader
    construct_error = Intake.construct_error
    catch_error = Intake.catch_error
    accept = Intake.accept

    def __init__(self, p, image, module, extents):
        self.vm, self.base, self.image, self.get = p.vm, p.base, image, p.get
        self.p, self.module, self.extents = p, module, extents
        self.rows, self.trials, self.translator = {}, [], 0
        self.trial_counts, self.errors = Counter(), Counter()
        saved = self.vm.context_save()
        p.call(0xe74a0)
        self.vm.context_restore(saved)
        first, end = p.get(p.base + 0x2254378, '2Q')
        self.registry = [p.get(reader + 8, 'I')[0] for reader in p.get(first, f'{(end-first)//8}Q')]
        assert self.registry == [2, 1, 4, 3]
        self.hooks = []
        for site, callback in ((READ, self.root), (VALIDATE, self.try_reader), (ACCEPTED, self.accept),
                               (MESSAGE, self.construct_error), (THROW, self.catch_error),
                               (SET_TRANSLATOR, self.exchange_translator)):
            self.hooks.append(self.vm.hook_add(UC_HOOK_CODE, callback, begin=p.base+site, end=p.base+site))

    def root(self, vm, pc, size, data):
        p = self.p
        begin, end, unwind, _, key, _, obj, _, first, last, _ = p.get(FRAME + 0xc08, '11Q')
        start = begin - p.loaded
        primary_end, raw = p.raw_rows[start]
        assert unwind == p.loaded + raw and end - p.loaded == self.extents[start]
        assert p.get(obj + 0x10, 'Q') == (unwind,)
        kind, = p.get(obj + 8, 'I')
        assert p.get(key + 8, 'I') == (kind,)
        flags = self.module.get_data(raw, 1)[0] >> 3
        children = []
        cursor = primary_end
        for pos in range(first, last, 0x58):
            a, b, u = (v-p.loaded for v in p.get(pos, '3Q'))
            assert cursor == a and p.raw_rows[a] == (b, u)
            children.append(a)
            cursor = b
        assert cursor == end - p.loaded and start not in self.rows
        self.rows[start] = (end-p.loaded, raw, flags, kind, children)
        for trial in self.trials:
            self.trial_counts[trial['kind'], trial['accepted']] += 1
            if 'reason' in trial:
                self.errors[trial['reason']] += 1
        self.trials.clear()

    def finish(self, retained):
        p = self.p
        assert self.translator == 0 and not self.trials
        for hook in self.hooks:
            self.vm.hook_del(hook)
        indexed = {k-p.loaded: ptr for k, ptr in p.read_index(p.tracker)}
        assert self.rows.keys() == indexed.keys() == retained.keys() & p.raw_rows.keys()
        assert all(p.get(ptr+0x10, 'Q')[0] == p.loaded + self.rows[k][1] for k, ptr in indexed.items())
        absent = sorted(retained.keys() - self.rows.keys())
        by_address = sorted(self.extents.items())
        assert all(extent_at(by_address, rva) is None for rva in absent)
        return dict(directory_rows=len(p.raw_rows), unwind_address_index=p.unwind_keys, reader_order=self.registry,
                    indexed_roots=fingerprint(sorted(self.rows)), retained_without_exception_extent=absent,
                    records_sha256=self.records_digest(),
                    kinds=[[flags, kind, n] for (flags, kind), n in sorted(Counter(
                        (flags, kind) for _, _, flags, kind, _ in self.rows.values()).items())],
                    child_records=sum(len(row[4]) for row in self.rows.values()),
                    trials=[[k, ok, n] for (k, ok), n in sorted(self.trial_counts.items())],
                    rejection_reasons=dict(sorted(self.errors.items())))

    def records_digest(self):
        digest = hashlib.sha256()
        for start, (end, unwind, flags, kind, children) in sorted(self.rows.items()):
            digest.update(struct.pack('<6I', start, end, unwind, flags, kind, len(children)))
            for child in children:
                digest.update(struct.pack('<3I', child, *self.p.raw_rows[child]))
        return digest.hexdigest()


def binary_functions(p, context):
    head, count = p.get(context + 0xb0, '2Q')
    pending, functions = [p.get(head+8, 'Q')[0]], {}
    while pending:
        node = pending.pop()
        if node != head:
            left, _, right, address = p.get(node, '3Q8xQ')
            key = address - p.loaded
            assert key not in functions
            functions[key] = node + 0x28
            pending.extend((left, right))
    assert len(functions) == count
    return dict(sorted(functions.items()))


def block_vector(p, location):
    data, size, capacity = p.get(location, 'Q2I')
    assert size <= capacity
    return p.get(data, f'{size}Q') if size else ()


def function_shapes(p, functions, *, omit_opcodes=frozenset()):
    shapes = {}
    for rva, function in functions.items():
        blocks = block_vector(p, function + 0x3e0)
        layout = block_vector(p, function + 0x410)
        indices = {b: i for i, b in enumerate(blocks)}
        assert len(indices) == len(blocks)
        h = hashlib.sha256()
        instruction_count = 0
        h.update(struct.pack(f'<2I{len(layout)}I', len(blocks), len(layout), *(indices[b] for b in layout)))
        for block in blocks:
            lo, hi = p.get(block, '2Q')
            assert hi >= lo and (hi-lo) % 32 == 0
            raw = p.vm.mem_read(lo, hi-lo) if hi != lo else b''
            opcodes = [op for op, in struct.iter_unpack('<I28x', raw)]
            if omit_opcodes:
                opcodes = [op for op in opcodes if op not in omit_opcodes]
            h.update(struct.pack(f'<I{len(opcodes)}I', len(opcodes), *opcodes))
            instruction_count += len(opcodes)
        shapes[rva] = (len(blocks), instruction_count, h.digest())
    return shapes


def summarize_shapes(shapes):
    digest = hashlib.sha256()
    block_count = instruction_count = 0
    for rva, (blocks, instructions, fingerprint) in shapes.items():
        digest.update(struct.pack('<I', rva) + fingerprint)
        block_count += blocks
        instruction_count += instructions
    return dict(functions=len(shapes), blocks=block_count, mc_instructions=instruction_count,
                layout_and_opcodes_sha256=digest.hexdigest())


def instruction_shape(p, functions):
    return summarize_shapes(function_shapes(p, functions))


class Handoff:
    def __init__(self, p, previous, retained):
        self.p = p
        self.initial = set(retained)
        self.tables, self.stages = [], []
        self.registered_imports = {}
        kept = set(previous['compiler']['retained_table_jumps'])
        self.expected = {row['jump']: row for row in previous['compiler']['tables_after_frequency'] if row['jump'] in kept}
        sites = (CONTEXT_READY, TABLE_VECTOR, TABLE_INSTALLED, 0x13a61c, FACTORY_RETURN, 0x18ab8b, 0x18abba, 0x18abdb)
        self.hooks = p.watch(sites, self.capture)

    def stage(self, rva):
        p = self.p
        native = binary_functions(p, self.context)
        source = set(p.functions())
        assert source <= self.initial and native.keys() <= self.initial
        self.stages.append(dict(at=rva, source_functions=fingerprint(sorted(source)), compiler_functions=fingerprint(native)))

    def capture(self, vm, pc, size, site):
        p = self.p
        frame = vm.reg_read(x.UC_X86_REG_RBP)
        if site == CONTEXT_READY:
            self.context = p.get(p.get(frame + 0x360, 'Q')[0], 'Q')[0]
            assert p.get(self.context, 'Q') == (p.loaded,)
            sections = p.get(frame + 0x428, 'Q')[0]
            first, last = p.get(sections, '2Q')
            assert last == first + 0x38
            self.source_section = p.get(first + 0x20, '2QI')
            self.stage(site)
        elif site == TABLE_VECTOR:
            jump = p.get(frame + 0xd8, 'Q')[0] - p.loaded
            address = p.get(frame + 0x348, 'Q')[0] - p.loaded
            node = p.get(frame + 0x108, 'Q')[0]
            owner = p.get(node + 0x20, 'Q')[0] - p.loaded
            lo, hi = p.get(p.get(frame + 0xe0, 'Q')[0], '2Q')
            targets = [v-p.loaded for v, in struct.iter_unpack('<Q', vm.mem_read(lo, hi-lo))]
            known = self.expected[jump]
            assert (owner, address, len(targets), fingerprint(targets)['sha256'], vm.reg_read(x.UC_X86_REG_EDI)) == (
                known['owner'], known['table'], known['slots'], known['targets_sha256'], known['kind'])
            self.tables.append(jump)
        elif site == TABLE_INSTALLED:
            handle = p.get(frame + 0x380, 'Q')[0]
            raw, raw_len, start, length, _, align, kind, flags = p.get(handle + 0x38, '5Q3I')
            row = self.expected[self.tables[-1]]
            assert (raw, start, raw_len, length, align, kind, flags) == (
                p.loaded+row['table'], p.loaded+row['table'], row['section_bytes'], row['section_bytes'], 1, 1, 3)
        elif site == 0x18ab8b:
            assert vm.reg_read(x.UC_X86_REG_RCX) == self.context
            address = vm.reg_read(x.UC_X86_REG_R8) - p.loaded
            name, length = p.get(vm.reg_read(x.UC_X86_REG_RDX), '2Q')
            assert address not in self.registered_imports
            self.registered_imports[address] = bytes(vm.mem_read(name, length))
        else:
            self.stage(site)

    def finish(self, module, section):
        p = self.p
        assert self.tables == list(self.expected) and not any(p.shared.values())
        assert self.registered_imports == p.named_imports
        assert p.vm.reg_read(x.UC_X86_REG_RCX) == FRAME+0x600 and p.get(FRAME+0x820, 'Q') == (self.context,)
        assert self.source_section == (p.loaded+section.VirtualAddress, section.Misc_VirtualSize, section.Characteristics)
        self.stage(DISPATCH_START)
        functions = binary_functions(p, self.context)
        for hook in self.hooks:
            p.vm.hook_del(hook)
        assert functions.keys() == p.functions().keys()
        present = [jump for jump, row in self.expected.items() if row['owner'] in functions]
        return dict(output_rva=p.output-p.loaded, module_preferred_base=module.OPTIONAL_HEADER.ImageBase,
                    source_section=[section.VirtualAddress, section.Misc_VirtualSize, section.Characteristics],
                    table_jumps=fingerprint(self.tables), named_import_slots=fingerprint(sorted(self.registered_imports)),
                    ordinal_import_slots=fingerprint(p.ordinal_imports), stages=self.stages,
                    table_jumps_with_owner_at_dispatch=present,
                    omitted_source_rvas=sorted(self.initial-functions.keys()), dispatch_input=instruction_shape(p, functions))


def replay(image, module, raw, section, profile, decoded, previous, loaded):
    p = Compiler(image, module, raw, loaded)
    return replay_compiler(p, image, module, section, profile, decoded, previous, loaded)


def replay_compiler(p, image, module, section, profile, decoded, previous, loaded):
    assert p.apply_image_relocations(module) == previous['dir64_relocations']
    first = section.VirtualAddress
    vct, root, outgoing, incoming, _ = p.prepare_discovery(module, profile, first, first+section.Misc_VirtualSize)
    outgoing = {a-loaded: {b-loaded: n for b, n in group.items()} for a, group in outgoing.items()}
    windows, failures, scan = p.scan(module, section, outgoing, {a-loaded for a in incoming}, decoded)
    _, workers = p.decode(windows, failures)
    filters = p.select(root)
    skipdata_keys = ('independent_instruction_starts', 'intel_only', 'independent_only')
    xed_scan = {k: v for k, v in json.loads(json.dumps(scan)).items() if k not in skipdata_keys}
    prior_xed_scan = {k: v for k, v in previous['scan'].items() if k not in skipdata_keys}
    assert len(xed_scan) == 8 and xed_scan == prior_xed_scan and workers == previous['workers'] and filters == previous['filters']
    p.run(FILTERED, MARKED)
    retained = p.functions()
    assert fingerprint(retained) == previous['compiler']['boundary_retained']
    p.handoff(vct, module)
    readers = ExceptionReaders(p, image, module, dict(exception_function_extents(module, section)))
    p.run(MARKED, DONE)
    unwind = readers.finish(retained)
    p.run(DONE, FACTORY)
    handoff = Handoff(p, previous, retained)
    p.run(FACTORY, DISPATCH_START)
    return dict(unwind=unwind, compiler=handoff.finish(module, section))


def compare(dll, image, prior, runs):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    code, spans = observe_instruction_ranges(dll, image, {
        'construct_real_settings': (0x1fed16, 0x1fed43), 'construct_exception_tracker': (0x180ff5, 0x181036),
        'read_amd64_exception_directory': (0xf4d1b, 0xf4d5e), 'invoke_retained_reader': (0x187e82, READ),
        'read_module_and_native_pe_options': (0xa2cd2, 0xa2d1b),
        'create_named_import_callback': (0xa40ad, 0xa410e),
        'register_named_import_in_compiler': (0x18ab60, 0x18ab90),
        'pass_section_and_target_to_compiler': (0x18aa42, FACTORY_RETURN),
        'lift_and_invoke_optimizations': (0x18abac, 0x18ac01)})
    assert code[0x1fed2f].op_str == hex(OPTION_CTOR) and code[0x181015].op_str == hex(TRACKER_CTOR)
    assert code[0xa2cd9].op_str == '0x104930' and code[0xa2cf5].op_str == '0x100cc0'
    assert code[0x18ab8b].op_str == '0x2fe780'
    assert code[FACTORY].op_str == '0x138900' and code[0x18abfc].op_str == hex(DISPATCH_START)
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, instructions=spans,
                result=runs[0], scope=[
                    'Intel constructs its settings and exception tracker, decodes the whole source section and uses '
                    'the normal compiler construction and lifting calls. No function or switch descriptors are supplied.',
                    'The emulator provides the source file view, a quiet diagnostic stream, single-threaded synchronization '
                    'and Windows module queries. Native validation throws resume through the previously identified catch continuation.',
                    'The output placement is a controlled input. The embedded compiler library static constructors are '
                    'outside this replay. Observation ends on entry to the pass dispatcher.'])


def measure(dll, module_path, tables, members, replay_one):
    raw = module_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == MODULE_HASH and hashlib.sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = pefile.PE(data=raw, fast_load=True)
    module.parse_data_directories(directories=[5, 6])
    section, = (s for s in module.sections if s.Characteristics & 0x20000000)
    prior = json.loads((EVIDENCE / 'package-mono-module-discovery.json').read_bytes())
    member = read_catalog(tables, members)[-1][TRACE+'.bin']['member']
    profile = (members / member).read_bytes()
    assert hashlib.sha256(profile).hexdigest() == prior['shipped_sha256']
    decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    runs = []
    for loaded in BASES:
        runs.append(replay_one(image, module, raw, section, profile, decoded, prior['result'], loaded))
        gc.collect()
    return image, prior, runs


def audit(dll, module_path, tables, members):
    image, prior, runs = measure(dll, module_path, tables, members, replay)
    return compare(dll, image, prior, runs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', required=True, type=Path)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    args.out.write_text(json.dumps(audit(args.dll, module, args.tables, args.members), indent=2)+'\n')


if __name__ == '__main__':
    main()
