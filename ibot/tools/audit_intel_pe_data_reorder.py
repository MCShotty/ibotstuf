"""Trace the optional data passes from ordinary Windows PE references through the original image writer."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.compiler_sections import CompilerSection
from ibot.reference.decoded_call_promotion import RIP
from . import audit_intel_map_adder_annotations as annotations
from . import audit_intel_map_adder_records as map_adder
from . import audit_intel_profiled_table_addressing as f
from . import audit_intel_reorder_data_sections as sections
from . import audit_intel_zlib_cached_translation as zcache
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .mono_decoded_order_inputs import annotation_ids
from .pe_profile_intake import import_slots
from .zlib_workload import CHECKSUM_ORACLES, execute_translated_exports


WRITER = f.compiler.writer
READS = Path(__file__).with_name('fixtures') / 'profiled_data_reads.S'
MODULE = 'profiled-data.dll'
LEA = {'LEA16r', 'LEA32r', 'LEA64_32r', 'LEA64r'}
MAP_END, REORDER_END = 0x176f05, 0x17705d


class DataCompiler(WRITER.ModuleCompiler):
    def __init__(self, vendor, module, raw, base, name, skip_lea):
        super().__init__(vendor, module, raw, base, filename=name)
        self.skip_lea = skip_lea

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        data, = self.get(options + 608, 'Q')
        assert self.get(data + 0x30, 'I') == (0,) and self.get(self.base + map_adder.SKIP_LEA, 'B') == (1,)
        self.put(data + 0x30, 'I', int(self.skip_lea is not None))
        if self.skip_lea is not None:
            self.put(self.base + map_adder.SKIP_LEA, 'B', int(self.skip_lea))

    def sections(self, module, headers, loaded):
        vector, selected = super().sections(module, headers, loaded)
        first, last, _ = self.get(vector, '3Q')
        self.selected_sections = [(string(self, pos), start - loaded, size, flags)
                                  for pos, (start, size, flags) in zip(range(first, last, 0x38), selected, strict=True)]
        return vector, selected


def string(p, address):
    length, capacity = p.get(address + 16, '2Q')
    assert length <= capacity and length < 1024
    data = address if capacity < 16 else p.get(address, 'Q')[0]
    return bytes(p.vm.mem_read(data, length)).decode('ascii')


def registry(p, context):
    head, count = p.get(context + 0x88, '2Q')
    nodes = [p.get(head + 8, 'Q')[0]]
    found = []
    while nodes:
        node = nodes.pop()
        if node == head:
            continue
        left, _, right = p.get(node, '3Q')
        nodes.extend((left, right))
        handle, = p.get(node + 0x40, 'Q')
        name = string(p, handle + 8)
        assert name == string(p, node + 0x20)
        start, size = p.get(handle + 0x48, '2Q')
        rva = start - p.loaded if start else 0
        if name.startswith('HWPGO_JUMP_TABLE/'):
            assert name == CompilerSection.table(start, size).name
            name = 'HWPGO_JUMP_TABLE'
        found.append((name, rva, size))
    assert len(found) == count
    return sorted(found)


def data_profile(p, context):
    tag = annotation_ids(p, context)['MemoryAccessProfile']
    owners, sites, profiled = set(), {}, []
    for rva, function in binary_functions(p, context).items():
        if p.get(function + 0x102, 'B')[0]:
            profiled.append(rva)
        for idx, block in enumerate(block_vector(p, function + 0x410)):
            lo, hi = p.get(block, '2Q')
            for ordinal, (_, _, _, ops, size, _) in enumerate(struct.iter_unpack('<IIQQII', p.vm.mem_read(lo, hi - lo))):
                values = p.vm.mem_read(ops, 16 * size) if size else b''
                marked = False
                for kind, value in struct.iter_unpack('<B7xQ', values):
                    if kind == 6:
                        marked = True
                    if marked and kind == 2 and value >> 56 == tag:
                        owner = value & annotations.POINTER_MASK
                        assert owner not in owners and p.get(owner, 'Q') == (p.base + annotations.OWNER_VTABLE,)
                        data, entries, capacity = p.get(owner + 0x10, 'Q2I')
                        assert entries <= capacity and (data == owner + 0x20) == (capacity == 4)
                        owners.add(owner)
                        records = []
                        for i in range(entries):
                            obj, address, count = p.get(data + 24 * i, '3Q')
                            location, size_bytes = p.get(obj + 0x30, '2Q')
                            records.append((location - p.loaded, size_bytes, address - p.loaded, count))
                        sites[rva, idx, ordinal] = records
    return sites, profiled


class ObservedData:
    def __init__(self, p, context):
        self.names, self.resolved, self.annotated, self.queued = [], Counter(), [], []
        self.allocations = self.records = self.worker_calls = 0
        self.lookup = Counter()
        self.mode = None

        def observe(vm, pc, size, site):
            if site == map_adder.WORKER:
                self.worker_calls += 1
            elif site == 0x3886bf:
                obj = vm.reg_read(x.UC_X86_REG_RAX)
                name = bytes(vm.mem_read(obj + 0x18, p.get(obj, 'Q')[0]))
                assert name.startswith(b'DATAat0x')
                self.names.append(int(name[8:], 16) - p.loaded)
            elif site == 0x388d50:
                self.allocations += 1
            elif site == 0x388874:
                self.lookup['missing' if vm.reg_read(x.UC_X86_REG_EAX) == 0xffffffff else 'found'] += 1
            elif site == 0x3888c0:
                section = vm.reg_read(x.UC_X86_REG_RAX)
                name = string(p, section + 8)
                if name.startswith('HWPGO_JUMP_TABLE/'):
                    assert name == CompilerSection.table(p.get(section + 0x48, 'Q')[0], 0).name
                    name = 'HWPGO_JUMP_TABLE'
                self.resolved[name] += 1
            elif site == 0x388a6b:
                self.records += 1
            elif site == MAP_END or site == REORDER_END:
                sites, flagged = data_profile(p, context)
                assert not flagged and not any(sites.values())
                self.annotated.append(list(sites))
            elif site == sections.DRIVER:
                self.mode, = p.get(p.base + sections.JUMP_TABLE_MODE, 'B')
            else:
                lo, hi = p.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x40, '2Q')
                self.queued.append([string(p, p.get(addr, 'Q')[0] + 8) for addr in range(lo, hi, 8)])

        p.watch((map_adder.WORKER, 0x3886bf, 0x388d50, 0x388874, 0x3888c0, 0x388a6b, MAP_END, REORDER_END,
                 sections.DRIVER, sections.SECTION_QUEUE), observe)


def pe_references(module, blocks, forms, skip_lea):
    """Find ordinary RIP-relative data operands in the independently decoded and laid-out code."""
    imported = import_slots(module)
    sites = {}
    for owner, body in blocks.items():
        for index, block in enumerate(body):
            for ordinal, form_id in enumerate(block.instructions):
                form = forms[form_id]
                if not form.target or form.target[0] != 'source' or (1, RIP) not in form.operands:
                    continue
                target = form.target[1]
                region = module.get_section_by_rva(target)
                if target in imported or region is None or region.IMAGE_SCN_MEM_EXECUTE or skip_lea and form.name in LEA:
                    continue
                sites[owner, index, ordinal] = target, form.name, region.Name.rstrip(b'\0').decode('ascii')
    return sites


def expected_registry(section, source):
    rows = [('<absolute>', 0, 0), (section.Name.rstrip(b'\0').decode('ascii'), section.VirtualAddress, section.Misc_VirtualSize)]
    for table in source.discovery['tables_after_frequency']:
        assert table['relative_base_rva'] == table['table']
        descriptor = CompilerSection.decoded_table(table['table'], table['slots'], 0)
        rows.append(('HWPGO_JUMP_TABLE', descriptor.start, descriptor.size))
    return sorted(rows)


def empty_selection(p, context, module, section, source, predicted, observed, skip_lea):
    blocks, forms, order, stages, decisions = predicted
    registered = registry(p, context)
    assert p.selected_sections == [(section.Name.rstrip(b'\0').decode('ascii'), section.VirtualAddress,
                                    section.Misc_VirtualSize, section.Characteristics)]
    assert registered == expected_registry(section, source)
    assert all(name != '.rdata' for name, _, _ in registered)
    assert observed.mode in (1, 2) and observed.queued == [[]] and observed.records == 0
    options, limit, _ = p.get(p.base + sections.SECTION_OPTIONS, '3Q')
    assert [string(p, ptr) for ptr in range(options, limit, 32)] == ['.rdata']
    sites = pe_references(module, blocks, forms, skip_lea)
    assert observed.worker_calls == len(blocks) and observed.allocations == len(sites)
    assert Counter(observed.names) == Counter(target for target, _, _ in sites.values())
    assert [sorted(batch) for batch in observed.annotated] == [sorted(sites)] * 2
    assert sum(observed.lookup.values()) == len(sites)
    assert sum(observed.resolved.values()) == observed.lookup['found']
    assert '.rdata' not in observed.resolved
    evidence = dict(selected_pe_sections=p.selected_sections, registered=registered, requested=['.rdata'], queued=observed.queued[0],
                    jump_mode=observed.mode, functions_visited=observed.worker_calls,
                    typed_annotations=len(sites), recorded_accesses=observed.records,
                    name_lookup=dict(observed.lookup), resolved_sections=dict(observed.resolved),
                    sites=[[*key, *sites[key]] for key in sorted(sites)])
    # With an empty queue both workers preserve the instruction and layout fingerprints.
    pos = max(i for i, row in enumerate(stages) if row['name'] == 'NormalizeCFG')
    additions = [dict(stages[pos], name=name) for name in ('AngelFireMAPAdder', 'ReorderData')]
    return (blocks, forms, order, [*stages[:pos+1], *additions, *stages[pos+1:]], decisions), evidence


def expected(n):
    return (((84 ^ n) if n & 1 else 48 + n) ^ 53) & 0xffffffff


def exercise_reads(folder, raw, base, output, linked, ranges, exports):
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base).ljust(output, b'\0') + linked
    inputs = (*range(96), 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
    driver = exports['driver']
    for entry in (driver, output + ranges[driver][0][0]):
        results = trace_integer_calls(folder, mapped, [(entry, n) for n in inputs], fixture_base=base)
        assert [value for value, _ in results] == [expected(n) for n in inputs]
        assert all(path[0] == entry for _, path in results)
    return dict(source_and_translated_pairs=len(inputs))


def compare(folder, vendor, module, raw, section, decoded, name, wire, base, encoder, prior, skip_lea, exports):
    p = DataCompiler(vendor, module, raw, base, name, skip_lea)
    WRITER.initialize_handler_cache(p, vendor)
    WRITER.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    source = f.build(module, section, decoded, wire, encoder, base)
    f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
    predicted = f.predict(source, encoder, report_cold_sites=name == f.compiler.MODULE)
    blocks, forms, order, _, _ = predicted
    output = p.output - base
    built, ranges = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, output)
    context, = p.get(FRAME + 0x820, 'Q')
    observed = ObservedData(p, context)
    settings = dict(DoReorderData=int(skip_lea is not None))
    actual = run_passes(p, vendor, context, instruction_shape(p, binary_functions(p, context)), settings=settings)
    data = None
    if skip_lea is not None:
        predicted, data = empty_selection(p, context, module, section, source, predicted, observed, skip_lea)
    else:
        assert observed.worker_calls == 0 and observed.queued == [] and observed.annotated == []
    verified = verify_native_prediction(p, vendor, module, section, predicted, built, ranges,
                                        settings=settings, observed_passes=actual)
    if name == f.compiler.MODULE:
        names = tuple(n for n in CHECKSUM_ORACLES if exports[n] in ranges)
        cpu = zcache.hardware_checksums(folder, raw, base, output, built[-1], exports, ranges, names)
        guest = execute_translated_exports(raw, base, built[-1], output, ranges, checksum_exports=names, report_entries=True)
        assert cpu['source_and_translated_pairs'] == sum(guest['cases'][n] for n in names)
        cpu['emulated_decompressions'] = guest['cases']['inflate']
    else:
        cpu = exercise_reads(folder, raw, base, output, built[-1], ranges, exports)
    return dict(pass_names=[row['name'] for row in actual['passes']], data=data, functions=order,
                image_bytes=verified['writer']['image_bytes'], linked_sha256=verified['linked_sha256'], execution=cpu)


def workload(folder, vendor, module, raw, section, decoded, name, wire, bases, encoder, options, exports):
    placements = []
    for base in bases:
        prior = f.compiler.replay(vendor, module, section, wire, decoded, base, filename=name)
        results = []
        for skip in options:
            results.append(dict(skip_lea=skip, **compare(folder, vendor, module, raw, section, decoded, name, wire, base,
                                                         encoder, prior, skip, exports)))
            gc.collect()
        assert len({row['linked_sha256'] for row in results}) == 1
        placements.append(results)
    assert placements[0] == placements[1]
    return dict(module=name, module_sha256=f.compiler.sha(raw), profile_sha256=f.compiler.sha(wire),
                file_sections=[s.Name.rstrip(b'\0').decode('ascii') for s in module.sections],
                load_addresses=bases, settings=placements[0])


def audit(dll, library, cc):
    vendor, zmodule, zraw, zsection, zdecoded = f.compiler.program_inputs(dll, library)
    results = []
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        encoder = f.build_encoder(folder)
        for through_lea in (False, True):
            module, raw, section, exports = f.compile_numerical_dll(
                folder, cc, MODULE, READS, '', flags=(f'-DTHROUGH_LEA={int(through_lea)}',), preferred_base=f.BASES[0])
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            for odd_hot in (False, True):
                inputs = [2 * i + int((i % 8 != 0) == odd_hot) for i in range(96)]
                calls = [(n, 0, expected(n)) for n in inputs]
                wire, _, _ = f.measure_profile(raw, module, exports, calls, filename=MODULE, trace_factory=f.InstructionPaths)
                results.append(dict(through_lea=through_lea, odd_calls=sum(n & 1 for n in inputs),
                                    **workload(folder, vendor, module, raw, section, decoded, MODULE, wire, f.BASES,
                                               encoder, (None, True, False), exports)))
        zmodule.parse_data_directories(directories=[0])
        exports = {e.name.decode(): e.address for e in zmodule.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        zlib = workload(folder, vendor, zmodule, zraw, zsection, zdecoded, f.compiler.MODULE,
                        f.compiler.verified_workload_profile(zraw), f.compiler.BASES, encoder, (True, False), exports)
        control = json.loads((f.compiler.EVIDENCE/'zlib-pe-dispatch-image.json').read_bytes())['result']
        assert all(row['linked_sha256'] == control['linked_sha256'] for row in zlib['settings'])
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, ordinary_reads=results, zlib=zlib,
                scope='The real PE compiler registers its code, absolute symbols and discovered jump-table sections. '
                      'The empty data queue is checked before predicting equal writer output. '
                      'Workload execution uses native CPU calls and emulated zlib decompression.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path, required=True)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.module, args.cc), indent=2, allow_nan=False) + '\n')
