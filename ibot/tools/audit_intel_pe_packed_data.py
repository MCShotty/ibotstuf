"""Run Intel's data packing and image writer on a PE with constants in its selected code section."""

import argparse
import gc
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from unicorn import UC_HOOK_CODE, x86_const as x

from ibot.reference.compiler_sections import CompilerSection
from ibot.reference.decoded_data_layout import pack_scalar_reads
from . import audit_intel_pe_data_reorder as data
from . import audit_intel_profiled_table_addressing as f
from .audit_intel_reorder_data_image_writer import SYSTEM_INFO_IMPORT
from .audit_intel_reorder_data_placement import PLACE, WRITE_SECTION
from .audit_intel_reorder_data_sections import SECTION_QUEUE
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_intel_x86_native_decode import RETURN
from .audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction


WIDTHS = {'MOV32rm': 4, 'ADD32rm': 4}
INPUTS = (*range(16), 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
PAGE = 4096


def linked_data_references(p, linked, output_rva):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    references = []
    for name, table in (('packed', 0xf0), ('source', 0xd8)):
        rows, _ = data.WRITER.relocation_rows(p, p.output_metadata, table)
        for kind, _, _, target, site, _, _ in rows:
            if kind != 1:
                continue
            ins = next(decoder.disasm(linked[site:site + 15], output_rva + site, count=1))
            mem, = (op.mem for op in ins.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP)
            address = ins.address + ins.size + mem.disp
            assert address == target + (output_rva if name == 'packed' else 0)
            references.append((site, ins.mnemonic, name, target))
    return sorted(references)


def fixture(folder, cc, section_name, *, through_lea=False, also_direct=False):
    # Change only names in our source PE. Code, section permissions, constants and exception records stay the same.
    flags = ('-DMERGE_CONSTANTS=1', f'-DTHROUGH_LEA={int(through_lea)}', f'-DDIRECT_SAME={int(also_direct)}')
    module, raw, text, exports = f.compile_numerical_dll(folder, cc, data.MODULE, data.READS, '',
                                                         flags=flags, preferred_base=f.BASES[0])
    image = bytearray(raw)
    for s in module.sections:
        old = s.Name.rstrip(b'\0')
        new = {b'.text': section_name.encode('ascii'), b'.rdata': b'.const'}.get(old)
        if new:
            pos = s.get_file_offset()
            image[pos:pos + 8] = new.ljust(8, b'\0')
    raw = bytes(image)
    module = pefile.PE(data=raw)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    assert section.Name.rstrip(b'\0').decode() == section_name and section.Characteristics == text.Characteristics
    return module, raw, section, exports


class NativePlacement:
    def __init__(self, p, context):
        self.profiles, self.queue, self.ranked, self.moved, self.section_bytes = [], [], [], [], []
        self.system_queries = 0
        self.hot = None
        stub = RETURN + 0xec0
        p.put(p.base + SYSTEM_INFO_IMPORT, 'Q', stub)
        p.vm.mem_write(stub, b'\xc3')
        def system_info(vm, pc, size, _):
            self.system_queries += 1
            p.put(vm.reg_read(x.UC_X86_REG_RCX), 'II40x', 9, PAGE)
        p.vm.hook_add(UC_HOOK_CODE, system_info, begin=stub, end=stub)

        def observe(vm, pc, size, site):
            if site == data.MAP_END:
                self.profiles.append(data.data_profile(p, context))
            elif site == SECTION_QUEUE:
                lo, hi = p.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x40, '2Q')
                self.queue.append([data.string(p, p.get(i, 'Q')[0] + 8) for i in range(lo, hi, 8)])
            elif site == PLACE:
                lo = vm.reg_read(x.UC_X86_REG_R9)
                hi, = p.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x28, 'Q')
                self.ranked.append([(p.get(obj + 0x30, 'Q')[0] - p.loaded, count)
                                    for obj, count in (p.get(i, '2Q') for i in range(lo, hi, 16))])
            elif site == WRITE_SECTION:
                self.hot = vm.reg_read(x.UC_X86_REG_RCX)
                assert data.string(p, self.hot + 8) == '.rdata.hot' and vm.reg_read(x.UC_X86_REG_R8) == 0
                lo, hi = p.get(vm.reg_read(x.UC_X86_REG_RDX), '2Q')
                self.moved.append([p.get(p.get(i, 'Q')[0] + 0x30, 'Q')[0] - p.loaded for i in range(lo, hi, 8)])
            elif self.hot is not None:
                buf, length = p.get(self.hot + 0x38, '2Q')
                self.section_bytes.append(bytes(vm.mem_read(buf, length)))
        p.watch((data.MAP_END, SECTION_QUEUE, PLACE, WRITE_SECTION, data.REORDER_END), observe)


def check_views(folder, module, raw, section, exports, base, output, linked, ranges, packing, through_lea, also_direct):
    values = (41, 7, 81)
    words = struct.pack('<3I', *values)
    section_bytes = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    assert section_bytes.count(words) == 1
    start = section.VirtualAddress + section_bytes.index(words)
    addresses = tuple(start + 4 * i for i in range(3))
    writable, = (s for s in module.sections if s.Name.rstrip(b'\0') == b'.data')
    mutable = writable.VirtualAddress + 8
    pe = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base).ljust(output, b'\0')
    assert struct.unpack_from('<I', pe, mutable) == (3,)
    driver = exports['driver']
    entries = (driver, output + ranges[driver][0][0])
    observed = {}
    for mode in ('original', 'source_constants_changed', 'packed_constants_changed', 'writable_value_changed'):
        mapped = bytearray(pe + linked)
        source_values, translated_values = list(values), list(values)
        extra = 3
        if mode == 'writable_value_changed':
            extra = 103
            struct.pack_into('<I', mapped, mutable, extra)
        for i, (address, value) in enumerate(zip(addresses, values, strict=True)):
            changed = value + 17 * (i + 1)
            copied = address in packing.offsets and packing.sizes[address] > 0
            if mode == 'source_constants_changed':
                struct.pack_into('<I', mapped, address, changed)
                source_values[i] = changed
                if not copied:
                    translated_values[i] = changed
            if mode == 'packed_constants_changed' and copied:
                struct.pack_into('<I', mapped, output + packing.offsets[address], changed)
                translated_values[i] = changed
        outputs = []
        for entry, (first, second, third) in zip(entries, (source_values, translated_values), strict=True):
            results = trace_integer_calls(folder, mapped, [(entry, n) for n in INPUTS], fixture_base=base)
            odd_value = (source_values[2] if through_lea else third) + extra
            if also_direct:
                odd_value += third
            expected = [(((odd_value ^ n) if n & 1 else first + second + n) ^ 53) & 0xffffffff for n in INPUTS]
            assert [value for value, _ in results] == expected
            outputs.append(expected)
        observed[mode] = dict(pairs=len(INPUTS), different_results=sum(a != b for a, b in zip(*outputs, strict=True)))
        if through_lea:
            observed[mode]['input_one'] = [out[INPUTS.index(1)] for out in outputs]
    return observed


def compare(folder, vendor, module, raw, section, exports, decoded, wire, encoder, base, *,
            through_lea=False, also_direct=False, skip_lea=True):
    source = f.build(module, section, decoded, wire, encoder, base)
    section_name = section.Name.rstrip(b'\0').decode('ascii')
    registered = [CompilerSection.code(section_name, section.VirtualAddress, section.Misc_VirtualSize)]
    plans = []
    def profile(graph):
        widths = WIDTHS if skip_lea else WIDTHS | {'LEA64r': 0}
        plans.append(pack_scalar_reads(graph, source.targets, registered, widths, module.get_data))
    predicted = f.predict(source, encoder, profile_data=profile)
    blocks, forms, order, _, _ = predicted
    packing, = plans
    selected = section_name == '.rdata'
    # A split with no retained source relocations ends with Intel's eight-byte Zero entry.
    hot = packing.data + bytes(8) if selected else b''
    prefix = hot + bytes(-len(hot) % PAGE)
    operands = {i: packing.offsets[form.target[1]] for i, form in enumerate(forms)
                if form.name in WIDTHS and form.target and form.target[0] == 'source' and form.target[1] in packing.offsets}
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, output,
                                          data_prefix=prefix, data_operands=operands)
    prior = f.compiler.replay(vendor, module, section, wire, decoded, base, filename=data.MODULE)
    p = data.DataCompiler(vendor, module, raw, base, data.MODULE, skip_lea)
    data.WRITER.initialize_handler_cache(p, vendor)
    data.WRITER.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    assert p.output == base + output and p.selected_sections[0][0] == section_name
    f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
    context, = p.get(FRAME + 0x820, 'Q')
    actual = NativePlacement(p, context)
    settings = dict(DoReorderData=1)
    stages = run_passes(p, vendor, context, instruction_shape(p, binary_functions(p, context)), settings=settings)
    records, flags = actual.profiles[0]
    expected = {key: [(rva, packing.sizes[rva], rva, count)] if section == '.rdata' else []
                for key, (rva, section, count) in packing.sites.items()}
    assert records == expected and flags == sorted({key[0] for key, value in expected.items() if value})
    assert actual.queue == ([['.rdata']] if selected else [[]])
    assert actual.ranked == ([[(rva, packing.counts[rva]) for rva in packing.offsets]] if selected else [])
    assert actual.moved == ([list(packing.offsets)] if selected else [])
    assert actual.section_bytes == ([hot] if selected else [])
    linked = verify_native_prediction(p, vendor, module, section, predicted, built, ranges, settings=settings,
                                      observed_passes=stages, code_start=len(prefix))
    assert bool(actual.system_queries) == selected
    views = check_views(folder, module, raw, section, exports, base, output, built[-1], ranges, packing, through_lea, also_direct)
    details = {}
    if through_lea:
        details = dict(object_sizes=sorted(packing.sizes.items()), packed_offsets=sorted(packing.offsets.items()),
                       linked_data_references=linked_data_references(p, built[-1], output))
    return dict(**details, registered=data.registry(p, context), profiles=[[list(key), rows] for key, rows in sorted(records.items())],
                counts=sorted(packing.counts.items()), moved_rvas=list(packing.offsets), section_bytes=hot.hex(),
                code_start=len(prefix), address_forms=len(operands), system_page_queries=actual.system_queries,
                writer=linked['writer'], linked_sha256=linked['linked_sha256'], hardware_views=views)


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results = []
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        encoder = f.build_encoder(folder)
        for name in ('.text', '.rdata'):
            module, raw, section, exports = fixture(folder, cc, name)
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            for odd_calls in (0, 12, 84, 96):
                inputs = [2 * i + int(i < odd_calls) for i in range(96)]
                calls = [(n, 0, data.expected(n)) for n in inputs]
                wire, _, _ = f.measure_profile(raw, module, exports, calls, filename=data.MODULE, trace_factory=f.InstructionPaths)
                placements = []
                for base in f.BASES:
                    placements.append(compare(folder, vendor, module, raw, section, exports, decoded, wire, encoder, base))
                    gc.collect()
                assert placements[0] == placements[1]
                results.append(dict(executable_section=name, module_sha256=f.compiler.sha(raw), odd_calls=odd_calls,
                                    profile_sha256=f.compiler.sha(wire), **placements[0]))
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, load_addresses=f.BASES, results=results,
                scope='A controlled PE has code and three scalar constants in its executable section. '
                      'The two variants differ in the eight-byte name field of that section. '
                      'Intel compiles with modeled Windows services and a 4096-byte system page. '
                      'The hardware comparisons run linked arithmetic entries with independent source and packed data.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
