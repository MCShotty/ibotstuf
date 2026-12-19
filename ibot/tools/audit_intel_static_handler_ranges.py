"""Compare Intel's final unwind range with live lookups in the numerical PE saved by its static writer."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.x86_relaxation import x86_nop_padding
from . import audit_intel_exception_delivery as delivery
from . import audit_intel_zlib_compilation as compiler
from . import audit_package_mono_image_writer as writer
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_static_exception_directory import IMAGE_STATE, StaticExceptionDirectoryProbe


class StaticCompiler(writer.ModuleCompiler):
    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        gate, = self.get(options + 0x360, 'Q')
        assert self.get(gate + 0x30, 'B') == (0,)
        self.put(gate + 0x30, 'B', 1)


def make_source(folder, cc, base, recovery):
    (folder/'exports.def').write_text('EXPORTS\nbridge\ndll_entry\ndriver\ninvoke\noperation\n')
    target = folder/delivery.MODULE
    subprocess.run([cc, '-shared', '-nostdlib', '-DLAYOUT_TEST_DLL', f'-DBRIDGE_RECOVERY={recovery}',
                    '-Wl,--no-insert-timestamp,--strip-all', f'-Wl,--entry,dll_entry,--image-base,{base:#x}',
                    delivery.FIXTURES/'exception_callback.S', 'exports.def', '-lmsvcrt', '-o', target], cwd=folder, check=True)
    raw = target.read_bytes()
    image = pefile.PE(data=raw)
    exports = {item.name.decode(): item.address for item in image.DIRECTORY_ENTRY_EXPORT.symbols}
    assert image.OPTIONAL_HEADER.AddressOfEntryPoint == exports['dll_entry']
    imports = {item.name for group in getattr(image, 'DIRECTORY_ENTRY_IMPORT', ()) for item in group.imports}
    assert imports == ({b'__C_specific_handler'} if recovery else set())
    section, = (s for s in image.sections if s.IMAGE_SCN_MEM_EXECUTE)
    decoded = compiler.independent_decode(image.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    return image, raw, section, exports, decoded


def translation(vendor, module, raw, section, decoded, wire, source, tool, base, static):
    discovery = compiler.replay(vendor, module, section, wire, decoded, base, filename=delivery.MODULE)
    cls = StaticCompiler if static else writer.ModuleCompiler
    native = cls(vendor, module, raw, base, filename=delivery.MODULE)
    writer.initialize_handler_cache(native, vendor)
    before = writer.replay_compiler(native, vendor, module, section, wire, decoded, discovery, base)
    delivery.compare_entry(source, delivery.InlineGraph(native, vendor), module, base)
    prediction = delivery.predict(source, tool, static_bt=static)
    blocks, forms, order, stages, _ = prediction
    output = native.output - base
    built, ranges = delivery.rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output,
                                                 static_bt=static)
    match = delivery.verify_native_prediction(native, vendor, module, section, prediction, built, ranges,
                                              settings=dict(StaticBT=int(static), DoInline=1))
    ranks = {r: i for i, r in enumerate(order)}
    records = writer.function_records(native, native.output_metadata, len(built[-1]), ranks)['rows']
    begin, end = writer.vector_bounds(native, native.output_metadata + 0x38, 4)
    words = list(native.get(begin, f'{(end - begin)//4}I')) if begin < end else []
    assert bool(words) == static
    summary = dict(pass_names=[s['name'] for s in stages[1:]], unlinked_sha256=compiler.sha(built[-2]),
                   linked_sha256=match['linked_sha256'], linked_bytes=len(built[-1]), records=records,
                   address_words=words, reader_kinds=before['unwind']['kinds'])
    return built, ranges, records, words, (blocks, forms, order), summary


def saved_image(vendor, module, raw, built, records, words, expected):
    native = StaticExceptionDirectoryProbe(vendor)
    raw_end = max(s.PointerToRawData + s.SizeOfRawData for s in module.sections)
    file_align, section_align = module.OPTIONAL_HEADER.FileAlignment, module.OPTIONAL_HEADER.SectionAlignment
    rva = module.OPTIONAL_HEADER.SizeOfImage
    assert raw_end == len(raw)
    bounds = [tuple(row[11:15]) for row in records]
    code = native.write_image(raw, built[-2], rva, raw_end, file_align, section_align, True,
                              fixups=(built[4], built[5]), exception_words=words, exception_ranges=bounds)
    assert code['status'] == 'appended'
    generated = [struct.unpack_from('<3I', expected, start) for row in bounds
                 for start, end in (row[:2], row[2:]) if start < end]
    original = delivery.directory_rows(module)
    directory = native.collect_directory(original, b'', generated, bounds, active=True, rva=rva, payload_size=len(expected),
                                         file_alignment=file_align, section_alignment=section_align)
    state, = native.get(IMAGE_STATE, 'Q')
    _, saved = native.get_current_image(state)
    image = pefile.PE(data=saved)
    assert compiler.sha(saved) == directory['file_sha256'] and delivery.directory_rows(image) == sorted(original + generated)
    assert image.get_data(rva, len(expected)) == expected
    assert image.OPTIONAL_HEADER.AddressOfEntryPoint == module.OPTIONAL_HEADER.AddressOfEntryPoint
    for before, after in zip(module.sections, image.sections[:-2], strict=True):
        assert before.VirtualAddress == after.VirtualAddress and before.get_data() == after.get_data()
    assert [s.Name.rstrip(b'\0') for s in image.sections[-2:]] == [b'.static', b'.pdata']
    return saved, generated, dict(static_rva=rva, directory_rva=directory['emitted_directory_rva'], source_rows=original,
                                  translated_rows=generated, static_sha256=compiler.sha(expected), pe_sha256=compiler.sha(saved))


def pointer_range(built, records):
    # The writer emits each handler pointer through a relocation into the original image.
    absolute = [row for row in built[5] if row[0] == 0]
    if not absolute:
        return None
    pointer, = absolute
    _, pc_relative, _, target, slot, location, bias = pointer
    assert (pc_relative, location, bias) == (0, slot, 0)
    stub, = (row[4] for row in built[4] if row[0] == 1 and row[3] == slot and row[5] == row[4] + 2)
    gap = slot - (stub + 6)
    assert 0 <= gap < 8 and slot % 8 == 0
    assert built[-2][stub:slot] == bytes.fromhex('ff2500000000') + x86_nop_padding(gap, 2, 0)
    assert built[-2][slot:slot + 8] == bytes(8)
    (owner, fragment), = ((row[0], kind) for row in records for begin, end, kind in
                           ((row[3], row[4], 'hot'), (row[5], row[6], 'cold')) if begin < end == slot)
    return dict(handler_rva=target, jump=stub, padding_range=[stub + 6, slot], padding_bytes=gap, pointer_slot=slot,
                owner=owner, fragment=fragment)


def live_lookup(folder, cc, wine, base, recovery, rva, size, ranges, exports, generated):
    values = dict(RECOVERY_KIND=recovery, SECTION_START=rva, SECTION_END=rva + size, SOURCE_DRIVER=exports['driver'],
                  LINKED_DRIVER=rva + ranges[exports['driver']][0][0], SOURCE_BRIDGE=exports['bridge'])
    (folder/'layout_case.h').write_text(''.join(f'#define {k} {v}\n' for k, v in values.items()))
    host = folder/'check-layout.exe'
    subprocess.run([cc, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-I', folder,
                    delivery.FIXTURES/'static_handler_ranges.c', '-Wl,--no-insert-timestamp,--strip-all', '-o', host],
                   cwd=folder, check=True)
    output = subprocess.check_output([wine, host.name], cwd=folder, env=dict(os.environ, WINEDEBUG='-all'), text=True, timeout=90)
    lines = iter(output.splitlines())
    label, address = next(lines).split()
    actual_base = int(address)
    assert label == 'base' and actual_base > 0 and actual_base % 0x10000 == 0
    counts = Counter()
    for pc in range(rva, rva + size + 1):
        found, *rest = map(int, next(lines).split())
        rows = [row for row in generated if row[0] <= pc < row[1]]
        assert len(rows) <= 1 and found == pc and tuple(rest) == (rows[0] if rows else (0, 0, 0))
        counts['covered' if rows else 'outside'] += 1
    for n in delivery.INPUTS:
        value, _ = delivery.numeric(n, True)
        assert next(lines) == f'result {n} {value} {value}'
        if recovery:
            expected = 0x6653 if recovery == 1 else ((0x6653 + n + 13) ^ (5*n + 37)) & delivery.U32
            assert next(lines) == f'source_handler {n} {expected}'
    assert next(lines, None) is None
    return dict(loaded_at_preferred_base=actual_base == base, byte_lookups=sum(counts.values()),
                covered=counts['covered'], outside=counts['outside'],
                source_and_translated_results=2*len(delivery.INPUTS), source_handler_deliveries=len(delivery.INPUTS) if recovery else 0)


def audit(dll, cc, wine, temp):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    tool = delivery.build_encoder(temp)
    results = {}
    for recovery, label in enumerate(('plain', 'constant_recovery', 'input_recovery')):
        by_base = []
        for base in delivery.BASES:
            work = temp/f'{label}-{base:x}'
            work.mkdir()
            module, raw, section, exports, decoded = make_source(work, cc, base, recovery)
            cases = {}
            for kind in ('mixed', 'even', 'odd'):
                wire, measured = delivery.profile(work, module.get_memory_mapped_image(), raw, exports['driver'], kind, base)
                source = delivery.build(module, section, decoded, wire, tool, base)
                args = (vendor, module, raw, section, decoded, wire, source, tool, base)
                private, private_ranges, private_records, _, _, private_summary = translation(*args, static=False)
                built, ranges, records, words, program, static_summary = translation(*args, static=True)
                assert (built[4:7], ranges, records) == (private[4:7], private_ranges, private_records)
                assert [row[2] for row in records].count(4) == int(bool(recovery))
                rva = module.OPTIONAL_HEADER.SizeOfImage
                blocks, forms, order = program
                disk, disk_ranges = delivery.rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, rva,
                                                                 static_bt=True)
                assert disk[4:7] == built[4:7] and disk_ranges == ranges
                saved, generated, emission = saved_image(vendor, module, raw, built, records, words, disk[-1])
                (work/'numerical-layout.dll').write_bytes(saved)
                extent = pointer_range(built, records)
                assert bool(extent) == bool(recovery)
                live = live_lookup(work, cc, wine, base, recovery, rva, len(disk[-1]), ranges, exports, generated)
                cases[kind] = dict(profile_sha256=measured['profile_sha256'], pointer_range=extent, saved=emission,
                                   private_compiler=private_summary, static_compiler=static_summary, live=live)
            by_base.append(dict(base=base, source_sha256=compiler.sha(raw), profiles=cases))
        for kind in ('mixed', 'even', 'odd'):
            low, high = (p['profiles'][kind] for p in by_base)
            assert low['pointer_range'] == high['pointer_range'] and low['live'] == high['live']
            assert low['saved']['static_sha256'] == high['saved']['static_sha256']
        results[label] = by_base
    return dict(dll_sha256=compiler.REFERENCE_SHA256, cases=results,
                wine_version=subprocess.check_output([wine, '--version'], text=True).strip(),
                scope='Each private and static compilation was compared with the original under modeled Windows services. '
                      'The original static PE writer saved each numerical DLL. Wine loaded that complete DLL, looked up '
                      'every byte of its translated section, and executed its source and translated drivers. Exception '
                      'delivery in this comparison was exercised only through the source C handler.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--wine', default=os.environ.get('IBOT_WINE64', shutil.which('wine64') or 'wine'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory() as folder:
        result = audit(args.dll, args.cc, args.wine, Path(folder))
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
