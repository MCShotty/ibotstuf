"""Follow sampled instructions in stripped PE files through Intel's exception index and switch writer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_chained_function_discovery import controls as check_historical_chains
from .audit_intel_compiled_absolute_switch import CFLAGS, SOURCE
from .audit_intel_compiled_pic_output import bind_switch, write_translation
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_jump_validation import FUNCTION, TABLE
from .audit_intel_layout_modes import DEFAULT_SMALL_THRESHOLD
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_profiled_pic_output import decode_pic, hardware_returns, place, repair_pic
from .audit_intel_profiled_switch_layout import SourceExecution, SwitchLayout, attach
from .audit_intel_raw_pic_threshold import switch_source, traffic
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_native_decode import ARENA_SIZE, HEAP
from .audit_package_profile_records import RecordAttachmentProbe
from .intel_switch_cfg import NativeSwitchCFG
from .llvm19_mc import build_encoder


class ComparedDiscovery(FunctionDiscoveryProbe):
    def discover(self, source, loaded, enabled):
        native = super().discover(source, loaded, enabled)
        pe = pefile.PE(data=bytes(source), fast_load=True)
        assert native.extents == (exception_function_extents(pe, pe.sections[0]) if enabled else ())
        return native


class PackagedDiscovery(FunctionDiscoveryProbe):
    """Provide backing memory for the original routine's two full-sized address trees."""

    arena_size = 16 * 1024 * 1024

    def __init__(self, image):
        super().__init__(image)
        self.vm.mem_map(HEAP + ARENA_SIZE, self.arena_size - ARENA_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    def reserve(self, length):
        address = self.cursor
        self.cursor = (address + length + 15) & -16
        assert 0 < length and self.cursor <= HEAP + self.arena_size
        self.allocations.add(address)
        self.vm.mem_write(address, bytes(length))
        return address


def check_packaged_image(image, evidence):
    index = PackagedDiscovery(image)
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = image.get_data(directory.VirtualAddress, directory.Size)
    rows = tuple(struct.iter_unpack("<3I", raw))
    text_sections = [s for s in image.sections if s.Characteristics & 0x20000000]
    mapped = image.get_memory_mapped_image()
    runs = []
    for loaded in BASES:
        index.vm.mem_map(loaded + 0x4000, image.OPTIONAL_HEADER.SizeOfImage - 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        index.vm.mem_write(loaded, mapped)
        extents = []
        indexed_bytes = 0
        for section in text_sections:
            native = index.discover_mapped(loaded, section, directory.VirtualAddress, directory.Size, True,
                                           instruction_limit=500_000_000)
            assert native.extents == exception_function_extents(image, section)
            extents.extend(native.extents)
            indexed_bytes += native.indexed_table_bytes
        assert indexed_bytes == directory.Size and extents == sorted(extents)
        assert all(a < b for a, b in extents)
        assert all(b <= c for (_, b), (c, _) in zip(extents, extents[1:]))
        packed = b"".join(struct.pack("<2I", a, b) for a, b in extents)
        runs.append(dict(loaded=loaded, extents=len(extents), indexed_bytes=indexed_bytes,
                         index_sha256=hashlib.sha256(packed).hexdigest()))
    assert runs[0]["index_sha256"] == runs[1]["index_sha256"]
    tables = json.loads((evidence / "packaged-switch-tables.json").read_bytes())
    previous = json.loads((evidence / "packaged-mc-replay.json").read_bytes())
    owners = {}
    for case in tables["switches"]:
        span = tuple(case["owner_rvas"])
        samples = [tables["ranges"][case["switch"]]["start_rva"], case["default_target"], *case["destinations"]]
        assert all(extent_at(extents, pc) == span for pc in samples)
        owners[case["switch"]] = dict(extent=span, sampled_rvas=samples)
    uncovered = {}
    for ref in previous["ranges"]:
        if ref["name"] in ("fill", "copy"):
            lo, hi = ref["start_rva"], ref["end_rva"]
            assert not any(a < hi and lo < b for a, b in extents)
            uncovered[ref["name"]] = (lo, hi)
    chained = sum(image.get_data(h, 1)[0] & 0x38 == 0x20 for _, _, h in rows)
    assert len(rows) - chained == len(extents)
    return dict(runtime_rows=len(rows), chained_rows=chained, runs=runs, previous_switch_owners=owners,
                uncovered_leaf_functions=uncovered)


def stripped_switch(directory, path, source, bits, chained):
    """Keep the compiler body intact. GNU ld resolves the exception rows from assembly labels."""
    if bits == 64:
        source = source.replace('unsigned index', 'unsigned long long index')
    flags = [f for f in CFLAGS if f != '-fno-pie']
    text = subprocess.check_output(['gcc', *flags, '-fPIC', '-x', 'c', '-S', '-o', '-', '-'], input=source, text=True)
    lines = text.splitlines()
    first_ret = next(i for i, line in enumerate(lines) if line.strip() == 'ret')
    lines.insert(first_ret, '.Lswitch_child:')
    end = next(i for i, line in enumerate(lines) if line.strip().startswith('.size\tchoose,'))
    prefix = ['.text', '.globl driver', 'driver:', 'jmp choose', '.Ldriver_end:', '.balign 4096']
    suffix = ['.Lswitch_end:', '.p2align 4', '.Lafter:', 'movl %edx,%eax', 'ret', '.Lafter_end:',
              'leal 11(%rdx),%eax', 'ret', '.section .xdata,"a",@progbits', '.Lplain:', '.byte 1,0,0,0']

    def row(start, stop, unwind):
        return '.long ' + ', '.join(f'{label} - {BASES[0]:#x}' for label in (start, stop, unwind))

    parent = row('choose', '.Lswitch_child' if chained else '.Lswitch_end', '.Lplain')
    if chained:
        suffix.extend(['.Lchain:', '.byte 0x21,0,0,0', parent])
    suffix.extend(['.section .pdata,"a",@progbits', row('driver', '.Ldriver_end', '.Lplain'), parent])
    if chained:
        suffix.append(row('.Lswitch_child', '.Lswitch_end', '.Lchain'))
    suffix.append(row('.Lafter', '.Lafter_end', '.Lplain'))
    (directory / 'switch.S').write_text('\n'.join((*prefix, *lines[:end], *suffix)) + '\n')
    subprocess.run(['gcc', '-c', 'switch.S', '-o', 'switch.o'], cwd=directory, check=True)
    subprocess.run(['ld', '-m', 'i386pep', '--no-insert-timestamp', '--build-id=none', '--strip-all',
                    '--image-base', hex(BASES[0]), f'--section-start=.text={FUNCTION-4096:#x}',
                    f'--section-start=.rodata={TABLE:#x}', '--subsystem', 'console', '-e', 'driver',
                    '-o', path, 'switch.o'], cwd=directory, check=True)
    pe = pefile.PE(str(path), fast_load=True)
    assert pe.FILE_HEADER.NumberOfSymbols == pe.FILE_HEADER.PointerToSymbolTable == 0
    assert not pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].Size and not pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].Size
    return pe


def sample_execution(image, loaded):
    """Observe instructions while executing the program entry and following its tail call."""
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(loaded, image.OPTIONAL_HEADER.SizeOfImage)
    machine.mem_write(loaded, image.get_memory_mapped_image())
    stack, done = 0x7400808, 0x7402000
    machine.mem_map(stack & -4096, 4096)
    machine.mem_write(stack, struct.pack('<Q', done))
    path = []
    machine.hook_add(UC_HOOK_CODE, lambda vm, pc, size, data: path.append(pc))
    machine.reg_write(x86.UC_X86_REG_RSP, stack)
    machine.reg_write(x86.UC_X86_REG_RCX, 100)
    machine.reg_write(x86.UC_X86_REG_EDX, 17)
    machine.emu_start(loaded + image.OPTIONAL_HEADER.AddressOfEntryPoint, done, count=32)
    assert machine.reg_read(x86.UC_X86_REG_RIP) == done and machine.reg_read(x86.UC_X86_REG_EAX) == 0
    assert len(path) == 5
    return path


def audit(dll, directory):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    evidence = Path(__file__).resolve().parents[1] / 'evidence/intel-1.0.10072.1125'
    packaged = check_packaged_image(image, evidence)
    index = ComparedDiscovery(image)
    historical, _ = check_historical_chains(index)
    original = DecodedJumpTables(image)
    cfg, binder = NativeSwitchCFG(original.decoder), DecodedJumpLabels(image)
    layout, reader = SwitchLayout(image), RecordAttachmentProbe(image)
    tables, normal, writer = NativePicTableLowerer(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    alignment = BlockAlignmentProbe(image)
    tool = build_encoder(directory)
    isolated = directory / 'standalone'
    shutil.copytree(Path(__file__).resolve().parents[1] / 'reference', isolated / 'ibot/reference',
                    ignore=shutil.ignore_patterns('__pycache__'))
    inputs, expected, variants, hardware, actions = [], [], [], [], []
    totals = Counter()
    receipt = evidence / 'raw-pic-threshold.json'
    previous = {(v['function'], v['data_section']): v['profiles'] for v in json.loads(receipt.read_bytes())['variants']}
    sources = [('seven', switch_source(7), tuple(range(7))), ('eight', SOURCE, tuple(range(8))),
               ('shared', SOURCE.replace('case 7: return ~value;', 'case 7: return value + 11;'), (0, 1, 2, 3, 4, 5, 6, 0)),
               ('default_alias', SOURCE.replace('case 5: return value | 0x410;', 'case 5: return 0;'), (0, 1, 2, 3, 4, None, 6, 7))]
    for (name, source, operations), bits, chained in product(sources, (32, 64), (False, True)):
        path = isolated / f'{name}-{bits}-{"chained" if chained else "plain"}.pe'
        pe = stripped_switch(directory, path, source, bits, chained)
        blob = path.read_bytes()
        paths = [sample_execution(pe, loaded) for loaded in BASES]
        extents = [index.discover(blob, loaded, True) for loaded in BASES]
        assert extents[0] == extents[1] and len(extents[0].extents) == 3
        ranges = extents[0].extents
        assert extents[0].indexed_table_bytes == (3 + chained) * 12
        assert [pc - BASES[0] for pc in paths[0]] == [pc - BASES[1] for pc in paths[1]]
        start, end = next(extent for extent in ranges if extent[0] <= paths[0][-1] - BASES[0] < extent[1])
        assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == ranges[0][0] < ranges[0][1] < start
        assembly, _ = observe_instruction_ranges(path, pe, {'sampled': (start, end)})
        bound = bind_switch(original, binder, pe, assembly, end - start, start_rva=start)
        switch = decode_pic(original, pe, assembly, bound, start_rva=start)
        successors, _ = cfg.build(switch, bound['taken_pairs'])
        tracker = SourceExecution(switch, pe, case_actions=operations)
        raw_table = pe.get_data(switch.table, 4 * len(operations))
        old = {p['workload']: p for p in previous[switch.body.hex(), raw_table.hex()]
               if p['tsp_threshold'] == DEFAULT_SMALL_THRESHOLD}
        profiles, answers, outputs = [], [], []
        for workload, weights, quality, threshold in traffic(len(operations), len(switch.heads)):
            if threshold != DEFAULT_SMALL_THRESHOLD or workload not in (
                    'balanced', 'case_0', 'default', 'default_partial', 'only_default'):
                continue
            visits, edges = tracker.measure(weights)
            choice = layout.apply(switch, visits, edges, attach(reader, switch, edges), quality, dispatch_successors=successors)
            graph, order = repair_pic(layout, binder, switch, bound)
            moved, _, _ = place(original, graph, order, bound)
            final, result = write_translation(original, tables, normal, writer, alignment, pe, blob, moved)
            data = final.get_data(result['added_rva'], result['normal_relocated_bytes'])
            assert list(order) == old[workload]['order'] and data.hex() == old[workload]['section']
            answers.append(dict(order=order, table_offset=result['table_offset'], section=data.hex()))
            edge_counts = sorted((a, b, count) for (a, b), count in edges.items())
            profiles.append(dict(workload=workload, solver=choice['solver'], quality=quality, source_calls=visits[0],
                                 visits=sorted(visits.items()), edges=edge_counts,
                                 output=answers[-1], final_pe_sha256=result['static_sha256']))
            totals.update(native_sections=1, source_calls=visits[0])
            outputs.append(data)
        stamps = []
        for loaded, pcs in zip(BASES, paths, strict=True):
            first = loaded + start
            absolute = [dict(visits=[(first + pc, n) for pc, n in p['visits']],
                             edges=[(first + a, first + b, n) for a, b, n in p['edges']], quality=p['quality'])
                        for p in profiles]
            for pc in (pcs[2], pcs[-1]):
                inputs.append(dict(image=path.name, loaded=loaded, sample=pc, profiles=absolute))
                expected.append(dict(extent=(start, end), table_rva=switch.table, profiles=answers))
                totals.update(sampled_owners=1, replayed_sections=len(answers))
            # The padding after the driver, the unlisted leaf and the data table have no exception-derived owner.
            for gap in (ranges[0][1], ranges[-1][1], switch.table):
                inputs.append(dict(image=path.name, loaded=loaded, sample=loaded + gap, profiles=[]))
                expected.append(None)
                totals.update(unowned_samples=1)
            stamps.append(dict(base=loaded, observed_rvas=[pc - loaded for pc in pcs]))
        hole = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].get_file_offset()
        stripped = blob[:hole] + bytes(8) + blob[hole + 8:]
        missing = path.with_suffix('.no-directory.pe')
        missing.write_bytes(stripped)
        for loaded, pcs in zip(BASES, paths, strict=True):
            assert not index.discover(stripped, loaded, True).extents
            inputs.append(dict(image=missing.name, loaded=loaded, sample=pcs[-1], profiles=[]))
            expected.append(None)
            totals.update(unowned_samples=1)
        directory_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        raw_rows = pe.get_data(directory_entry.VirtualAddress, directory_entry.Size)
        variants.append(dict(image=path.name, image_sha256=hashlib.sha256(blob).hexdigest(), index_bits=bits,
                             directory=tuple(struct.iter_unpack('<3I', raw_rows)), extents=ranges, paths=stamps, profiles=profiles))
        hardware.append((bits, switch.body, raw_table, outputs))
        actions.append(operations)
    (isolated / 'requests.json').write_text(json.dumps(inputs))
    output = subprocess.check_output([sys.executable, '-Es', '-m', 'ibot.reference.pe_switch_profile', 'requests.json',
                                      '--encoder', tool], cwd=isolated)
    assert json.loads(output) == json.loads(json.dumps(expected))
    return dict(sha256=REFERENCE_SHA256, packaged_image=packaged, historical_chain_controls=historical['controls'],
                variants=variants, totals=dict(totals),
                hardware_pairs=hardware_returns(directory, hardware, case_actions=actions),
                replay_sha256=hashlib.sha256(output).hexdigest(),
                scope=['stripped GCC x86-64 numerical switch functions with linker-resolved AMD64 exception records',
                       'only the PE file, load address, sampled instruction and measured absolute block and edge counts supplied to the standalone replay',
                       'original Intel exception index, native CFG, layout, and emitted relative switch section'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + '\n')
