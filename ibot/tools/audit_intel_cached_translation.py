"""Compare cold and cache-hit translations, including the executed code of ordinary Windows PEs."""

import argparse
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.discovery_cache import read_discovery_pairs, read_discovery_ranges
from ibot.reference.profile_records import BRANCH, RANGE, profile_vectors
from . import audit_intel_adjacent_table_lifting as adjacent
from . import audit_intel_discovery_cache as cache
from . import audit_intel_profiled_table_addressing as f
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import DISPATCH_START, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .decoded_dispatch_inputs import source_blocks
from .decoded_dispatch_pipeline import compare_pass_stages
from .pe_profile_intake import build_from_cached_ranges
from .audit_package_mono_compiler_intake import instruction_shape
from .audit_package_mono_optimization_passes import run_passes


writer = f.compiler.writer
WARM_PASSES_RETURN, WARM_WRITER_RETURN = 0x18db12, 0x18db5a
U64 = (1 << 64) - 1


def option(p, slot, value):
    options, = p.get(p.base + OPTIONS_GLOBAL, 'Q')
    setting, = p.get(options + slot, 'Q')
    before, = p.get(setting + 0x30, 'I')
    p.put(setting + 0x30, 'I', value)
    return before


class ColdCompiler(cache.CacheCompiler):
    def settings(self):
        super().settings()
        assert option(self, 0x358, 0) == 1


def address_pairs(p, address, base):
    head, count = p.get(address + 8, '2Q')
    node, = p.get(head, 'Q')
    result = []
    while node != head:
        assert len(result) < count
        node, _, key, value = p.get(node, '4Q')
        result.append(((key - base) & U64, (value - base) & U64))
    assert len(result) == count
    return tuple(sorted(result))


def profile_state(p, vendor):
    graph = f.InlineGraph(p, vendor)
    functions = graph.read()
    headers = source_blocks(graph.capture)
    addresses = {block.label: rva + headers[block.label].offset
                 for rva, fn in functions.items() for block in fn.blocks}
    blocks = {}
    for rva, fn in functions.items():
        for block in fn.blocks:
            key = addresses[block.label]
            assert key not in blocks
            edges = [[addresses[e.target], e.kind, e.samples, e.misses] for e in block.successors]
            blocks[key] = [rva, block.count, edges]
    return blocks


def finish(p, vendor, module, raw, exports, folder, inputs, expected, *, warm, addressing, portable=None, stages=None):
    context, = p.get(FRAME + 0x820, 'Q')
    functions = writer.binary_functions(p, context)
    states = profile_state(p, vendor)
    first = instruction_shape(p, functions)
    passes_return, writer_return = (WARM_PASSES_RETURN, WARM_WRITER_RETURN) if warm else (writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    passes = run_passes(p, vendor, context, first, execute=lambda: p.run(DISPATCH_START, passes_return))
    assert all(not step['returned_error'] for step in passes['passes'])
    if stages is not None:
        expected_stages, order = stages
        compare_pass_stages(expected_stages, order, passes)
    _, ranks = writer.layout_fields(p, functions)
    p.run(passes_return, writer_return)
    meta = p.output_metadata
    lo, hi = writer.vector_bounds(p, meta + 0x20, 1)
    body = bytes(p.vm.mem_read(lo, hi - lo))
    records = writer.function_records(p, meta, len(body), ranks)
    tables = writer.bound_table_symbols(p, functions)
    layout, _ = writer.relocation_rows(p, meta, 0xf0)
    external, _ = writer.relocation_rows(p, meta, 0xd8)
    linked = writer.relocate(p, meta, body, layout, external)
    if portable is not None:
        assert (layout, external, body, linked) == portable
    out = p.output - p.loaded
    record, = (row for row in records['rows'] if row[0] == exports['driver'])
    entry = out + record[3]
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=p.loaded)
    cpu, visits = f.hardware_paths(folder, mapped.ljust(out, b'\0') + linked, entry, inputs, expected, fixture_base=p.loaded)
    trace = f.InstructionPaths(p.loaded)
    result = f.execute(raw, p.loaded, entry, [(n, 0, expected(n)) for n in inputs], trace=trace, linked=linked, output=out)
    trace.compare(cpu)
    relative_fixups = [row for row in layout if row[0] == 6]
    hits = {name: visits[rva] for name, rva in exports.items()}
    if addressing is not None:
        _, source_targets = f.source_targets(module, addressing == 0)
        targets = [out + row[3] for row in relative_fixups] or source_targets
        arm_visits = f.case_visits(cpu.paths, inputs, targets)
        assert len(relative_fixups) == (8 if addressing == 0 else 0)
        source_visits = [visits[addr] for addr in source_targets]
        assert source_visits == ([0] * len(arm_visits) if relative_fixups else arm_visits)
    else:
        arm_visits = None
    details = dict(functions=sorted(functions), tables=[[rva, owner, len(targets)] for rva, (owner, _, targets) in sorted(tables.items())],
                table_relative_fixups=len(relative_fixups), functions_in_writer_order=passes['final_rank_order'],
                pass_names=[s['name'] for s in passes['passes']], linked_bytes=len(linked), linked_sha256=f.compiler.sha(linked),
                layout_fixups=len(layout), source_fixups=len(external), source_function_visits=hits, case_visits=arm_visits,
                profile=states, calls=len(inputs), paths_sha256=cpu.digest(), returns_sha256=result['returns_sha256'])
    return details, linked


def prepare_cold(vendor, inputs, wire, base, *, exception_handling=False):
    module, raw, section, decoded, filename = inputs
    compiler = cache.CacheCompiler if exception_handling else ColdCompiler
    p = compiler(vendor, module, raw, base, filename, (0, 1))
    writer.initialize_handler_cache(p, vendor)
    prior = f.compiler.replay(vendor, module, section, wire, decoded, base, filename=filename)
    writer.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    return p


def prepare_warm(vendor, inputs, wire, base, payload, *, changed_identity=False):
    module, raw, section, _, filename = inputs
    p = writer.ModuleCompiler(vendor, module, raw, base, filename=filename)
    writer.initialize_handler_cache(p, vendor)
    p.apply_image_relocations(module)
    start, end = section.VirtualAddress, section.VirtualAddress + section.Misc_VirtualSize
    vector, profile, *_ = p.prepare_discovery(module, wire, start, end)
    p.handoff(vector, module)
    assert not p.functions()
    shared = p.reserve(16)
    p.put(shared, '2Q', profile, 0)
    p.put(FRAME + 0xbf8, 'Q', shared)
    assert (option(p, 0x250, 1), option(p, 0x258, 0), option(p, 0x358, 0)) == (0, 1, 1)
    # Begin at the original consumer of the decompressed bytes with the same PE descriptor used in storage.
    vector = FRAME + 0x2c0
    p.put(vector, '3Q', 0, 0, 0)
    p.call(0x34330, vector, len(payload))
    data, end_data = writer.vector_bounds(p, vector, 1)
    assert end_data - data == len(payload)
    p.vm.mem_write(data, payload)
    p.put(FRAME + 0xbd0, '3Q', 0, 0, 0)
    p.call(0x19ca40, FRAME + 0xc00)
    digest = hashlib.sha512(raw).digest()
    if changed_identity:
        digest = bytes([digest[0] ^ 1]) + digest[1:]
    p.put(FRAME + 0xdd8, 'Q', cache.module_descriptor(p, digest))
    p.put(FRAME + 0xc70, '16sQQ', b'', 0, 15)
    p.outer_registers(base, end)
    if changed_identity:
        p.run(0x187a69, 0x18b4b6)
        assert p.vm.reg_read(x.UC_X86_REG_SIL) == 0 and not p.functions()
        return None
    p.run(0x187a69, 0x18b655)
    assert cache.native_rows(p, FRAME + 0xbd0) == read_discovery_ranges(payload)
    p.run(0x18b655, 0x18b92b)
    assert address_pairs(p, FRAME + 0x40, base) == tuple(sorted(read_discovery_pairs(payload)))
    p.run(0x18b92b, DISPATCH_START)
    return p


def fixtures(folder, cc):
    for mode, label in enumerate(f.MODES):
        module, raw, section, exports = f.compile_numerical_dll(folder, cc, f.MODULE, f.FIXTURE, '',
            flags=(f'-DADDRESSING={mode}',), preferred_base=f.BASES[0])
        yield label, module, raw, section, exports, f.MODULE, {'measured': f.PROFILE_INPUTS}, f.CHECK_INPUTS, f.expected, mode
    module, raw, section, exports = f.compile_numerical_dll(folder, cc, adjacent.MODULE, adjacent.SOURCE, '',
        flags=('-DSAME_OWNER=0', '-DGAP=0'), preferred_base=f.BASES[0])
    profiles = {'both': adjacent.INPUTS, 'first_only': [4*n + (n & 1) for n in adjacent.INPUTS]}
    yield 'overlap', module, raw, section, exports, adjacent.MODULE, profiles, adjacent.CHECKS, adjacent.expected, None


def compare_profiles(cold, warm):
    changed = []
    for start in sorted(cold.keys() | warm.keys()):
        if cold.get(start) != warm.get(start):
            changed.append([start, cold.get(start), warm.get(start)])
    return changed


def check_matching_profile(changes):
    # These programs infer a forward fallthrough from a sampled interval. Both paths recover its count.
    assert changes
    for _, old, new in changes:
        assert old[:2] == new[:2]
        for left, right in zip(old[2], new[2], strict=True):
            assert left[:3] == right[:3]
            if left != right:
                assert right[1] == 'fallthrough' and (left[3], right[3]) == (U64, 0)


def check_interval_misses(vendor, inputs, wire, payload, encoder, owner, base):
    module, raw, section, decoded, filename = inputs
    records = read_discovery_ranges(payload)
    first = build_from_cached_ranges(module, section, decoded, wire, encoder, base, records).functions[owner].blocks[0]
    site = first.code[-1].location
    taken, fall = first.successors
    assert taken.kind == 'taken' and fall.kind == 'fallthrough'
    root, = struct.unpack_from('<I', wire)
    branch_bytes, range_bytes = profile_vectors(wire, root)
    branches = [row[2:] for row in BRANCH.iter_unpack(branch_bytes)]
    intervals = [row[2:] for row in RANGE.iter_unpack(range_bytes)]
    assert [(dst, n) for src, dst, n, _ in branches if src == site] == [(taken.target, taken.samples)]
    controls = []
    for name, has_ranges, taken_miss, fall_miss in (
            ('absent', True, 7, None), ('known', True, 7, 3),
            ('unknown', True, U64, U64), ('unknown_without_intervals', False, U64, U64)):
        changed = [(src, dst, n, taken_miss if src == site else misses) for src, dst, n, misses in branches]
        if fall_miss is not None:
            changed.append((site, fall.target, 11, fall_miss))
        profile = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), changed, intervals if has_ranges else ())
        results = {}
        for warm in (False, True):
            if warm:
                p = prepare_warm(vendor, inputs, profile, base, payload)
                source = build_from_cached_ranges(module, section, decoded, profile, encoder, base, records)
            else:
                p = prepare_cold(vendor, inputs, profile, base)
                source = f.build(module, section, decoded, profile, encoder, base)
            f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
            _, _, edges = profile_state(p, vendor)[owner]
            expected_misses = U64 if fall_miss is None else fall_miss
            if warm and has_ranges and expected_misses == U64:
                expected_misses = 0
            count = (fall.samples if has_ranges else 0) + (11 if fall_miss is not None else 0)
            assert edges == [[taken.target, 'taken', taken.samples, taken_miss], [fall.target, 'fallthrough', count, expected_misses]]
            results['warm' if warm else 'cold'] = edges
            del p
            gc.collect()
        controls.append(dict(case=name, source_rva=site, test_profile_sha256=f.compiler.sha(profile), **results))
    return controls


def audit(dll, cc, *, reconstruct_cache=False):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    _, instructions = observe_instruction_ranges(dll, vendor, {
        'save_module_relative_pairs': (0x18b295, 0x18b2da), 'match_digest': (0x18b429, 0x18b45f),
        'rebase_cached_pairs': (0x18b900, 0x18b92b), 'warm_lift': (0x18d3a7, 0x18d3b5),
        'warm_profile_and_dispatch': (0x18daf8, WARM_PASSES_RETURN), 'warm_writer': (0x18db4e, WARM_WRITER_RETURN),
        'cold_profile_and_dispatch': (0x18abcf, writer.DISPATCH_RETURN)})
    cases, reconstructions, miss_controls = {}, [], []
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        encoder = f.build_encoder(folder)
        for label, module, raw, section, exports, filename, samples, checks, expected, addressing in fixtures(folder, cc):
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            inputs = module, raw, section, decoded, filename
            wires = {name: f.measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in values],
                     filename=filename, trace_factory=f.InstructionPaths)[0] for name, values in samples.items()}
            cold_runs, linked_images, histories, warm_runs = {}, {}, {}, []
            for base in f.BASES:
                for name, wire in wires.items():
                    p = prepare_cold(vendor, inputs, wire, base)
                    source = f.build(module, section, decoded, wire, encoder, base)
                    blocks, forms, order, *_ = f.predict(source, encoder)
                    built, _ = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base,
                                                     p.output-base, exception_handling=False)
                    cold_runs[base, name], linked_images[base, name] = finish(
                        p, vendor, module, raw, exports, folder, checks, expected, warm=False, addressing=addressing,
                        portable=tuple(built[4:]))
                    pairs = address_pairs(p, FRAME + 0x40, base)
                    payload = p.serialize(raw, compiler_pairs=True)
                    assert pairs == tuple(sorted(read_discovery_pairs(payload)))
                    assert pairs == tuple(sorted(decoded[1]))
                    histories[base, name] = payload
                    del p
                    gc.collect()
            for base, other in zip(f.BASES, reversed(f.BASES), strict=True):
                for learned in wires:
                    payload = histories[other, learned]
                    assert payload == histories[base, learned]
                    for name, wire in wires.items():
                        p = prepare_warm(vendor, inputs, wire, base, payload)
                        portable, stages = None, None
                        if reconstruct_cache:
                            source = build_from_cached_ranges(module, section, decoded, wire, encoder, base,
                                                              read_discovery_ranges(payload))
                            f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
                            blocks, forms, order, expected_stages, _ = f.predict(source, encoder)
                            built, _ = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder,
                                                             base, p.output - base, exception_handling=False)
                            portable, stages = tuple(built[4:]), (expected_stages, order)
                        warm_run, linked = finish(p, vendor, module, raw, exports, folder, checks, expected,
                                                  warm=True, addressing=addressing, portable=portable, stages=stages)
                        if reconstruct_cache:
                            reconstructions.append(dict(program=label, pe_sha256=f.compiler.sha(raw), base=base,
                                learned=learned, current=name, cache_sha256=f.compiler.sha(payload),
                                profile_sha256=f.compiler.sha(wire), input=source.evidence, stages=len(expected_stages)-1,
                                function_order=order, layout_fixups=warm_run['layout_fixups'],
                                source_fixups=warm_run['source_fixups'], linked_bytes=len(linked),
                                linked_sha256=warm_run['linked_sha256'], calls=len(checks), paths_sha256=warm_run['paths_sha256']))
                        baseline = cold_runs[base, name]
                        assert warm_run['returns_sha256'] == baseline['returns_sha256']
                        assert warm_run['pass_names'] == baseline['pass_names'] and len(warm_run['pass_names']) == 13
                        assert warm_run['functions'] == cold_runs[base, learned]['functions']
                        warm_state = warm_run.pop('profile')
                        changes = compare_profiles(baseline['profile'], warm_state)
                        matched = linked == linked_images[base, name]
                        assert matched == (learned == name)
                        if matched:
                            check_matching_profile(changes)
                        elif label == 'overlap':
                            hits = warm_run['source_function_visits']
                            assert [hits['first'], hits['second']] == ([88, 0] if learned == 'both' else [0, 88])
                        warm_runs.append(dict(base=base, learned=learned, current=name,
                            cold_image_matched=matched, profile_changes=changes, **warm_run))
                        del p
                        gc.collect()
                if addressing == 0:
                    prepare_warm(vendor, inputs, wires['measured'], base, histories[other, 'measured'], changed_identity=True)
                    if reconstruct_cache and base == f.BASES[0]:
                        miss_controls = check_interval_misses(vendor, inputs, wires['measured'], histories[other, 'measured'],
                                                             encoder, exports['choose'], base)
            cases[label] = dict(pe_sha256=f.compiler.sha(raw), profiles={k: f.compiler.sha(v) for k, v in wires.items()},
                histories={name: dict(payload_sha256=f.compiler.sha(histories[f.BASES[0], name]),
                    rows=read_discovery_ranges(histories[f.BASES[0], name]), pairs=read_discovery_pairs(histories[f.BASES[0], name]))
                    for name in wires},
                cold=[dict(base=b, current=name, **{k: v for k, v in run.items() if k != 'profile'})
                      for (b, name), run in cold_runs.items()], warm=warm_runs)
    if reconstruct_cache:
        assert len(miss_controls) == 4
        return dict(dll_sha256=f.compiler.REFERENCE_SHA256, results=reconstructions, interval_miss_controls=miss_controls,
                    scope='Portable PE and cache intake matched stock input graphs, each pass, relocations and linked bytes. '
                          'The Windows services were modeled and translated exception handling was disabled.')
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, instructions=instructions, cases=cases,
        scope='Stock compiler, cache payload and rebased auxiliary pairs. Hardware and emulation execute the linked PE routines. '
              'Windows services and the module registry are modeled. Both arms use EnableBTExceptionHandling=0, '
              'EnableAllPersistentStorage=0 and EnableFDPersistentStorage=1. Warm intake starts after decompression.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--reconstruct-cache', action='store_true')
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc, reconstruct_cache=args.reconstruct_cache), indent=2) + '\n')
