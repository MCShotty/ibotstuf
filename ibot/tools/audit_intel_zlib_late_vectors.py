"""Trace late vector loop selection and combined optional passes on a measured Windows zlib."""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.late_vector_screen import DEVECTOR, REVECTOR, loop_checks, loop_peak
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.prefetch import PrefetchPolicy
from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_pe_data_reorder as data
from . import audit_intel_zlib_compilation as z
from . import audit_intel_zlib_cached_translation as zcache
from .audit_intel_debug_function_addresses import AddressFilterCompiler
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_vector_pairs import DEVECTOR as DE_LOOP, REVECTOR as RE_LOOP, OPTIONS
from .audit_intel_vector_read_allocation import target_registers
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder, register_aliases
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import CHECKSUM_ORACLES, execute_translated_exports


LATE = dict(DoReorderData=1, DoDeVector=1, DoReVectorizer=1)
ALL_OPTIMIZATIONS = {name: 1 for name, default in DEFAULT_SETTINGS.items() if not default and name != 'DoDebugDump'}
GET_LOOPS, BUILD_DOM = 0x299ae0, 0x299bbd
WORKERS = {DE_LOOP: DEVECTOR, RE_LOOP: REVECTOR}
PASSED = {0x390d12: 'sample_threshold', 0x394b64: 'sample_threshold',
          0x390d4d: 'child_count', 0x394b99: 'child_count',
          0x390e17: 'inspect_children', 0x394c6f: 'inspect_children'}


class Compiler(AddressFilterCompiler):
    def __init__(self, vendor, module, raw, base, settings, *, filename=z.MODULE):
        self.requested = settings
        super().__init__(vendor, module, raw, base, filename=filename)

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        defaults = json.loads((z.EVIDENCE / 'pass-gates.json').read_bytes())['defaults']
        for slot, option in defaults.items():
            name = option['name'].removeprefix('Settings::')
            if name in self.requested:
                handle, = self.get(options + int(slot), 'Q')
                fmt = 'B' if option['value_width'] == 1 else 'I'
                assert self.get(handle + 0x30, fmt) == (option['value'],)
                self.put(handle + 0x30, fmt, self.requested[name])


class LateLoops:
    def __init__(self, p, context):
        self.p = p
        self.functions = binary_functions(p, context)
        self.owners = {ptr: rva for rva, ptr in self.functions.items()}
        self.rows = {name: [] for name in (DEVECTOR, REVECTOR)}
        self.cached = Counter()
        self.dom_builds = Counter()
        self.dom_at_entry = {}
        self.trees = {}
        self.phase = None
        self.layout = {}
        self.shapes = {}
        sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
        self.names = {int(site): row['name'] for site, row in sites.items()}
        for name, (address, _, _, default) in OPTIONS.items():
            assert p.get(p.base + address, 'B' if name.endswith('-alo') else 'I') == (default,)
        p.watch((*self.names, GET_LOOPS, BUILD_DOM, *WORKERS, *PASSED), self.observe)

    def observe(self, vm, pc, size, site):
        p = self.p
        if site in self.names:
            self.phase = self.names[site]
            if self.phase in self.rows:
                self.layout.clear()
                self.shapes.clear()
                for owner, fn in self.functions.items():
                    self.layout.update({b: (owner, i) for i, b in enumerate(block_vector(p, fn + 0x410))})
                    assert p.get(fn + 0xf9, 'B') == (0,)
            return
        if site == GET_LOOPS:
            fn = vm.reg_read(x.UC_X86_REG_RCX)
            owner = self.owners[fn]
            dom, = p.get(fn + 0xb0, 'Q')
            self.cached[self.phase, owner, bool(dom)] += 1
            if dom and self.phase in self.rows:
                self.dom_at_entry[self.phase, owner] = dom
            return
        if site == BUILD_DOM:
            fn = vm.reg_read(x.UC_X86_REG_R13)
            owner = self.owners[fn]
            self.dom_builds[self.phase, owner] += 1
            self.trees[self.phase, owner] = p.get(fn + 0xb0, 'Q')[0]
            return
        if self.phase not in self.rows:
            return
        if site in WORKERS:
            assert self.phase == WORKERS[site]
            loop = vm.reg_read(x.UC_X86_REG_RDX)
            if loop not in self.shapes:
                lo, hi = p.get(loop + 0x20, '2Q')
                members = p.get(lo, f'{(hi-lo)//8}Q')
                child_lo, child_hi = p.get(loop + 8, '2Q')
                owner, header = self.layout[members[0]]
                peak = loop_peak(p.get(b + 0x98, 'Q')[0] for b in members)
                self.shapes[loop] = (owner, header, len(members), (child_hi-child_lo)//8, peak)
            self.rows[self.phase].append([*self.shapes[loop], 'block_limit'])
        else:
            self.rows[self.phase][-1][-1] = PASSED[site]

    def summary(self):
        tables = {name: Counter(map(tuple, rows)) for name, rows in self.rows.items()}
        counts = {name: dict(Counter(row[-1] for row in rows)) for name, rows in self.rows.items()}
        cache_hits = [[phase, owner, present, n] for (phase, owner, present), n in sorted(self.cached.items())]
        builds = [[phase, owner, n] for (phase, owner), n in sorted(self.dom_builds.items())]
        reused = sorted(owner for (phase, owner), dom in self.trees.items()
                        if phase == 'AngelFireNtStoreOptimizer' and
                        dom == self.dom_at_entry.get((DEVECTOR, owner)) == self.dom_at_entry.get((REVECTOR, owner)))
        return tables, dict(decisions=counts, loop_queries=cache_hits, builds_inside_loop_getter=builds,
                            ntstore_trees_reused_by_both_late_passes=reused)


def compare(folder, vendor, module, raw, section, decoded, wire, base, encoder, target, prior, settings, exports):
    source = build(module, section, decoded, wire, encoder, base)
    early = bool(settings.get('DoNtStoreOptimizer'))
    fresh = {}

    def at_data(graph):
        fresh.update(loop_checks(graph))

    predicted = predict(source, encoder, report_cold_sites=True, profile_data=at_data, late_vector_passes=(DEVECTOR, REVECTOR),
                        prefetch=PrefetchPolicy() if settings.get('DoRemovePrefetch') else None,
                        ntstore=bool(settings.get('DoNtStoreOptimizer')),
                        vector_target=target if settings.get('DoVect') else None,
                        cmpxchg_threshold=0 if settings.get('DoPeekCmpxchg') else None,
                        static_bt=settings.get('StaticBT', 0))
    blocks, forms, order, _, decisions = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, output,
                                        static_bt=settings.get('StaticBT', 0))
    p = Compiler(vendor, module, raw, base, settings)
    z.writer.initialize_handler_cache(p, vendor)
    z.writer.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    ctx, = p.get(FRAME + 0x820, 'Q')
    loops = LateLoops(p, ctx)
    packed = data.ObservedData(p, ctx)
    actual = run_passes(p, vendor, ctx, instruction_shape(p, binary_functions(p, ctx)), settings=settings)
    tables, details = loops.summary()
    assert packed.queued == [[]] and packed.records == 0
    assert not any(row['returned_error'] for row in actual['passes'])
    same = fresh == tables
    native = {key: [[*row, n] for row, n in sorted(t.items())] for key, t in tables.items()}
    assert decisions['late_vector_checks'] == native
    expected_first = 'AngelFireNtStoreOptimizer' if early else 'AngelFireFalseDepBreaker'
    assert loops.dom_builds == Counter({(expected_first, owner): 1 for owner in source.functions})
    assert details['ntstore_trees_reused_by_both_late_passes'] == (sorted(source.functions) if early else [])
    assert same == (not settings.get('DoNtStoreOptimizer')) and all(
        key[-1] in ('block_limit', 'sample_threshold') for table in tables.values() for key in table)
    result = verify_native_prediction(p, vendor, module, section, predicted, built, ranges, settings=settings,
                                      observed_passes=actual)
    names = tuple(n for n in CHECKSUM_ORACLES if exports[n] in ranges)
    cpu = zcache.hardware_checksums(folder, raw, base, output, built[-1], exports, ranges, names)
    guest = execute_translated_exports(raw, base, built[-1], output, ranges, checksum_exports=names, report_entries=True)
    assert cpu['source_and_translated_pairs'] == sum(guest['cases'][n] for n in names)
    rank = {r: i for i, r in enumerate(order)}
    records = z.writer.function_records(p, p.output_metadata, len(built[-1]), rank)['rows']
    spans = [(lo, hi, name) for row in records for lo, hi, name in zip(row[3::2], row[4::2], z.writer.REGIONS, strict=True)
             if lo < hi]
    evidence = dict(settings=settings, functions=len(blocks), fresh_cfg_matches_native=same, **details,
                    predicted_and_observed_attempts=native, optional_store_rewrites=decisions['ntstore']['rewritten_stores'] if early else None,
                    pass_names=[s['name'] for s in actual['passes']], writer=result['writer'],
                    linked_sha256=result['linked_sha256'], hardware=cpu, emulated_decompressions=guest['cases']['inflate'])
    return evidence, built[-1], spans


def audit(dll, library):
    vendor, module, raw, section, decoded = z.program_inputs(dll, library)
    module.parse_data_directories(directories=[0])
    exports = {e.name.decode(): e.address for e in module.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    wire = z.verified_workload_profile(raw)
    results, images = [], []
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        encoder = build_encoder(folder)
        target = target_registers(vendor, llvm_lift_tables(encoder), register_aliases(encoder))
        placements = {base: z.replay(vendor, module, section, wire, decoded, base, filename=z.MODULE) for base in z.BASES}
        for settings in (LATE, LATE | dict(DoNtStoreOptimizer=1), ALL_OPTIMIZATIONS):
            pair = []
            for base, prior in placements.items():
                pair.append(compare(folder, vendor, module, raw, section, decoded, wire, base, encoder, target, prior,
                                    settings, exports))
                gc.collect()
            assert pair[0] == pair[1]
            evidence, linked, spans = pair[0]
            results.append(evidence)
            images.append(linked)
    assert images[0] == images[1] and len(images[0]) == len(images[2])
    changed = [i for i, (a, b) in enumerate(zip(images[0], images[2], strict=True)) if a != b]
    regions = Counter(next(name for lo, hi, name in spans if lo <= i < hi) for i in changed)
    assert set(regions) == {'hot_unwind', 'cold_unwind'}
    assert results[0]['writer'] == results[1]['writer'] == results[2]['writer']
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, profile_sha256=z.sha(wire),
                load_addresses=z.BASES, results=results, changed_linked_byte_offsets=changed, changed_bytes_by_region=dict(regions),
                scope='Measured Windows zlib profile with modeled Windows services in the Intel compiler. '
                      'The final linked zlib checksum routines execute on x86-64 hardware. Inflate runs in emulation.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path, required=True)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.module), indent=2, allow_nan=False) + '\n')
