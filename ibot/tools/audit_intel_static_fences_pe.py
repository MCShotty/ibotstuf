"""Follow StaticBT fence selection, static relocation and hardware execution on a profiled Windows PE."""

import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import random
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_serialize import replace_static_fences
from ibot.reference.inline_module import InlineOptions
from . import audit_intel_profiled_table_addressing as f
from . import audit_intel_serialize_pass as fence
from .audit_intel_inline_policy_pe import INLINE_SLOT
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction


MODULE = 'fence-profile.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'profiled_static_fences.S'
WEIGHTS = (28, 41, 35, 49, 55, 61, 72, 89)
CHECKS = (*range(24), *range(0x7ffffffc, 0x80000004), *range(0xfffffff8, 0x100000000))
WRITER = f.compiler.writer
MFENCE, SERIALIZE = bytes.fromhex('0faef0'), bytes.fromhex('0f01e8')


def answer(n, arm):
    return (3*n + 11*arm + 7) & 0xffffffff


def profile(raw, module, exports, counts):
    calls = [(i + 8*k, 0, answer(i + 8*k, i)) for i, n in enumerate(counts) for k in range(n)]
    return f.measure_profile(raw, module, exports, calls, filename=MODULE, trace_factory=f.InstructionPaths)[0]


class StaticCompiler(WRITER.ModuleCompiler):
    def __init__(self, vendor, module, raw, base, static, inline):
        super().__init__(vendor, module, raw, base, filename=MODULE)
        self.static, self.inline = static, inline

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        for slot, fmt, default, value in ((0x360, 'B', 0, self.static), (INLINE_SLOT, 'I', 1, self.inline)):
            setting, = self.get(options + slot, 'Q')
            assert self.get(setting + 0x30, fmt) == (default,)
            self.put(setting + 0x30, fmt, value)


def execute_entries(folder, raw, base, linked, output, ranges, exports, static):
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base).ljust(output, b'\0') + linked
    cases, inputs = [], []
    for name, original in sorted(exports.items()):
        translated = output + ranges[original][0][0]
        for n in CHECKS:
            expected = answer(n, n & 7 if name == 'driver' else int(name.removeprefix('worker')))
            for mode, entry in (('source', original), ('translated', translated)):
                cases.append((mode, name, expected))
                inputs.append((entry, n))
    paths, hits, sites = hashlib.sha256(), Counter(), set()
    for (mode, name, expected), (value, path) in zip(cases, trace_integer_calls(folder, mapped, inputs, fixture_base=base),
                                                      strict=True):
        assert value == expected
        fences = [pc for pc in path if mapped[pc:pc+3] in (MFENCE, SERIALIZE)]
        assert len(fences) == 2
        changed = [pc for pc in fences if mapped[pc:pc+3] == SERIALIZE]
        assert len(changed) <= 1 and (mode == 'translated' and static or not changed)
        if changed:
            sites.update(changed)
            hits[name] += 1
        paths.update(struct.pack(f'<II{len(path)}I', value, len(path), *path))
    assert len(sites) == (5 if static else 0)
    return dict(source_and_translated_pairs=len(cases)//2, serialize_execution_counts=dict(sorted(hits.items())),
                executed_serialize_offsets=sorted(pc-output for pc in sites), paths_sha256=paths.hexdigest())


def compile_image(folder, vendor, module, raw, section, decoded, exports, wire, encoder, base, static, inline):
    prior = f.compiler.replay(vendor, module, section, wire, decoded, base, filename=MODULE)
    p = StaticCompiler(vendor, module, raw, base, static, inline)
    WRITER.initialize_handler_cache(p, vendor)
    WRITER.replay_compiler(p, vendor, module, section, wire, decoded, prior, base)
    source = f.build(module, section, decoded, wire, encoder, base)
    f.compare_entry(source, f.InlineGraph(p, vendor), module, base)
    predicted = f.predict(source, encoder, static_bt=static, inline_options=InlineOptions() if inline else None)
    blocks, forms, order, _, decisions = predicted
    out = p.output - base
    built, ranges = f.rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, out,
                                         static_bt=static)
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    owners, counts, selected = {}, {}, []

    def selection(vm, pc, size, site):
        if site == fence.RUN:
            for rva, fn in functions.items():
                counts[rva], = p.get(fn + 0x1a8, 'Q')
                owners.update((b, rva) for b in block_vector(p, fn + 0x3e0))
        else:
            selected.append(owners[vm.reg_read(x.UC_X86_REG_R12)])

    p.watch((fence.RUN, fence.REPLACE), selection)
    mode = dict(StaticBT=int(static), DoInline=int(inline))
    observed = run_passes(p, vendor, context, instruction_shape(p, functions), settings=mode)
    assert selected == [r for r, _, _ in decisions.get('serialized_fences', ())]
    verified = verify_native_prediction(p, vendor, module, section, predicted, built, ranges, settings=mode,
                                        observed_passes=observed)
    lo, hi = WRITER.vector_bounds(p, p.output_metadata + 0x38, 4)
    address_words = p.get(lo, f'{(hi-lo)//4}I')
    if static:
        assert address_words
    for pos in address_words:
        before, = struct.unpack_from('<I', built[-2], pos)
        after, = struct.unpack_from('<I', built[-1], pos)
        assert after == before + (out if static else 0)
    return dict(input_counts={r: fn.count for r, fn in source.functions.items()}, counts_at_serialize=counts,
                selected=selected, pass_names=[s['name'] for s in observed['passes']],
                function_order=order, linked_bytes=len(built[-1]), linked_sha256=verified['linked_sha256'],
                writer=verified['writer'], exception_address_words=len(address_words),
                execution=execute_entries(folder, raw, base, built[-1], out, ranges, exports, static))


def tied_counts(vendor):
    probe = fence.SerializePassProbe(vendor)
    rng = random.Random(777)
    results = []
    for n in (8, 31, 32, 33, 48, 65, 91):
        for name, counts in (('all_equal', [9]*n), ('three_groups', [i%3 for i in range(1,n+1)]),
                             ('five_groups', [(17*i)%5 for i in range(1,n+1)]),
                             ('shuffled', [rng.randrange(7) for _ in range(n)])):
            native, model = [], {}
            for i, count in enumerate(counts, 1):
                rva = i*4096
                code = fence.rows('FF', rva)
                native.append((rva, count, (code,)))
                model[rva] = DecodedFunction(rva, (DecodedBlock(rva, code, count, ()),), (rva,), count)
            actual, replaced, visited = probe.run(tuple(reversed(native)), 0, 0)
            expected, selected = replace_static_fences(model)
            assert replaced == 5 and visited == tuple(r for r, _, _ in selected)
            assert all(actual[r] == (fn.blocks[0].code,) for r, fn in expected.items())
            stable = sorted(model, key=lambda r: model[r].count)[:5]
            results.append(dict(candidates=n, counts=name, selected=visited, matches_stable_sort=list(visited)==stable))
    return results


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    runs = []
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        module, raw, section, exports = f.compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=f.BASES[0])
        assert set(exports) == {'driver', *(f'worker{i}' for i in range(8))}
        decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                section.VirtualAddress)
        encoder = f.build_encoder(folder)
        for label, weights in (('forward', WEIGHTS), ('reverse', WEIGHTS[::-1])):
            wire = profile(raw, module, exports, weights)
            for inline in (False, True):
                for static in (False, True):
                    by_base = []
                    for base in f.BASES:
                        by_base.append(compile_image(folder, vendor, module, raw, section, decoded,
                                                     exports, wire, encoder, base, static, inline))
                        gc.collect()
                    assert by_base[0] == by_base[1]
                    runs.append(dict(profile=label, profile_sha256=f.compiler.sha(wire), inline=inline,
                                     static_bt=static, **by_base[0]))
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, module_sha256=f.compiler.sha(raw), bases=f.BASES, results=runs,
                sort_controls=tied_counts(vendor), scope='Original settings, PE compiler, dispatcher, writer and static '
                'or runtime relocation. The CPU executes the source and linked arithmetic at every exported entry. '
                'Windows services are modeled. The measured calls are single-threaded.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
