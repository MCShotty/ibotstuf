"""Compare late packed-store widening from measured PE loops through hardware memory readback."""

import argparse
from collections import Counter
import gc
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86 import X86_OP_MEM
import pefile
from unicorn import x86_const as x

from ibot.reference.late_vector_screen import REVECTOR
from ibot.reference.late_vector_widening import widen_instruction
from . import audit_intel_zlib_compilation as z
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import collect_profile
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_revector_admission import DUMP_BLOCK, PRUNE_REGISTER_COPIES, WIDEN_VECTOR_BLOCK
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_intel_vector_pairs import RE_PAIR
from .audit_intel_vector_recipes import RecipeProbe
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_late_vectors import Compiler, LateLoops
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import late_widening_target, verify_native_prediction
from .llvm19_mc import build_encoder, instruction_flags, memory_operand_indices
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build


MODULE = 'vector-stores.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'late_vector_stores.S'


def check_widening_recipes(vendor, tool):
    probe = RecipeProbe(vendor)
    target = late_widening_target(tool, probe.opcodes, instruction_flags(tool), memory_operand_indices(tool))
    forms = {'VADDPSrm': ('XMM0', 'XMM1'), 'VADDPSYrm': ('YMM0', 'YMM1'), 'VPADDDYrm': ('YMM0', 'YMM1'),
             'VMOVUPSYrm': ('YMM0',), 'VMOVUPSmr': ('XMM2',), 'VMOVUPSYmr': ('YMM2',)}
    totals, digest = Counter(), sha256()
    for (op, registers), scale, displacement, stride in product(
            forms.items(), (1, 2, 4, 8), (-72, 0, 15), (0, 4, 8, 16, 32, 64, -32, (1 << 32) + 32)):
        memory = probe.memory(scale, displacement)
        regs = tuple(probe.register(reg) for reg in registers)
        operands = (*memory, *regs) if target.memory[op] == 0 else (*regs, *memory)
        row = Row(op, 0x4300, operands, 0x40)
        decoded = widen_instruction(row, {memory[0][1]: stride}, target)
        observed, _ = probe.rewrite_one(row, False, stride)
        assert observed == decoded, (op, scale, displacement, stride, decoded, observed)
        totals[len(decoded)] += 1
        digest.update(json.dumps(observed, separators=(',', ':')).encode())
    return dict(cases=sum(totals.values()), output_instruction_counts=dict(totals), sha256=digest.hexdigest())


def buffer_values(store_bits, step):
    words = [0] * 32
    for trip in range(12):
        start = (trip % 3) * step // 4
        width = store_bits // 32
        assert start + width <= len(words)
        words[start:start+width] = [trip + 1] * width
    return words


def cpu_readback(folder, mapped, entry, base, add_bits, store_bits, step):
    values = buffer_values(store_bits, step)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cache, shapes, readback = {}, {}, [[], []]
    digest = sha256()
    observations = trace_integer_calls(folder, mapped, [(entry, n) for n in range(64)], fixture_base=base)
    for n, (answer, path) in enumerate(observations):
        for pc in set(path) - cache.keys():
            ins = next(decoder.disasm(mapped[pc:pc+15], pc))
            operands = ins.operands
            if ins.mnemonic == 'vaddps':
                name = f'packed_add_{operands[0].size * 8}'
            elif ins.mnemonic == 'vmovups' and operands[0].type == X86_OP_MEM and operands[0].mem.index:
                name = f'indexed_store_{operands[0].size * 8}'
            else:
                name = ins.mnemonic
            cache[pc] = name
        operations = Counter(cache[pc] for pc in path)
        odd = n & 1
        counts = {key: count for key, count in operations.items()
                  if key.startswith(('indexed_store_', 'packed_add_', 'vinsert')) or key == 'vaddss'}
        assert shapes.setdefault('packed' if odd else 'scalar', counts) == counts
        if odd:
            assert operations[f'packed_add_{add_bits}'] == operations[f'indexed_store_{store_bits}'] == 12
        else:
            assert operations['vaddss'] == 12 and not any(k.startswith('indexed_store_') for k in counts)
        value, = struct.unpack('<f', struct.pack('<I', answer ^ 53))
        assert value == (values[n >> 1] if odd else 0), (n, value, values)
        readback[odd].append(int(value))
        digest.update(struct.pack(f'<III{len(path)}I', n, answer, len(path), *path))
    return dict(calls=len(observations), dynamic_operations=shapes, packed_readback=readback[1],
                scalar_readback=readback[0], paths_sha256=digest.hexdigest())


def compile_and_compare(vendor, bundle, tool, raw_profile, base, enabled, expected):
    module, raw, section, exports = bundle
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
    decoded = z.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    source = build(module, section, decoded, raw_profile, tool, base)
    settings = {'DoReVectorizer': 1} if enabled else {}
    machine = Compiler(vendor, module, raw, base, settings, filename=MODULE)
    z.writer.initialize_handler_cache(machine, vendor)
    discovery = z.replay(vendor, module, section, raw_profile, decoded, base, filename=MODULE)
    z.writer.replay_compiler(machine, vendor, module, section, raw_profile, decoded, discovery, base)
    compare_entry(source, InlineGraph(machine, vendor), module, base)
    predicted = predict(source, tool, late_vector_passes=(REVECTOR,) if enabled else ())
    blocks, forms, order, _, decisions = predicted
    output = machine.output - base
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
    ctx, = machine.get(FRAME + 0x820, 'Q')
    loops = LateLoops(machine, ctx)
    events = Counter()
    sites = {RE_PAIR: 'pair', WIDEN_VECTOR_BLOCK: 'widen', PRUNE_REGISTER_COPIES: 'finished_block',
             DUMP_BLOCK: 'diagnostic_block'}
    functions = binary_functions(machine, ctx)

    def observe(vm, pc, size, site):
        events[sites[site]] += 1
        if site == DUMP_BLOCK:
            # Capture the diagnostic block identity and return to the original loop worker.
            rsp = vm.reg_read(x.UC_X86_REG_RSP)
            caller, = machine.get(rsp, 'Q')
            assert caller == machine.base + 0x39536e
            owner, = machine.get(vm.reg_read(x.UC_X86_REG_RCX) + 0x68, 'Q')
            assert owner == functions[exports['kernel']]
            vm.reg_write(x.UC_X86_REG_RAX, 0)
            vm.reg_write(x.UC_X86_REG_RSP, rsp + 8)
            vm.reg_write(x.UC_X86_REG_RIP, caller)

    machine.watch(sites, observe)
    actual = run_passes(machine, vendor, ctx, instruction_shape(machine, functions), settings=settings)
    if enabled:
        native, _ = loops.summary()
        assert decisions['late_vector_checks'][REVECTOR] == [[*row, n] for row, n in sorted(native[REVECTOR].items())]
        phase, = (row for row in actual['passes'] if row['name'] == REVECTOR)
        assert phase['changed_function_rvas'] == ([exports['kernel']] if expected in ('complete', 'prefix') else [])
    pairs = decisions.get('late_vector_pairs', {}).get(REVECTOR, [])
    assert len(pairs) == events['pair'] == events['widen'] == int(expected != 'unchanged')
    assert events['finished_block'] == int(expected == 'complete')
    assert events['diagnostic_block'] == int(expected in ('prefix', 'rejected_first'))
    if pairs:
        assert pairs[0]['widening']['completed'] == (expected == 'complete')
    exact = verify_native_prediction(machine, vendor, module, section, predicted, built, ranges,
                                     settings=settings, observed_passes=actual)
    report = dict(original_events=dict(events), predicted_pairs=pairs, pass_names=[p['name'] for p in actual['passes']],
                  linked_bytes=len(built[-1]), linked_sha256=exact['linked_sha256'], symbolic_inputs_sha256=exact['symbolic_inputs_sha256'])
    linked = mapped.ljust(output, b'\0') + built[-1]
    return report, (mapped, exports['driver']), (linked, output + ranges[exports['driver']][0][0])


def compare(folder, vendor, bundle, tool, raw_profile, base, bits, enabled, expected):
    report, source_image, linked_image = compile_and_compare(vendor, bundle, tool, raw_profile, base, enabled, expected)
    original = cpu_readback(folder, *source_image, base, bits, bits, 16)
    add_bits = bits if expected == 'unchanged' else bits * 2
    store_bits, step = (bits * 2, 32) if expected == 'complete' else (bits, 16)
    linked = cpu_readback(folder, *linked_image, base, add_bits, store_bits, step)
    pairs = report['predicted_pairs']
    assert sum(v for k, v in linked['dynamic_operations']['packed'].items() if k.startswith('vinsert')) == (
        pairs[0]['widening']['upper_lane_instructions'] if pairs else 0)
    return dict(report, source_cpu=original, linked_cpu=linked)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    scenarios = (
        ('disabled', 256, False, 3000, 3000, False, 'unchanged'),
        ('wide', 256, False, 3000, 3000, True, 'complete'),
        ('narrow', 128, False, 3000, 3000, True, 'complete'),
        ('one_scalar_call', 256, False, 3000, 2999, True, 'complete'),
        ('below_threshold', 256, False, 2499, 2499, True, 'unchanged'),
        ('equal_at_threshold', 256, False, 5000, 2500, True, 'complete'),
        ('scalar_hotter', 256, False, 5001, 2500, True, 'unchanged'),
        ('no_recognized_stride', 256, True, 3000, 3000, True, 'prefix'),
    )
    modules, profiles, results = {}, {}, {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        recipes = check_widening_recipes(vendor, tool)
        for name, bits, lea, total, vector_calls, enabled, expected in scenarios:
            if (bits, lea) not in modules:
                modules[bits, lea] = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0],
                                                          flags=(f'-DSOURCE_BITS={bits}', f'-DSTRIDE_VIA_LEA={int(lea)}'))
            bundle = modules[bits, lea]
            _, raw, _, exports = bundle
            key = bits, lea, total, vector_calls
            if key not in profiles:
                profiles[key] = collect_profile(folder, raw, exports['driver'], total, vector_calls,
                                                lambda n: (0x41200000 if n & 1 else 0) ^ 53, module_name=MODULE)
            wire, measured = profiles[key]
            rows = []
            for base in BASES:
                rows.append(compare(folder, vendor, bundle, tool, wire, base, bits, enabled, expected))
                gc.collect()
            assert rows[0] == rows[1]
            results[name] = dict(input_bits=bits, stride_via_lea=lea, enabled=enabled, outcome=expected,
                                 module_sha256=z.sha(raw), measured=measured, **rows[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, placements=BASES, memory_recipes=recipes, scenarios=results,
                scope='The Intel compiler ran with modeled Windows services. The PE functions and emitted instructions ran on x86-64 hardware. '
                      'The failure case records the block dump request and omits its text formatting.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
