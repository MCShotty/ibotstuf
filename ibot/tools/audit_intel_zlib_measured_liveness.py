"""Compare primary register summaries and refined liveness on the all-measured Windows zlib profile."""

import argparse
from dataclasses import replace
from functools import cache
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from unicorn import x86_const as x

from ibot.reference.decoded_liveness import decoded_live_registers, primary_register_summaries
from ibot.reference.indirect_call_module import PromotionTags, promote_module_calls
from ibot.reference.inline_module import TAIL_CALL_TAGS, is_tail_call
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.x86_shortening import prime_operand_count
from . import audit_intel_zlib_compilation as z
from .audit_intel_icp_live_transfer import ABI_OPTION, REGISTER_COUNT, WORD_COUNT
from .audit_intel_liveness_refinement import REFINE
from .audit_intel_profiled_region_conversion import AFTER_REFINE
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .audit_intel_zlib_all_measured_branches import measured_profile
from .audit_intel_zlib_inlining import encoder_key
from .audit_intel_zlib_instruction_regions import pass_range
from .audit_package_mono_compiler_intake import DISPATCH_START, binary_functions, block_vector
from .audit_package_mono_optimization_passes import FRAME
from .decoded_dispatch_pipeline import predict_through_inlining
from .llvm19_mc import build_encoder, instruction_flags, register_aliases, register_subregisters
from .mono_decoded_order_inputs import annotation_ids
from .pe_profile_dispatch import bound_promotions
from .pe_profile_intake import CALL_PROFILE, SOURCE_TAGS, build


MASK_BYTES = (REGISTER_COUNT + 7) // 8
ANNOTATION_PAYLOAD = (1 << 56) - 1


def portable_entry(module, section, independent, wire, tool, loaded):
    source = build(module, section, independent, wire, tool, loaded)

    def promote(functions, _headers, tags):
        eligible = {r: replace(fn, eligible=fn.has_optimizable_cfg) for r, fn in functions.items()}
        first_tag = max(tags.values()) + 1
        assigned = PromotionTags(CALL_PROFILE, *range(first_tag, first_tag + 4))
        tags['NeedOriginalAddress'] = assigned.original_address
        promoted = promote_module_calls(eligible, source.profiles, assigned, index_jumps=bound_promotions(eligible, source))
        return promoted.functions, len(promoted.generated)

    inlining, _, promoted = predict_through_inlining(
        source.functions, source.headers, source.symbols, dict(SOURCE_TAGS), source.profile_entries, tool, promote=promote)
    counts = dict(functions=len(inlining.functions), promoted_sites=promoted, inlined_calls=len(inlining.clones))
    return inlining.functions, source.symbols, counts


def register_bits(machine, address, position):
    ptr, words, capacity = machine.get(address, 'Q2I')
    assert words == WORD_COUNT <= capacity, (position, words, capacity)
    assert machine.get(address + 0x40, 'I') == (REGISTER_COUNT,), position
    bits = int.from_bytes(machine.vm.mem_read(ptr, words * 8), 'little')
    assert bits >> REGISTER_COUNT == 0, (position, 'set bits beyond the register table')
    return bits


def register_difference(bits, expected, names):
    actual = {r for r in range(REGISTER_COUNT) if bits >> r & 1}
    native_only = [(r, names[r]) for r in sorted(actual - expected)]
    portable_only = [(r, names[r]) for r in sorted(expected - actual)]
    return f'native only {native_only}, portable only {portable_only}'


def compare_primary(machine, analysis, context, functions, primary, names):
    owners = {pointer: rva for rva, pointer in functions.items()}
    seen_context, first_function = machine.get(analysis + 0x10, '2Q')
    assert seen_context == context
    reg_analysis, = machine.get(analysis + 0x80, 'Q')
    sentinel, count = machine.get(reg_analysis + 8, '2Q')
    root, = machine.get(sentinel + 8, 'Q')
    entries, pending = {}, [root]
    while pending:
        node = pending.pop()
        if node == sentinel:
            continue
        left, _, right, function = machine.get(node, '3Q8xQ')
        owner = owners[function]
        assert owner not in entries, hex(owner)
        entries[owner] = node + 0x28
        pending.extend((left, right))
    assert len(entries) == count and entries.keys() == primary.keys(), (
        count, entries.keys() - primary.keys(), primary.keys() - entries.keys())
    digest = hashlib.sha256()
    all_register_masks = 0
    for owner in sorted(entries):
        position = f'function {owner:#x} primary register summary'
        bits = register_bits(machine, entries[owner], position)
        expected = primary[owner]
        assert bits == sum(1 << register for register in expected), (
            f'{position} ({register_difference(bits, expected, names)})')
        digest.update(struct.pack('<I', owner))
        digest.update(bits.to_bytes(MASK_BYTES, 'little'))
        all_register_masks += bits.bit_count() == REGISTER_COUNT
    return dict(first_liveness_function_rva=owners[first_function], masks=count,
                all_register_masks=all_register_masks, sha256=digest.hexdigest())


def compare_analysis(machine, owner, function, fn, block_masks, opcode_name, tag, masks, names):
    owned = block_vector(machine, function + 0x3e0)
    loc = f'function {owner:#x}'

    def match(position, field, native, portable):
        assert native == portable, f'{position} {field} differs (native {native!r}, portable {portable!r})'

    match(loc, 'block count', len(owned), len(fn.blocks))
    match(loc, 'analyzed block pointers', set(block_masks), set(owned))
    native_indices = {b: i for i, b in enumerate(owned)}
    portable_indices = {b.label: i for i, b in enumerate(fn.blocks)}
    layout = block_vector(machine, function + 0x410)
    match(loc, 'layout', tuple(native_indices[b] for b in layout), tuple(portable_indices[b] for b in fn.layout))
    before_hash, out_hash = hashlib.sha256(), hashlib.sha256()
    differences, first_difference = 0, None

    def compare_mask(position, address, expected, digest):
        nonlocal differences, first_difference
        bits = register_bits(machine, address, position)
        digest.update(bits.to_bytes(MASK_BYTES, 'little'))
        if bits != sum(1 << register for register in expected):
            differences += 1
            if first_difference is None:
                first_difference = f'{position} ({register_difference(bits, expected, names)})'

    instructions, edges = 0, 0
    for ordinal, (pointer, block) in enumerate(zip(owned, fn.blocks, strict=True)):
        position = f'{loc} block {ordinal}'
        targets = block_vector(machine, pointer + 0x28)
        data, count, capacity = machine.get(pointer + 0x38, 'Q2I')
        assert count == len(targets) <= capacity, (position, count, len(targets), capacity)
        weights = struct.iter_unpack('<2Q', machine.vm.mem_read(data, 16 * count) if count else b'')
        match(position, 'successors and profile weights',
              tuple((native_indices[b], *w) for b, w in zip(targets, weights, strict=True)),
              tuple((portable_indices[e.target], e.samples, e.misses) for e in block.successors))
        edges += count
        lo, hi = machine.get(pointer, '2Q')
        match(position, 'instruction vector size', hi - lo, 32 * len(block.code))
        native = machine.vm.mem_read(lo, hi - lo) if hi > lo else b''
        compare_mask(f'{position} live-out', block_masks[pointer], masks.live_out[block.label], out_hash)
        for i, (row, fields) in enumerate(zip(block.code, struct.iter_unpack('<IIQQII', native), strict=True)):
            instruction = f'{position} instruction {i} ({row.opcode} at {row.location:#x})'
            opcode, flags, _, ptr, count, capacity = fields
            assert count <= capacity, instruction
            operands = machine.vm.mem_read(ptr, 16 * count) if count else b''
            operands = tuple(struct.iter_unpack('<B7xq', operands))
            prime_end = prime_operand_count(operands)
            prime = tuple((k, 0 if k == 5 else v) for k, v in operands[:prime_end])
            match(instruction, 'instruction form', (opcode_name(opcode), flags, prime), encoder_key(row))
            annotations = [(v >> 56 & 255, v & ANNOTATION_PAYLOAD) for k, v in operands[prime_end+1:] if k == 2]
            match(instruction, 'tail-call annotation', any(k in TAIL_CALL_TAGS for k, _ in annotations), is_tail_call(row))
            states = [v for k, v in annotations if k == tag]
            match(instruction, 'liveness annotation count', len(states), 1)
            compare_mask(f'{instruction} live-in', states[0] + 8, masks.before[block.label][i], before_hash)
            instructions += 1
    result = dict(function_rva=owner, edges_compared=edges, block_live_out_masks=len(owned),
                  instruction_live_in_masks=instructions,
                  block_live_out_sha256=out_hash.hexdigest(), instruction_live_in_sha256=before_hash.hexdigest())
    return result, differences, first_difference


def compare_run(inputs, wire, loaded, tool, tables, names):
    image, module, raw, section, independent = inputs
    portable, symbols, entry = portable_entry(module, section, independent, wire, tool, loaded)
    descriptors, aliases, subregisters, flags = tables
    primary = primary_register_summaries(portable, symbols, descriptors, aliases, flags)
    summaries = {symbol: primary.get(target.function, frozenset()) for symbol, target in symbols.items()}
    machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, independent, loaded)
    machine.reuse_heap_blocks = True
    start, end = pass_range()
    machine.run(DISPATCH_START, start)
    assert machine.get(machine.base + ABI_OPTION, 'B') == (0,)
    context, = machine.get(FRAME + 0x820, 'Q')
    functions = binary_functions(machine, context)
    assert functions.keys() == portable.keys(), (functions.keys() - portable.keys(), portable.keys() - functions.keys())
    owners = {b: r for r, f in functions.items() for b in block_vector(machine, f + 0x3e0)}
    offsets = tuple(v for v, in struct.iter_unpack('<I', image.get_data(OPCODE_INDEX, 4 * OPCODE_COUNT)))

    @cache
    def opcode_name(opcode):
        return image.get_string_at_rva(OPCODE_TEXT + offsets[opcode]).decode('ascii')

    analysis = primary_result = None
    compared, mismatches = [], []

    def observe(vm, pc, size, site):
        nonlocal analysis, primary_result
        if site == REFINE:
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            assert analysis is None and machine.get(sp, 'Q') == (machine.base + AFTER_REFINE,)
            analysis = vm.reg_read(x.UC_X86_REG_RCX)
            if primary_result is None:
                primary_result = compare_primary(machine, analysis, context, functions, primary, names)
            return
        assert analysis is not None
        sentinel, total = machine.get(analysis + 0x30, '2Q')
        node, = machine.get(sentinel, 'Q')
        assert node != sentinel
        owner = owners[machine.get(node + 0x10, 'Q')[0]]
        block_masks = {}
        for _ in range(total):
            assert node != sentinel
            following, _, pointer = machine.get(node, '3Q')
            assert owners[pointer] == owner and pointer not in block_masks, (hex(owner), hex(pointer))
            block_masks[pointer] = node + 0x18
            node = following
        assert node == sentinel, hex(owner)
        tag = annotation_ids(machine, context)['LivenessAnalysis']
        fn = portable[owner]
        masks = decoded_live_registers(fn, descriptors, aliases, subregisters, call_summaries=summaries,
                                       opcode_flags=flags)
        result, count, first = compare_analysis(machine, owner, functions[owner], fn,
                                                block_masks, opcode_name, tag, masks, names)
        compared.append(result)
        if count:
            mismatches.append(f'{count} masks differ, first difference at {first}')
        analysis = None

    machine.watch((REFINE, AFTER_REFINE), observe)
    machine.run(start, end)
    assert primary_result is not None and compared and analysis is None
    assert not mismatches, f'Compiler load {loaded:#x}\n' + '\n'.join(mismatches)
    return dict(portable_entry=entry, primary_register_summaries=primary_result, analyses=compared,
                analyzed_functions=len({row['function_rva'] for row in compared}), refinements=len(compared),
                edges_compared=sum(row['edges_compared'] for row in compared),
                block_live_out_masks=sum(row['block_live_out_masks'] for row in compared),
                instruction_live_in_masks=sum(row['instruction_live_in_masks'] for row in compared))


def audit(dll, library, encoder=None):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    _, profile, wire = measured_profile(module, raw)
    names, native_aliases, native_subregisters = decode_aliases(image)
    with TemporaryDirectory() as directory:
        tool = encoder.resolve() if encoder is not None else build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        _, descriptors = llvm_lift_tables(tool)
        _, aliases = register_aliases(tool)
        subregisters = register_subregisters(tool)
        flags = instruction_flags(tool)
        assert len(names) == len(aliases) == len(subregisters) == REGISTER_COUNT
        assert all(aliases[r] == native_aliases[r] and subregisters[r] == native_subregisters[r]
                   for r in range(REGISTER_COUNT))
        runs = []
        for loaded in z.BASES:
            runs.append(compare_run(inputs, wire, loaded, tool, (descriptors, aliases, subregisters, flags), names))
            gc.collect()
    assert len(runs) == 2 and runs[0] == runs[1], 'The two source image loads gave different refinement results'
    start, end = pass_range()
    return dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256, llvm_version=version,
                load_addresses=z.BASES, pass_rva=start, pass_return_rva=end, refinement_rva=REFINE,
                refinement_return_rva=AFTER_REFINE, bits_per_mask=REGISTER_COUNT, bytes_per_mask=MASK_BYTES, profile={
                    key: profile[key] for key in ('sha256', 'measured_sha256', 'bytes', 'repetitions',
                                                  'observed_conditionals', 'controlled_taken_rows')}, result=runs[0],
                source='Portable functions come from the Windows PE and measured BTF0 through NOP removal, '
                       'CFG normalization, indirect promotion and inlining.',
                digest_order='Masks use little-endian register bits. Primary summaries are ordered by function RVA '
                             'and prefixed with each four-byte little-endian RVA. Liveness follows native owned block '
                             'order and instruction order.')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--encoder', type=Path, help='reuse a built LLVM 19.1.7 x86 MC bridge')
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    receipt = audit(args.dll, library, args.encoder)
    args.out.write_text(json.dumps(receipt, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
