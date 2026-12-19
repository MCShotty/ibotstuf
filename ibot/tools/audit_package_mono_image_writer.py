"""Follow the original whole-module writer and compare its private image fixups with the reconstruction."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data_emission import FIXUP_SIZE, FIXUP_VTABLE
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import ENTRY as APPLY_RELOCATIONS
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_x86_native_decode import RETURN, STACK
from .audit_package_mono_compiler_intake import (
    DISPATCH_START, binary_functions, instruction_shape, measure, replay_compiler,
)
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import DISPATCH_RETURN, ModuleCompiler, layout_fields
from .intel_compiler_startup import CRT_BEGIN, CRT_END
from .mono_writer_tables import bound_table_symbols, compare_table_output


HANDLER_CACHE, CACHE_CTOR, CACHE_DTOR = 0x22542a0, 0x9cec0, 0x9cf30
WRITER_RETURN = 0x18ac82
REGIONS = ('hot_code', 'cold_code', 'auxiliary_0x48', 'table_data', 'hot_unwind', 'cold_unwind')
U64_MASK = (1 << 64) - 1


def writer_instructions(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {
        'construct_translation_image_metadata': (0xa3e86, 0xa3e97),
        'initialize_exception_handler_cache': (CACHE_CTOR, 0x9cf0f),
        'call_writer_after_passes': (DISPATCH_RETURN, WRITER_RETURN),
        'apply_private_relocations': (0xc3936, 0xc394c),
    })
    assert code[0xa3e91].op_str == '0xd98d0' and code[0x18ac7d].op_str == '0x14f410'
    assert rip_target(code[0x9ced5], 0) == rip_target(code[0x9cef7], 0) == HANDLER_CACHE
    assert rip_target(code[0x9cefe], 1) == CACHE_DTOR
    assert code[0xc3947].op_str == hex(APPLY_RELOCATIONS)
    return ranges


def initialize_handler_cache(p, image):
    entries = [va-p.base for va, in struct.iter_unpack('<Q', image.get_data(CRT_BEGIN, CRT_END-CRT_BEGIN)) if va]
    assert entries[1347] == CACHE_CTOR and p.get(p.base + HANDLER_CACHE, '2Q') == (0, 0)
    before = len(p.exit_callbacks)
    registers = p.vm.context_save()
    p.call(CACHE_CTOR)
    p.vm.context_restore(registers)
    head, count = p.get(p.base + HANDLER_CACHE, '2Q')
    assert count == 0 and p.get(head, '3QH') == (head, head, head, 0x101)
    assert p.exit_callbacks[before:] == [CACHE_DTOR]


def vector_bounds(p, location, width):
    first, last, capacity = p.get(location, '3Q')
    assert first <= last <= capacity and (last-first) % width == 0
    return first, last


def function_records(p, meta, image_size, ranks, *, code_start=0):
    first, last = vector_bounds(p, meta + 0x60, RECORD_SIZE)
    ordered = sorted(ranks, key=ranks.get)
    assert sorted(ranks.values()) == list(range(len(ordered))) and (last-first)//RECORD_SIZE == len(ordered)
    records, spans = [], []
    totals, counts, tags = Counter(), Counter(), Counter()
    for rva, ptr in zip(ordered, range(first, last, RECORD_SIZE), strict=True):
        assert p.get(ptr, 'QI') == (p.base + VTABLE, rva)
        eligible, tag, *boundaries = p.get(ptr + 0x30, 'B3x13I')
        tags[tag] += 1
        counts['thunk_eligible'] += bool(eligible)
        for name, lo, hi in zip(REGIONS, boundaries[::2], boundaries[1::2], strict=True):
            assert 0 <= lo <= hi <= image_size
            if lo < hi:
                spans.append((lo, hi, name))
                counts[name] += 1
                totals[name] += hi - lo
        records.append([rva, eligible, tag, *boundaries])
    body, body_end = vector_bounds(p, meta + 0x20, 1)
    assert body_end - body == image_size
    cursor = code_start
    for lo, hi, name in sorted(spans):
        if lo != cursor:
            assert name in ('hot_unwind', 'cold_unwind') and lo == ((cursor + 3) & ~3)
            assert bytes(p.vm.mem_read(body + cursor, lo - cursor)) == bytes(lo - cursor)
            totals['unwind_alignment_padding'] += lo - cursor
        cursor = hi
    assert cursor == image_size
    # Both original metadata indexes store the physical rank in source-function order.
    expected = [ranks[rva] for rva in sorted(ranks)]
    for offset in (0x78, 0x90):
        lo, hi = vector_bounds(p, meta + offset, 8)
        assert (hi-lo)//8 == len(expected) and list(p.get(lo, f'{len(expected)}Q')) == expected
    packed = b''.join(struct.pack('<15I', *row) for row in records)
    return dict(functions=len(records), region_counts=dict(counts), region_bytes=dict(totals),
                exception_tags=sorted(tags.items()), sha256=hashlib.sha256(packed).hexdigest(), rows=records)


def relocation_rows(p, meta, offset):
    lo, hi = vector_bounds(p, meta + offset, FIXUP_SIZE)
    data = p.vm.mem_read(lo, hi-lo) if hi > lo else b''
    rows = []
    for vtable, *fields in struct.iter_unpack('<Q6IQ', data):
        assert vtable == p.base + FIXUP_VTABLE
        rows.append(tuple(fields))
    packed = b''.join(struct.pack('<6IQ', *r) for r in rows)
    return rows, dict(count=len(rows), kinds=sorted(Counter(r[0] for r in rows).items()),
                      sha256=hashlib.sha256(packed).hexdigest())


def relocate(p, meta, raw, layout, external):
    portable = bytearray(raw)
    assert apply_runtime_relocations(portable, layout, external, p.loaded, p.output)
    stack = STACK + 0x10008
    p.put(stack, 'Q', RETURN)
    for register, value in ((x.UC_X86_REG_RSP, stack), (x.UC_X86_REG_RCX, meta),
                            (x.UC_X86_REG_RDX, p.output), (x.UC_X86_REG_R8, p.loaded)):
        p.vm.reg_write(register, value)
    p.vm.emu_start(p.base + APPLY_RELOCATIONS, RETURN)
    assert p.vm.reg_read(x.UC_X86_REG_RIP) == RETURN and p.vm.reg_read(x.UC_X86_REG_RAX) & 0xff == 1
    lo, hi = vector_bounds(p, meta + 0x20, 1)
    original = bytes(p.vm.mem_read(lo, hi-lo))
    assert original == portable
    return original


def placed(image, module, raw, section, profile, decoded, previous, loaded):
    p = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(p, image)
    before = replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    p.run(DISPATCH_START, DISPATCH_RETURN)
    context, = p.get(FRAME + 0x820, 'Q')
    functions = binary_functions(p, context)
    fields, ranks = layout_fields(p, functions)
    end = instruction_shape(p, functions)
    meta = p.output_metadata
    assert p.get(FRAME + 0x620, 'Q') == (meta,) and p.get(FRAME + 0x690, 'Q') == (loaded,)
    assert p.get(meta + 0x58, 'Q') == (0,)
    size = (section.Misc_VirtualSize + 4095) & -4096
    p.vm.mem_map(p.output, size, UC_PROT_READ | UC_PROT_WRITE)
    p.run(DISPATCH_RETURN, WRITER_RETURN)
    addr, limit = vector_bounds(p, meta + 0x20, 1)
    assert 0 < limit-addr <= size
    body = bytes(p.vm.mem_read(addr, limit-addr))
    records = function_records(p, meta, len(body), ranks)
    bindings = bound_table_symbols(p, functions)
    layout, layout_summary = relocation_rows(p, meta, 0xf0)
    external, external_summary = relocation_rows(p, meta, 0xd8)
    _, additional = relocation_rows(p, meta, 0xc0)
    linked = relocate(p, meta, body, layout, external)
    tables = compare_table_output(module, previous['compiler'], bindings, records['rows'], body, linked,
                                  layout, external, p.output-loaded)
    absolute = [(r[5], r[3]) for r in external if r[0] == 0]
    result = dict(dispatch_input=before['compiler']['dispatch_input'], dispatch_output=end,
                  layout_fields=fields, function_records=records, output_rva=p.output-loaded,
                  original_image_bytes=len(body), original_image_sha256=hashlib.sha256(body).hexdigest(),
                  layout_relocations=layout_summary, external_relocations=external_summary,
                  additional_relocations=additional, absolute_source_pointers=absolute, switch_tables=tables)
    return result, body, linked


def compare(dll, image, prior, runs):
    (first, low_body, low_linked), (second, high_body, high_linked) = runs
    assert first == second and low_body == high_body
    passes = json.loads((EVIDENCE / 'package-mono-optimization-passes.json').read_bytes())['result']
    assert first['dispatch_input'] == passes['initial'] and first['dispatch_output'] == passes['passes'][-1]['after']
    layout_hash = 'rank_fragment_alignment_sha256'
    assert first['layout_fields'][layout_hash] == passes['passes'][-1]['layout_fields'][layout_hash]
    assert [r[0] for r in first['function_records']['rows']] == passes['final_rank_order']
    rebased = bytearray(low_linked)
    pointers = sorted(first['absolute_source_pointers'])
    assert all(right[0] >= left[0] + 8 for left, right in zip(pointers, pointers[1:]))
    for position, target in pointers:
        assert struct.unpack_from('<Q', rebased, position) == ((BASES[0] + target) & U64_MASK,)
        struct.pack_into('<Q', rebased, position, (BASES[1] + target) & U64_MASK)
    assert high_linked == rebased
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES,
                instructions=writer_instructions(dll, image), result=first,
                linked_images=[dict(load_address=base, sha256=hashlib.sha256(linked).hexdigest(),
                                    bytes_changed_by_relocations=sum(a != b for a, b in zip(body, linked, strict=True)))
                               for base, body, linked in zip(BASES, (low_body, high_body), (low_linked, high_linked), strict=True)],
                rebase=dict(absolute_fields=len(pointers), distinct_source_rvas=len({rva for _, rva in pointers}),
                            changed_bytes=sum(a != b for a, b in zip(low_linked, high_linked, strict=True))),
                scope=['The original compiler writes a private output buffer from its selected Mono functions. '
                       'Every recorded function span and both rank indexes are checked against the physical layout.',
                       'The original relocation routine and the independent portable implementation consume the same emitted rows. '
                       'Their complete output buffers are compared at each load address.',
                       'The portable table writer receives the original source RVAs and independently read final case symbols. '
                       'Every table start, case relocation and linked table byte is compared with the original writer.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    image, prior, runs = measure(args.dll, module, args.tables, args.members, placed)
    args.out.write_text(json.dumps(compare(args.dll, image, prior, runs), indent=2)+'\n')


if __name__ == '__main__':
    main()
