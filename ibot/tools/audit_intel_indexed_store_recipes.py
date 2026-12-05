"""Follow an indexed array store from PE admission to its x86 recipe and compare live-result controls."""

import argparse
from collections import Counter
from dataclasses import replace
from functools import partial
import gc
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM, X86_REG_RDI, X86_REG_RSI
import pefile
from unicorn import x86_const as x86

from ibot.reference.decoded_module import remove_decoded_nops
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_loop import plan_float_read
from ibot.reference.vector_registers import X86VectorRegisterAllocator
from ibot.reference.vector_special_recipes import special_packed_operation
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from . import audit_intel_vectorizer_read_pe as read_pe
from . import audit_intel_vectorizer_store_pe as store_pe
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_vector_special_arithmetic import AFTER, CALL, SPECIAL
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import OPCODE_TEXT
from .audit_package_mono_compiler_intake import DISPATCH_START
from .decoded_read_vectorizer import apply_read_vectorizer, relabel
from .llvm19_mc import build_encoder, register_aliases, register_parents
from .vector_read_profile import measure_source_profile
from .vector_store_paths import check_store_paths, trace_store_calls


SUBMIT, INSERT_BATCH = 0x843453, 0x8312BC
EMPTY = Instruction('PHI', 0, 0, ())
TRIPS = (0, 7, 8, 9, 15, 16, 17)


def instruction(machine, image, offsets, address):
    opcode, flags, location, data, count, capacity = machine.get(address, 'IIQQII')
    assert count <= capacity and count < 32
    name = image.get_string_at_rva(OPCODE_TEXT + offsets[opcode]).decode()
    args = tuple(struct.iter_unpack('<B7xq', machine.vm.mem_read(data, 16 * count))) if count else ()
    return Instruction(name, flags, location, args)


def inspect_recipe(image, module, raw, section, symbols, wire, decoded, base, source, tool, target, registers, emitter):
    owner = symbols['read_both']
    graph = {r: remove_decoded_nops(fn) for r, fn in source.functions.items()}
    _, decisions = apply_read_vectorizer(graph, dict(source.headers), source.symbols, source.opcodes, tool, target,
                                          selection_only=True)
    head = decisions[1]
    assert head['survives'] and len(head['store_membership']) == 1
    store_rva, name, member = head['store_membership'][0]
    assert (name, member) == ('VMOVSSmr', False)
    fn = graph[owner]
    ordinals = {b.label: i for i, b in enumerate(fn.blocks)}
    fn = relabel(fn, ordinals)
    block = fn.blocks[ordinals[head['header']]]
    store, = (row for row in block.code if row.opcode == name)
    # Only the instructions preceding the store are present in the working block at submission.
    read_block = replace(block, code=tuple(row for row in block.code if row is not store))
    reads = replace(fn, blocks=tuple(read_block if b is block else b for b in fn.blocks))
    preheader, = (b.label for b in fn.blocks if b is not block and any(e.target == block.label for e in b.successors))
    allocation = X86VectorRegisterAllocator()
    plan = plan_float_read(reads, preheader, block.label, registers, allocator=allocation)
    prefix = plan.function.blocks[-1].code[:-4]
    destination = allocation.allocate(2)

    machine, discovery, _ = read_pe.compiler.initialize_compiler(image, module, raw, section, wire, decoded, base,
                                                                filename=read_pe.MODULE)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    settings, = machine.get(machine.base + read_pe.OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + read_pe.SLOT, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,)
    machine.put(option + 0x30, 'I', 1)
    trace = store_pe.StoreDecisionTrace(machine, image, owner, stop_at_generic=False)
    read = partial(instruction, machine, image, trace.capture.offsets)
    seen, event = [], {}

    def observe(vm, pc, size, site):
        if not trace.store_active:
            return
        reg = vm.reg_read
        if site == CALL:
            assert reg(x86.UC_X86_REG_R12) - machine.base == SPECIAL
            assert reg(x86.UC_X86_REG_R8D) == source.opcodes[name]
            recipe = reg(x86.UC_X86_REG_R13)
            node, = machine.get(recipe + 0xa8, 'Q')
            original, = machine.get(node + 0x38, 'Q')
            original = read(original)
            assert original.opcode == name and original.operands[:prime_operand_count(original.operands)] == store.operands[:6]
            begin, end, limit = machine.get(reg(x86.UC_X86_REG_R9), '3Q')
            assert begin == end and end <= limit
            dest, width = machine.get(reg(x86.UC_X86_REG_RSP) + 0x20, '2Q')
            assert dest == destination and width == 256 and special_packed_operation(name, width, dest, ()) is None
            event.update(builder_rva=SPECIAL, requested_width=width, requested_destination=dest, resolved_arguments=[],
                         source_operands=original.operands[:6])
            seen.append(reg(x86.UC_X86_REG_RDX))
            assert read(seen[0]) == EMPTY
        elif site == AFTER:
            assert len(seen) == 1 and read(seen[0]) == EMPTY
        elif site == SUBMIT:
            assert read(reg(x86.UC_X86_REG_RDX)) == EMPTY
            working, = machine.get(reg(x86.UC_X86_REG_RCX), 'Q')
            begin, end = machine.get(working, '2Q')
            rows = tuple(read(addr) for addr in range(begin, end, 32))
            assert rows == (*prefix, Instruction('INT3', 0, 0, ()))
            event['working_block_before_insertion'] = rows
        else:
            begin, end, limit = machine.get(reg(x86.UC_X86_REG_R8), '3Q')
            assert end == begin + 32 and end <= limit and read(begin) == EMPTY
            assert source.opcodes[EMPTY.opcode] == 0
            emitter.set_instruction(source.opcodes[EMPTY.opcode], EMPTY.operands)
            encoded, fixup = emitter.encode()
            assert encoded == b'' and fixup is None
            event.update(submitted_batch=[read(begin)], isolated_encoded_bytes=encoded.hex(), isolated_fixups=[])
            vm.emu_stop()

    hooks = machine.watch((CALL, AFTER, SUBMIT, INSERT_BATCH), observe)
    machine.vm.emu_start(machine.base + DISPATCH_START, machine.base + read_pe.RETURN, count=6_000_000)
    trace.finish()
    for hook in hooks:
        machine.vm.hook_del(hook)
    assert machine.vm.reg_read(x86.UC_X86_REG_RIP) == machine.base + INSERT_BATCH
    assert trace.events == [('lower', block.label), ('accepted', 1)]
    assert trace.filters == [entry for d in decisions for entry in d['filters']]
    assert trace.selected == tuple(ordinals[d['header']] for d in decisions)
    assert trace.surviving == tuple(ordinals[d['header']] for d in decisions if d['survives'])
    assert [label for label, *_ in trace.decisions] == ['packed_membership', 'specialized_predicate',
                                                         'specialized_predicate', 'generic_builder_entry']
    assert all(row[-1] == 0 for row in trace.decisions[:3])
    return dict(source_store_rva=store_rva, selection=head, native_decisions=trace.decisions,
                graph_comparison=read_pe.compare_stage(graph, source.headers, trace.before, {}, bind_sources=True), **event)


def hardware(folder, image, entry, size, base, square, last, widened_sibling):
    options = dict(square=square, copy_last_to_first=last != 'unused', fixture_base=base)
    buffers = check_store_paths(folder, image, entry, size, **options)
    assert buffers['matching_cases'] == len(buffers['cases'])
    assert buffers['expected_memory_sha256'] == buffers['actual_memory_sha256']
    stores = buffers['store_slots']
    assert len(stores) == 1 + (last != 'unused') and all(words == 1 for _, words in stores)
    for case in buffers['cases']:
        count = case['words_checked']
        assert case['store_visits'] == [count] + ([int(bool(count))] if last != 'unused' else [])
        assert case['input_unchanged'] and case['outside_output_matches'] and case['numerical_tail_matches']

    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    rows = list(decoder.disasm(image[entry:entry+size], entry))
    assert sum(row.size for row in rows) == size
    load_sites = {'scalar': [], 'packed': [], 'exit_reload': []}
    for row in rows:
        if len(row.operands) != 2 or row.operands[1].type != X86_OP_MEM:
            continue
        mem = row.operands[1].mem
        if mem.base == X86_REG_RSI and mem.index and row.mnemonic in ('vmovss', 'vmovdqu'):
            load_sites['scalar' if row.mnemonic == 'vmovss' else 'packed'].append(row.address)
        if mem.base == X86_REG_RDI and mem.index and mem.disp == -4 and row.mnemonic == 'vmovss':
            load_sites['exit_reload'].append(row.address)
    assert tuple(map(len, load_sites.values())) == (2, int(widened_sibling), int(last == 'array'))
    calls = [(n, n, n, 0) for n in TRIPS]
    paths = trace_store_calls(folder, image, entry, calls, **options)
    by_count = []
    for n, path in zip(TRIPS, paths, strict=True):
        hits = Counter(path)
        vector, scalar = divmod(n, 8) if widened_sibling and n > 8 else (0, n)
        reads = {key: sum(hits[p] for p in sites) for key, sites in load_sites.items()}
        assert reads == dict(scalar=n + scalar, packed=vector, exit_reload=int(bool(n) and last == 'array'))
        writes = [hits[p] for p, _ in stores]
        assert writes == [n] + ([int(bool(n))] if last != 'unused' else [])
        by_count.append(dict(trips=n, store_visits=writes, **reads))
    return dict(buffer_cases=len(buffers['cases']), checked_output_words=sum(c['words_checked'] for c in buffers['cases']),
                whole_buffer_sha256=buffers['actual_memory_sha256'], stores=stores, load_sites=load_sites, by_count=by_count)


def audit(dll, cc):
    assert store_pe.sha(dll.read_bytes()) == store_pe.REFERENCE_SHA256
    read_pe.require_avx_host()
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    rows, spans = read_pe.observe_instruction_ranges(dll, vendor, {
        'packed_builder_and_submission': (CALL, SUBMIT + 5), 'copy_instruction_and_insert_batch': (0x83129e, INSERT_BATCH + 5),
        'first_special_opcode': (0x3a6e13, 0x3a6e2f), 'second_special_opcode': (0x3a6eea, 0x3a6f06)})
    for site, callee in ((CALL, 'r12'), (SUBMIT, '0x831270'), (0x8312a4, '0x2c5fc0'), (INSERT_BATCH, '0x830bc0')):
        assert (rows[site].mnemonic, rows[site].op_str) == ('call', callee)
    emitter = EmissionProbe(vendor)
    results, digests = {}, {}
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        tool = build_encoder(folder)
        target = read_pe.target_registers(vendor, llvm_lift_tables(tool), register_aliases(tool))
        names, _ = register_parents(tool)
        registers = {name: idx for idx, name in enumerate(names) if name}
        for op in ('copy', 'square'):
            for last in ('unused', 'array', 'register'):
                square = op == 'square'
                flags = ['FIRST_READ_STORE_INDEXED']
                if square:
                    flags.append('FIRST_READ_SQUARE')
                if last != 'unused':
                    flags.append('FIRST_READ_LAST_FROM_' + last.upper())
                module, raw, section, symbols, sizes = read_pe.compile_pe(folder, cc, defines=flags)
                owner = symbols['read_both']
                decoded = read_pe.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                     section.VirtualAddress)
                trace = partial(trace_store_calls, square=square, copy_last_to_first=last != 'unused', fixture_base=BASES[0])
                wire, _, _, profile = measure_source_profile(folder, module, raw, store_pe.WORKLOAD, filename=read_pe.MODULE,
                                                            trace_calls=trace)
                pair = []
                for base in BASES:
                    source = read_pe.build(module, section, decoded, wire, tool, base)
                    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
                    src_cpu = hardware(folder, mapped, owner, sizes[owner], base, square, last, False)
                    digest = src_cpu['whole_buffer_sha256']
                    assert digests.setdefault((op, last != 'unused'), digest) == digest
                    placed = dict(source=src_cpu)
                    for enabled in (False, True):
                        if enabled and last != 'register':
                            placed['store_recipe'] = inspect_recipe(vendor, module, raw, section, symbols, wire, decoded,
                                                                    base, source, tool, target, registers, emitter)
                            continue
                        check = partial(read_pe.check_graph, expected_widened=(6,))
                        report, linked = read_pe.run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool,
                                                          source, target, enabled, check_vectorization=check)
                        start = report['output_rva']
                        (begin, end), cold = report['ranges'][owner]
                        assert cold is None and len(mapped) <= start and report['checked_passes'] == 13 + int(enabled)
                        if enabled:
                            assert report['portable_decisions']['vectorization'][1]['filters'][-1] == ('loop_outputs', 0)
                        cpu = hardware(folder, mapped.ljust(start, b'\0') + linked, start + begin, end - begin, base,
                                       square, last, enabled)
                        assert cpu['whole_buffer_sha256'] == digest
                        placed['enabled' if enabled else 'default'] = dict(compiler=report, linked_bytes=len(linked), cpu=cpu)
                    pair.append(placed)
                    gc.collect()
                assert pair[0] == pair[1]
                results[f'{op}_{last}'] = dict(pe_sha256=store_pe.sha(raw), measured_profile=profile, **pair[0])
    assert len(set(digests.values())) == 4
    return dict(dll_sha256=store_pe.REFERENCE_SHA256, placements=BASES, instruction_ranges=spans, cases=results,
                scope='The original compiler used modeled Windows services. Default images and live-register enabled '
                      'images were linked and executed. Other enabled runs were observed through submission of the '
                      'copied x86 instruction to the block inserter. Its standalone encoder result is recorded separately.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
