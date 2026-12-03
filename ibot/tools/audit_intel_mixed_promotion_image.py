"""Link and execute the compiled switch, its promoted calls and its HFSort-placed helpers in one PE section."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86_const import X86_OP_REG
import pefile

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.split_call_image import RelativeTableBlocks, emit_guarded_split_call_image
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_compiled_pic_output import bind_switch, build_pic
from .audit_intel_compiled_pic_promotion import executable_graph
from .audit_intel_compiled_switch_promotion import prime
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import WRITER
from .audit_intel_function_order_pipeline import WRITER_HEAP
from .audit_intel_guard_address_annotation import TAG as WRITER_ADDRESS_TAG
from .audit_intel_guard_writer_symbols import WriterSymbolModule
from .audit_intel_guarded_block_layout import FIXUP, REORDER
from .audit_intel_guarded_module_image import PublicEntryWriter
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_promotion_budget import (
    HELPERS, MIXED_SOURCE, Execution, check_host, compare_promotion, emitted_images, helper_rvas, routes, source_profile,
    trace_output, workloads,
)
from .audit_intel_mixed_promotion_function_order import OrderedPromotion, placement
from .audit_intel_mixed_promotion_inlining import decode_helpers, follow_inliner, install_helpers
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_module_writer_layout import FRAGMENT_MODE, ModuleBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_pass_sequence import observe as observe_sequence
from .audit_intel_profiled_pic_output import decode_pic
from .audit_intel_selected_call_rewrites import ADDRESS_TAG
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EXPRESSION, INST
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe
from .intel_switch_cfg import NativeSwitchCFG
from .llvm19_mc import build_encoder


PRIOR = Path(__file__).resolve().parents[1] / 'evidence/intel-1.0.10072.1125/mixed-promotion-function-order.json'


def portable_image(module, functions, emitted, tool, rva):
    # Supply upstream LLVM only the fixed instructions after symbolic operands have been cleared.
    numeric = [r._replace(operands=tuple((IMMEDIATE, 0) if k == SYMBOL else (k, v) for k, v in prime(r)))
               for f in emitted for b in functions[f].blocks for r in b.code]
    encoded = encode_fixed_rows(numeric, tool)
    blocks = {f: {b.label: b.label for b in functions[f].blocks} for f in emitted}
    fragments = {f: dict.fromkeys(labels, 0) for f, labels in blocks.items()}
    targets = tuple((module.caller, label) for label in module.case_labels)
    source = {symbol: module.rvas[t.function] for symbol, t in module.symbols.items()}
    return emit_guarded_split_call_image(
        {f: functions[f] for f in emitted}, emitted, module.symbols, lambda r: encoded[encoding_key(r)],
        block_symbols=blocks, fragments=fragments, block_alignments={}, source_rvas=source, original_address_tag=ADDRESS_TAG,
        translated_rva=rva, relative_tables={module.table_symbol: RelativeTableBlocks(module.switch.table, targets)},
    )


def native_section(module, intel, writer, fixed, emitted, portable, rva):
    base = module.switch.base
    addresses = {f: base + module.rvas[f] for f in module.owners}
    layouts = {addresses[f]: (0,) * len(fixed[f].layout) if f in emitted else () for f in module.owners}
    # Place an empty aligned anchor after the hot code. The data writer fills it
    # from Intel's lowered jump-table records once the case labels are bound.
    caller_address = addresses[module.caller]
    table_key = (caller_address, len(layouts[caller_address]))
    layouts[caller_address] += (1,)
    profiles = [ProfiledFunction(addresses[f], module.placement.indices[f], fixed[f].count, 1.0) for f in module.owners]
    writer.cursor, writer.allocations = WRITER_HEAP, {}
    writer.put(FRAGMENT_MODE, 'I', 1)
    result = writer.emit(writer.seed_functions(profiles), {a for a, tags in layouts.items() if not tags}, True)
    assert result.emitted == tuple(addresses[f] for f in emitted)
    layout, warnings = writer.flatten(layouts)
    assert not warnings and layout[-1] == table_key
    physical = layout[:-1]
    labels = {(addresses[f], i): label for f in emitted for i, label in enumerate(fixed[f].layout)}
    key_for = {label: key for key, label in labels.items()}
    key_for.update({sym: (addresses[f], 0) for sym, f in module.primary.items()})
    key_for[module.table_symbol] = table_key
    scans = {b.label: b for f in emitted for b in fixed[f].blocks}
    bodies, transfers, operands, originals = {}, {}, {}, {}
    for key in physical:
        data = []
        for j, row in enumerate(scans[labels[key]].code):
            raw = prime(row)
            ops = tuple((k, EXPRESSION if k == SYMBOL else v) for k, v in raw)
            opcode = module.opcodes[row.opcode]
            intel.encoder.set_instruction(opcode, ops)
            intel.encoder.put(INST + 4, 'I', row.flags)
            binary, fixup = intel.encoder.encode()
            data.append((opcode, binary))
            if fixup is None:
                assert all(k != SYMBOL for k, _ in raw)
                continue
            symbol, = (v for k, v in raw if k == SYMBOL)
            target = key_for.get(symbol, symbol)
            if symbol not in key_for:
                originals[target] = module.source_symbols[symbol]
            condition = raw[-1][1] if row.opcode.startswith('JCC_') else None
            transfers[key, j] = (target, opcode, binary, fixup, condition)
            if row.opcode == 'LEA64r':
                operands[key, j] = ops
            elif fixup.kind == 4:
                assert annotation_value(row, ADDRESS_TAG) == 1
                annotation = writer.reserve(16)
                writer.put(annotation, 'QB', 0x1753ec8, 1)
                operands[key, j] = (*ops, (MARKER, 0), (IMMEDIATE, (WRITER_ADDRESS_TAG << 56) | annotation))
        bodies[key] = (1, tuple(data))
    bodies[table_key] = (8, ())
    records = writer.prepare_output(layout, bodies, 0, 16 * sum(len(rows) for _, rows in bodies.values()))
    blocks, descriptors, block_labels = records
    queue = writer.stage_fixups(layout, records, transfers, originals, LAYOUT_BASE - rva, operands)
    writer.append_output()
    start, end = writer.get(WRITER + 0x20, '2Q')
    padded = bytes(writer.machine.mem_read(start, end - start))
    last_size, last_pos = writer.get(descriptors[blocks[-2]] + 0x10, '2Q')
    raw = padded[:last_pos + last_size]
    prefix = len(padded)
    assert ((len(raw) + 7) & -8) == prefix and portable.image.unrelocated[:prefix] == padded
    assert writer.get(block_labels[-1] + 8, 'I12xQ') == (0x1000, LAYOUT_BASE + prefix)
    positions = {labels[k]: writer.get(descriptors[b] + 0x18, 'Q')[0] for k, b in zip(physical, blocks[:-1], strict=True)}
    assert {label: n for (_, label), n in portable.image.positions.items()} == positions
    assert portable.image.unrelocated[:len(raw)] == raw and max(e[1] for e in portable.image.extents.values()) == len(raw)
    for f in emitted:
        assert writer.get(writer.public[addresses[f]] + 0x18, 'Q') == (LAYOUT_BASE + positions[fixed[f].entry],)
    code_rows = tuple(row for row in portable.image.relocations if row[0] != 6)
    local, original = writer.resolve_written_fixups(queue, code_rows, portable.original_relocations, LAYOUT_BASE - rva)
    table = b''.join(struct.pack('<i', positions[label] - prefix) for label in module.case_labels)
    placed = {label: LAYOUT_BASE + pos for label, pos in positions.items()}
    staged, slots = module.emit_data(raw, prefix, LAYOUT_BASE, placed, table, False)
    assert staged == portable.image.unrelocated and (*local, *slots) == portable.image.relocations
    return staged, (*local, *slots), original, prefix, table, writer.public_calls, len(writer.changes)


def check_images(directory, pe, raw, switch, helpers, bits, module, decision, accounting, counts, weights,
                 extra, portable, native, static_mode, normal, static, decoder):
    staged, local, originals, prefix, table, public_calls, branch_changes = native
    loads, rva = (switch.base, 0x400000), pe.OPTIONAL_HEADER.SizeOfImage
    preferred = bytearray(portable.image.code)
    assert apply_runtime_relocations(preferred, (), originals, switch.base, switch.base + rva, static=static_mode)
    code_end = max(end for _, end in portable.image.extents.values())
    images, file_hash = emitted_images(normal, static, pe, raw, staged, local, originals, preferred[:code_end], table,
                                       prefix, static_mode, loads)
    if static_mode:
        output_cell, = static.get(FRAME - 0x10, 'Q')
        address, size = static.get(output_cell, 'QI')
        path = directory / 'translated-arithmetic.pe'
        path.write_bytes(static.machine.mem_read(address, size))
        with pefile.PE(str(path), fast_load=True) as saved:
            assert sha256(path.read_bytes()).hexdigest() == file_hash and saved.get_data(rva, len(staged)) == images[0]
    cstart, cend = portable.image.extents[module.caller, 0]
    entries = {i: portable.image.extents[f, 0][0] for i, f in enumerate(module.owners[1:]) if (f, 0) in portable.image.extents}
    tracked, pairs = [], 0
    for base, body in zip(loads, images, strict=True):
        translated = base + rva
        targets = {i: translated + offset for i, offset in entries.items()}
        instructions = tuple(decoder.disasm(body[cstart:cend], translated + cstart))
        assert sum(i.size for i in instructions) == cend - cstart
        machine = Execution(pe, helpers, base, rva, rva + prefix, body, caller_offset=cstart)
        trace = trace_output(machine, instructions, bits, weights, counts, decision, inlined=accounting['inlined'], translated_helpers=targets)
        calls = [i for i in instructions if i.mnemonic == 'call']
        direct = [i for i in calls if i.operands[0].type != X86_OP_REG]
        assert len(direct) == public_calls
        displacements = []
        for i in direct:
            dest = i.operands[0].imm
            h, = (h for h, addr in targets.items() if addr == dest)
            displacements.append((h, i.address - translated, dest - i.address - i.size))
        fallback, = (i.address for i in calls if i.operands[0].type == X86_OP_REG)
        for h, target in targets.items():
            path, slots = machine.run(8, h, 0x9cfe2, bits, pointer=target)
            assert not slots and path[path.index(fallback) + 1] == target and not set(machine.helpers).intersection(path)
        tracked.append(dict(paths=trace, direct_call_displacements=displacements, indirect_call_offset=fallback - translated,
                            translated_pointer_fallbacks=[HELPERS[h] for h in targets]))
        pairs += check_host(directory, pe, switch, helpers, base, body, bits, weights, counts, independent=(extra,) * 3,
                            caller_offset=cstart, translated_helpers=targets)
    assert tracked[0] == tracked[1]
    return dict(**tracked[0], helper_positions=entries, caller_extent=(cstart, cend), code_bytes=code_end, table_offset=prefix,
                local_fixups=local, original_fixups=originals, native_branch_changes=branch_changes,
                section_sha256=[sha256(body).hexdigest() for body in images], static_pe_sha256=file_hash, hardware_pairs=pairs,
                independent_source_entries=len(loads) * len(helpers) * extra, independent_translated_entries=len(loads) * len(entries) * extra)


def audit(dll, directory, tool):
    previous = json.loads(PRIOR.read_bytes())
    dispatch = observe_dispatch(dll)
    assert previous['dll_sha256'] == dispatch['sha256'] == REFERENCE_SHA256
    img = pefile.PE(str(dll), fast_load=True)
    _, sites, _ = observe_sequence(dll, img, dispatch)
    intel, binder, module = DecodedJumpTables(img), DecodedJumpLabels(img), OrderedPromotion(img)
    cfg, reader, matcher = NativeSwitchCFG(intel.decoder), RecordAttachmentProbe(img), NativeTransferProbe(img)
    ordering = ModuleBlockOrderProbe(img)
    writer = PublicEntryWriter(img, intel.opcodes['CALL64pcrel32'], extra_opcodes=(intel.opcodes['LEA64r'],))
    normal, static = NormalTableHandoff(img), StaticEmissionProbe(img)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    profiles = {n: (idx, counts, pct, visible) for n, idx, counts, pct, visible in workloads()}
    totals, variants = Counter(), []
    for variant in previous['variants']:
        bits, stack = variant['index_bits'], variant['stack_helper']
        text = MIXED_SOURCE
        if stack:
            text = text.replace('return value + 3;', 'volatile unsigned local = value; return local + 3;')
        pe, raw, source, regions = build_pic(directory, bits, True, source_text=text)
        assert sha256(raw).hexdigest() == variant['source_sha256']
        region = regions['choose']
        bound = bind_switch(intel, binder, pe, source, region['end_rva'] - region['start_rva'])
        switch = decode_pic(intel, pe, source, bound)
        cfg.build(switch, bound['taken_pairs'])
        helpers = helper_rvas(directory, pe)
        functions = decode_helpers(intel, directory, pe, helpers)
        call, = (r.location for r in switch.blocks[switch.default] if r.opcode == 'CALL64r')
        machine = Execution(pe, helpers, switch.base, switch.entry, switch.table)
        traces = [machine.run(i, h, 0xa1257d, bits) for i, h, _ in routes((1,) * 8, (1,) * 3)]
        outputs = []
        for mode in variant['modes']:
            static_mode = mode['mode'] == 'static'
            for case in mode['cases']:
                name, extra = case['profile'], case['independent_calls_per_helper']
                weights, counts, pct, visible = profiles[name]
                visits, edges, records = source_profile(reader, matcher, switch, traces, helpers, call, weights, counts, visible)
                module.prepare(switch, binder, visits, edges, bound=bound)
                handle = module.add_call_profile(records)
                install_helpers(module, functions, counts, (extra,) * 3, visible)
                graph, decision = compare_promotion(module, switch, records, handle, call, pct, static_mode)
                caller, accounting = follow_inliner(module, intel, functions, {handle: records}, graph, call, visible)
                order = placement(module, intel, ordering, sites[REORDER], caller, handle, records)
                assert json.loads(json.dumps(order)) == case['order'] and json.loads(json.dumps(accounting)) == case['accounting']
                before = module.snapshot()
                module.pass_entry(sites[FIXUP]['run_rva'], sites[FIXUP]['vtable_rva'])
                fixed = module.snapshot()
                assert all(executable_graph(fix_guarded_branches(before[f])) == executable_graph(fixed[f]) for f in module.owners)
                names = dict(zip(('caller', *HELPERS), module.owners, strict=True))
                emitted = tuple(names[n] for n in order['writer_order']['profile_order'])
                module.symbols = {s: t for s, t in module.symbols.items() if t.function in module.owners}
                ranges = {f: (module.get(f + 0x60, 'Q')[0] - switch.base, module.get(f + 0x68, 'Q')[0]) for f in module.owners}
                sec = pe.get_section_by_rva(switch.entry)
                WriterSymbolModule.prepare_symbols(module, switch.base, emitted, source_ranges=ranges,
                                                   code_range=(sec.VirtualAddress, sec.Misc_VirtualSize))
                scans, aliases = WriterSymbolModule.rewrite_operands(module, local_tables=(module.table_symbol,))
                assert scans['local_table_loads'] == 1
                portable = portable_image(module, fixed, emitted, tool, pe.OPTIONAL_HEADER.SizeOfImage)
                native = native_section(module, intel, writer, module.snapshot(), emitted, portable, pe.OPTIONAL_HEADER.SizeOfImage)
                output = check_images(directory, pe, raw, switch, helpers, bits, module, decision, accounting, counts, weights,
                                      extra, portable, native, static_mode, normal, static, decoder)
                outputs.append(dict(mode=mode['mode'], profile=name, independent=extra, order=order['writer_order']['profile_order'],
                                    scanned=dict(scans), source_guard_aliases=aliases, **output))
                totals.update(compilations=1, placements=2, static_pe_files=int(static_mode), hardware_pairs=output['hardware_pairs'],
                              independent_source_entries=output['independent_source_entries'],
                              independent_translated_entries=output['independent_translated_entries'],
                              native_local_fixups=len(output['local_fixups']), native_original_fixups=len(output['original_fixups']))
        variants.append(dict(index_bits=bits, stack_helper=stack, source_sha256=variant['source_sha256'], outputs=outputs))
    return dict(dll_sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        args.out.write_text(json.dumps(audit(args.dll, directory, build_encoder(directory)), indent=2, allow_nan=False) + '\n')
