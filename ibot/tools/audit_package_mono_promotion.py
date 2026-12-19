"""Compare Intel's call and switch promotions to the shipped Mono PE and branch profile."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from ..reference.decoded_call_promotion import annotation_value
from .audit_intel_zlib_inlining import check_outputs
from .audit_package_mono_compiler_intake import DISPATCH_START, FRAME, measure, replay_compiler
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .audit_package_mono_optimization_passes import ModuleCompiler
from .mono_decoded_order_inputs import annotation_ids, profile_symbols
from .mono_promotion_inputs import block_headers, decoded_stage, predict


PRESERVED = ('Count', 'CallProfile', 'JTIndexReg', 'JumpTableAddress', 'PICJumpTableRelatedInstr', 'PICJumpTableLEA')


def capture_stage(capture):
    machine = capture.machine
    context, = machine.get(FRAME + 0x820, 'Q')
    capture.register_blocks()
    tags = annotation_ids(machine, context)
    profiles, annotations, values = {}, [], {}
    wanted = {tags[name] for name in (*PRESERVED, 'DoICP', 'NeedOriginalAddress') if name in tags} | {4, 5, 6, 8}

    def observe(r, block, i, tail):
        saved = []
        for kind, word in tail:
            tag, handle = (word >> 56) & 255, word & ((1 << 56)-1)
            if kind != 2 or tag not in wanted:
                continue
            if tag == tags['CallProfile'] and handle not in profiles:
                ptr, size, capacity = machine.get(handle+8, 'Q2I')
                assert size <= capacity
                raw = machine.vm.mem_read(ptr, 32*size) if size else b''
                profiles[handle] = [(capture.symbol_id(s) if s else 0, addr, n, misses)
                                    for s, addr, n, misses in struct.iter_unpack('<4Q', raw)]
            elif tag == tags['JTIndexReg']:
                values[handle], = machine.get(handle+8, 'H')
            saved.append((tag, handle))
        if saved:
            annotations.append((r, block, i, saved))

    graph = capture.snapshot(observe)
    registry = profile_symbols(machine, context, capture.functions)
    symbols = {capture.symbol_id(s): r for s, r in registry.items() if s and r is not None}
    return dict(graph=graph, annotations=annotations, profiles=profiles, values=values,
                tags=tags, symbols=symbols, loaded=machine.loaded)


def compare_result(before, predicted, after):
    source, pcs, promotion, tags, inputs = predicted
    actual = decoded_stage(after)
    graph = check_outputs(promotion.functions, actual)
    headers = block_headers(before['graph'])
    observed_headers = block_headers(after['graph'])
    markers = Counter()
    symbol_owners = {int(s): r for s, r in before['symbols'].items()}
    originals = {r: {b.label: b for b in f.blocks} for r, f in source.items()}
    blocks = {r: {b.label: b for b in f.blocks} for r, f in promotion.functions.items()}
    binding = {}
    preserved = [*range(4, 7), 8, *(before['tags'][name] for name in PRESERVED)]
    assert all(before['tags'][name] == after['tags'][name] for name in PRESERVED)
    for r, fn in promotion.functions.items():
        for ours, theirs in zip(fn.blocks, actual[r].blocks, strict=True):
            binding[ours.label] = theirs.label
            if ours.label in headers[r]:
                assert ours.label == theirs.label and headers[r][ours.label] == observed_headers[r][theirs.label]
            for row, ref in zip(ours.code, theirs.code, strict=True):
                a, b = row.operands, ref.operands
                if not a and not b:
                    continue
                if a != b:
                    for tag in preserved:
                        assert annotation_value(row, tag) == annotation_value(ref, tag), (hex(r), row.opcode, tag)
                for tag, name in ((tags.do_icp, 'DoICP'), (tags.original_address, 'NeedOriginalAddress')):
                    marked = annotation_value(row, tag) is not None
                    assert marked == (annotation_value(ref, after['tags'][name]) is not None), (hex(r), row.opcode, name)
                    if marked:
                        markers[name] += 1

    rewrites = []
    for key, generated in sorted(promotion.generated.items(), key=lambda item: pcs[item[0]]):
        r, label, index = key
        block = originals[r][label]
        row = block.code[index]
        offset = annotation_value(row, 6)
        start = headers[r][label][1] if offset is None else offset
        assert all(observed_headers[r][binding[new]] == (0, start) for new in generated)
        item = dict(function_rva=r, site_rva=pcs[key], opcode=row.opcode, added_blocks=len(generated),
                    generated_source_offset=start)
        if row.opcode == 'JMP64r':
            guards = []
            for guard in (label, *generated[:-1]):
                compare, branch = blocks[r][guard].code[-2:]
                assert compare.opcode.startswith('CMP') and branch.opcode == 'JCC_1'
                dest = branch.operands[0][1]
                guards.append(dict(case=compare.operands[1][1], target_rva=r+headers[r][dest][1]))
            item.update(guards=guards, delayed_fetches=[ins.opcode for ins in blocks[r][generated[-1]].code[:-1]])
        else:
            item['direct_targets'] = [dict(rva=symbol_owners[e.symbol], samples=e.count) for e in promotion.targets[key]]
        rewrites.append(item)
    return dict(inputs=inputs, functions=len(source), changed_functions=len({k.function for k in promotion.generated}),
                output=graph, markers=dict(markers), rewrites=rewrites)


def compare_module(image, module, raw, section, profile, decoded, previous, loaded):
    machine = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(machine, image)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    pass_sites = json.loads((EVIDENCE/'pass-sequence.json').read_bytes())['pass_sites']
    site, = (int(k) for k, v in pass_sites.items() if v['name'] == 'IndirectCallPromotion')
    machine.run(DISPATCH_START, site)
    capture = EarlyBlocks(machine, image)
    before = capture_stage(capture)
    projection = predict(before, module, profile, previous['compiler'])
    machine.run(site, pass_sites[str(site)]['return_rva'])
    return compare_result(before, projection, capture_stage(capture))


def receipt(prior, runs):
    assert len(runs) == len(BASES) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, result=runs[0],
                scope=['Input is the original graph at promotion entry, its source symbols and PIC classification, '
                       'and the independently read Windows PE and BTF0 records. Table extents and zero entries use '
                       'the previously checked discovery results.',
                       'Comparison includes both block orders, every symbolic instruction and flag, ordered edge '
                       'counters, source offsets, profile handles and promotion marks. Temporary jump-register '
                       'selection and liveness annotations are outside this comparison.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent / MODULE_HASH[:16] / MODULE
    _, prior, runs = measure(args.dll, module, args.tables, args.members, compare_module)
    args.out.write_text(json.dumps(receipt(prior, runs), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
