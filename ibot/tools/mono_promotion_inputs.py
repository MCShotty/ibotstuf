"""Recover promotion inputs from the Windows PE, the packaged BTF0 and the pre-pass graph."""

from bisect import bisect_right
from collections import Counter
from dataclasses import replace
import struct

import capstone
from capstone import x86_const

from ..reference.decoded_call_promotion import annotation_value
from ..reference.decoded_jump_promotion import movable_index_fetches
from ..reference.indirect_call_module import BoundIndexJump, PromotionTags, SourceCall, promote_module_calls
from ..reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from ..reference.promotion import CallProfileEntry, hardware_call_profile
from .audit_intel_zlib_inlining import symbolic_functions
from .audit_package_mono_module_discovery import fingerprint


def outgoing_branches(wire, image, loaded):
    root, = struct.unpack_from('<I', wire)
    branches, ranges = profile_vectors(wire, root)
    outgoing, _, _ = attach_sections(BRANCH.iter_unpack(branches), RANGE.iter_unpack(ranges),
                                     (loaded,), 0, profile_sections(image, loaded))
    return outgoing


def decoded_stage(stage):
    attributes = {(r, b, i): ((6, 0), *((2, (tag << 56) | value) for tag, value in pairs))
                  for r, b, i, pairs in stage['annotations']}
    return symbolic_functions(stage['graph'], (), attributes, unique_locations=True)


def block_headers(snapshot):
    return {int(r): {symbol: (flags, offset) for _, symbol, flags, offset, *_ in record[6]}
            for r, record in snapshot['functions'].items()}


def source_call_positions(image, functions, headers):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    starts = sorted({r + offset for r, group in headers.items() for _, offset in group.values()})
    starts.append(image.OPTIONAL_HEADER.SizeOfImage)
    sites = {}
    for r, fn in functions.items():
        for block in fn.blocks:
            calls = [(i, row.opcode) for i, row in enumerate(block.code) if row.opcode in ('CALL64m', 'CALL64r')]
            if not calls:
                continue
            start = r + headers[r][block.label][1]
            end = starts[bisect_right(starts, start)]
            observed = []
            for instruction in decoder.disasm(image.get_data(start, end-start), start):
                if instruction.group(capstone.CS_GRP_CALL) and instruction.operands[0].type != x86_const.X86_OP_IMM:
                    opcode = 'CALL64r' if instruction.operands[0].type == x86_const.X86_OP_REG else 'CALL64m'
                    observed.append((instruction.address, opcode))
                    if len(observed) == len(calls):
                        break
            assert [name for _, name in calls] == [name for _, name in observed], (hex(r), hex(start))
            for (i, _), (pc, _) in zip(calls, observed, strict=True):
                sites[SourceCall(r, block.label, i)] = pc
    return sites


def switch_inputs(image, discovery, functions, headers, tags, values):
    retained = set(discovery['retained_table_jumps'])
    sources, bound, needs_liveness = {}, {}, set()
    for table in discovery['tables_after_frequency']:
        site = table['jump']
        if site not in retained:
            continue
        r, table_rva = table['owner'], table['table']
        labels = {r + offset: label for label, (_, offset) in headers[r].items()}
        label = labels[max(pc for pc in labels if pc <= site)]
        block = next(b for b in functions[r].blocks if b.label == label)
        jump = block.code[-1]
        assert jump.opcode == 'JMP64r' and r + annotation_value(jump, 6) == site
        words = image.get_data(table_rva, 4 * table['slots'])
        zeros = dict(table['zero_replacements'])
        base = table.get('relative_base_rva', 0)
        targets = [base + delta if delta else zeros[i] for i, (delta,) in enumerate(struct.iter_unpack('<i', words))]
        assert len(targets) == table['slots'] and fingerprint(targets)['sha256'] == table['targets_sha256']
        cases = tuple(labels.get(pc, 0) for pc in targets)
        loads = [row for row in block.code if row.opcode in ('MOV32rm', 'MOVSX64rm32')
                 and row.operands[2] == (2, 4) and annotation_value(row, tags['PICJumpTableRelatedInstr']) is not None]
        load, = loads
        kind, register = load.operands[3]
        assert kind == 1 and register == values[annotation_value(jump, tags['JTIndexReg'])] & 0xffff
        args = block.code, tags['PICJumpTableRelatedInstr'], tags['PICJumpTableLEA']
        moved = movable_index_fetches(*args)
        key = SourceCall(r, label, len(block.code)-1)
        if movable_index_fetches(*args, always_move_lea=True) != moved:
            needs_liveness.add(key)
        sources[key] = site
        bound[r, jump.location] = BoundIndexJump(cases, register, tuple(block.code[i].location for i in moved))
    assert set(sources.values()) == retained
    return sources, bound, needs_liveness


def predict(stage, image, wire, discovery, *, functions=None):
    if functions is None:
        functions = decoded_stage(stage)
    functions = {r: replace(fn, eligible=fn.has_optimizable_cfg) for r, fn in functions.items()}
    original_headers = block_headers(stage['graph'])
    headers = {r: {b.label: original_headers[r][b.label] for b in f.blocks} for r, f in functions.items()}
    calls = source_call_positions(image, functions, headers)
    tags = stage['tags']
    switches, bound, needs_liveness = switch_inputs(image, discovery, functions, headers, tags,
                                                    {int(k): v for k, v in stage['values'].items()})
    loaded = stage['loaded']
    symbols = {loaded + rva: int(symbol) for symbol, rva in stage['symbols'].items()}
    assert len(symbols) == len(stage['symbols']) == len(functions)
    native_profiles = {int(h): tuple(CallProfileEntry(*entry) for entry in rows) for h, rows in stage['profiles'].items()}
    outgoing = outgoing_branches(wire, image, loaded)
    sites = {**calls, **switches}
    profiles = {}
    counts = Counter(indirect_calls=len(calls), switch_tables=len(switches))
    for r, fn in functions.items():
        for block in fn.blocks:
            for i, row in enumerate(block.code):
                handle = annotation_value(row, tags['CallProfile'])
                key = SourceCall(r, block.label, i)
                pc = sites.get(key)
                if pc is None and row.opcode == 'JMP64r':
                    offset = annotation_value(row, 6)
                    if offset is not None:
                        pc = r + offset
                        sites[key] = pc
                edges = outgoing.get(loaded + pc, {}) if pc is not None else {}
                assert (handle is not None) == bool(edges), (hex(r), pc, row.opcode)
                if handle is None:
                    continue
                entries = hardware_call_profile(edges, symbols)
                assert entries == native_profiles[handle]
                profiles[handle] = entries
                counts.update(profile_sites=1, profile_targets=len(entries), raw_nonzero_miss_rows=sum(m != 0 for _, m in edges.values()),
                              resolved_targets=sum(e.symbol != 0 for e in entries))
    assert profiles.keys() == native_profiles.keys()
    first = max(tags.values()) + 1
    promotion_tags = PromotionTags(tags['CallProfile'], *range(first, first + 4))
    result = promote_module_calls(functions, profiles, promotion_tags, index_jumps=bound)
    # On the selected switches, every tagged LEA either has an intervening exact-register use or is absent.
    assert not result.generated.keys() & needs_liveness
    return functions, sites, result, promotion_tags, dict(counts)
