"""Remove matched reload, spill, and subtract sequences after late loop specialization."""

from dataclasses import replace

from .decoded_liveness import EFLAGS
from .devectorization import SPILL_CONSUMERS, SPILL_LOADS, SPILL_STORES, hoist_predecessors, spill_register_candidates
from .inline_module import is_tail_call
from .loop_analysis import analyze_natural_loops


def selected_loop_bodies(fn, dominators):
    counts = {b.label: b.count for b in fn.blocks}
    analysis = analyze_natural_loops(fn.control_flow(), counts, fn.count, fn.profile_quality)
    membership = dict(analysis.membership)
    headers = dict.fromkeys(membership[b.label] for b in fn.blocks
                            if b.code and b.label in dominators and b.label in membership)
    by_header, pending = {}, list(analysis.roots)
    while pending:
        loop = pending.pop()
        by_header[loop.blocks[0]] = loop.blocks
        pending.extend(loop.children)
    return tuple(by_header[h] for h in headers)


def reload_store_pair(load, store):
    return load.opcode in SPILL_LOADS and store.opcode in SPILL_STORES and load.operands[0] == store.operands[5]


def next_spill(code, start):
    for i in range(start, len(code)):
        load, store = code[i - 1], code[i]
        if not reload_store_pair(load, store):
            continue
        disp = store.operands[3]
        if disp[0] != 2:
            continue
        for j in range(i + 1, len(code)):
            row = code[j]
            if row.opcode in SPILL_CONSUMERS and row.operands[5] == disp:
                return i, j
    return None


def remove_loop_spills(fn, loops, register_liveness):
    """Select from current live-in masks and refresh them after each successful rewrite."""
    blocks = {b.label: b for b in fn.blocks}
    attempts = []
    masks = None
    for loop in loops:
        for label in loop:
            block = blocks[label]
            if not block.count:
                continue
            code = list(block.code)
            cursor = 1
            while (pair := next_spill(code, cursor)) is not None:
                store, consumer = pair
                if masks is None:
                    widths, masks = register_liveness(fn)
                original = code[store].operands[5][1]
                choices = spill_register_candidates(widths, original, masks[label][store + 1:consumer + 1], EFLAGS)
                attempts.append(dict(loop=loop[0], block=label, store=store, consumer=consumer,
                                     source_register=original, available_registers=choices))
                if not choices:
                    break
                reg = (1, choices[0])
                load, arithmetic = code[store - 1], code[consumer]
                dest = arithmetic.operands[0]
                code[store - 1] = load._replace(operands=(reg, *load.operands[1:]))
                code[consumer] = arithmetic._replace(opcode=SPILL_CONSUMERS[arithmetic.opcode], operands=(dest, dest, reg))
                del code[store]
                blocks[label] = replace(block, code=tuple(code))
                fn = replace(fn, blocks=tuple(blocks.values()))
                masks = None
                cursor = store
            else:
                continue
            # An empty register list abandons the rest of this loop's blocks.
            break
    return fn, attempts


def hoist_loop_spills(fn, loops, flags):
    counts = {b.label: b.count for b in fn.blocks}
    incoming = {b.label: [] for b in fn.blocks}
    for block in fn.blocks:
        for edge in block.successors:
            incoming[edge.target].append(block.label)
    outside = hoist_predecessors(loops, counts, incoming)
    plan = dict(outside_predecessors=outside, moved=[])
    if len(outside) != 1:
        return fn, plan
    dest, = outside
    code = {b.label: list(b.code) for b in fn.blocks}
    index = next((i for i, row in enumerate(code[dest]) if flags[row.opcode] & (1 << 10) and not is_tail_call(row)), 0)
    plan['insertion'] = index
    for loop in loops:
        for label in loop:
            if not counts[label]:
                continue
            rows = code[label]
            i = 0
            while i + 1 < len(rows):
                load, store = rows[i:i + 2]
                if reload_store_pair(load, store):
                    code[dest][index:index] = (load, store)
                    del rows[i:i + 2]
                    plan['moved'].append((label, i, load.opcode, store.opcode))
                i += 1
    if plan['moved']:
        fn = replace(fn, blocks=tuple(replace(b, code=tuple(code[b.label])) for b in fn.blocks))
    return fn, plan
