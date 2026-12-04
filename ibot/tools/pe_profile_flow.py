"""Recover function-frequency decisions and compiler edge weights from an AMD64 PE and branch samples."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass

import capstone

from ..reference.decoded_profile_counts import CountBlock, expand_decoded_ranges, lifted_branch_counts
from ..reference.direct_function_discovery import decoder_window
from ..reference.llvm_x86_decode import decode_source
from ..reference.profile_records import U64_MAX
from .llvm19_mc import instruction_flags
from .pe_image_switches import trim_terminal_breakpoint
from .pe_profile_intake import DIRECT_JUMPS, partition


def direct_address(operand):
    try:
        return int(operand, 0)
    except ValueError:
        return None


def raw_blocks(first, limit, instructions, indexed, tables, references, incoming, outgoing):
    """Build the graph used to score this function, retaining repeated switch destinations."""
    pending = [first]
    reached = set()
    leaders = {first}
    transfers = {}
    while pending:
        pc = pending.pop()
        if pc in reached or pc not in instructions or not first <= pc < limit:
            continue
        reached.add(pc)
        size, name, operand = instructions[pc]
        following = pc + size
        branch = name.startswith(('j', 'loop'))
        terminal = name in ('ret', 'retf', 'iretq', 'int3', 'ud2')
        if pc not in indexed or not (branch or terminal):
            pending.append(following)
            continue
        dest = direct_address(operand)
        if branch and name != 'jmp' and (dest is None or not first <= dest < limit):
            # The worker still decodes the fallthrough bytes of a conditional tail.
            # When the tail ends a block, it supplies no local successor.
            pending.append(following)
            transfers[pc] = ()
            continue
        if pc in tables:
            targets = tables[pc].targets
        elif terminal:
            targets = ()
        else:
            targets = () if dest is None else (dest,)
            if name != 'jmp':
                targets += (following,)
        local = tuple(t for t in targets if first <= t < limit and t in instructions)
        leaders.update(local)
        pending.extend(local)
        transfers[pc] = local
        if name == 'int3':
            leaders.add(pc)

    leaders.update(references & reached)
    spans = {}
    previous_end = None
    for pc in sorted(reached):
        if pc in leaders or pc != previous_end:
            start = pc
            spans[start] = []
        spans[start].append(pc)
        previous_end = pc + instructions[pc][0]

    result = []
    for start, members in spans.items():
        last = members[-1]
        end = last + instructions[last][0]
        targets = transfers.get(last, (end,) if end in spans else ())
        peak = 0
        for pc in members:
            entering = sum(n for n, _ in incoming.get(pc, {}).values()) & U64_MAX
            peak = max(peak, entering)
            _, name, operand = instructions[pc]
            if name == 'call' or name.startswith(('j', 'loop')):
                dest = direct_address(operand)
                peak = max(peak, outgoing.get(pc, {}).get(dest, (0, 0))[0])
        result.append(CountBlock(start, end, last, targets, peak))
    return result


@dataclass
class DiscoveryFlow:
    owners: dict[int, int]
    hottest: dict[int, int]
    updates: list[tuple[int, int, int]]
    ends: dict[int, int]
    with_calls: set[int]

    def expanded_branches(self, outgoing):
        expanded = {source: group.copy() for source, group in outgoing.items()}
        for source, target, samples in self.updates:
            group = expanded.setdefault(source, {})
            count, misses = group.get(target, (0, U64_MAX))
            group[target] = (count + samples) & U64_MAX, misses
        return expanded


def discover(mapped, limits, indexed, failures, tables, incoming, outgoing, ranges):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.skipdata = True
    ordered = sorted(ranges)
    origins = [a for a, _, _ in ordered]
    owned = defaultdict(dict)
    for pc, table in tables.items():
        owned[table.owner][pc] = table
    owners, hottest, updates, ends, with_calls = {}, {}, [], {}, set()
    for window, proposed in limits.items():
        upper, admitted = decoder_window(window, proposed, failures)
        if not admitted:
            continue
        local = owned[window]
        bound = min((t.address for t in local.values() if window < t.address < upper), default=upper)
        code = {pc: (size, name.rsplit(' ', 1)[-1], operand)
                for pc, size, name, operand in decoder.disasm_lite(mapped[window:bound], window)}
        calls = [pc for pc, (_, name, _) in code.items() if name == 'call']
        # The section-wide scan indexes branches before any one function is built.
        # A jump in a disconnected span can still introduce a leader in reachable code.
        references = {target for pc, (_, name, operand) in code.items() if pc in indexed
                      and name.startswith(('j', 'loop')) and (target := direct_address(operand)) is not None}
        first = window
        while first < bound:
            if first not in code:
                raise ValueError(f'Incomplete source decode at {first:#x}')
            blocks = raw_blocks(first, bound, code, indexed, local, references, incoming, outgoing)
            end = blocks[-1].end
            weights = {(b.branch, t): outgoing.get(b.branch, {}).get(t, (0, 0))[0]
                       for b in blocks for t in b.successors}
            start_i, end_i = bisect_left(origins, first), bisect_left(origins, end)
            added, _, counts = expand_decoded_ranges(blocks, weights, ordered[start_i:end_i])
            if first in owners:
                raise ValueError(f'Overlapping discovery windows at {first:#x}')
            owners[first] = window
            hottest[first] = max(counts)
            updates.extend(added)
            ends[first] = trim_terminal_breakpoint(mapped, decoder, end, bound, code[blocks[-1].branch][1] == 'int3')
            if any(bisect_left(calls, b.start) < bisect_left(calls, b.end) for b in blocks):
                with_calls.add(first)
            first = end
            while first in code and code[first][1] in ('nop', 'int3'):
                first += code[first][0]
    return DiscoveryFlow(owners, hottest, updates, ends, with_calls)


def lifted_flow(first, blocks, successors, tables, outgoing, incoming):
    """Attach the expanded raw profile to the instruction addresses seen by the first LLVM pass."""
    last = next(reversed(blocks.values()))[-1]
    bound = last.address + last.size
    entries = incoming.get(first, {})
    entry = sum(n for n, _ in entries.values()) & U64_MAX
    frequency = sum(n for pc, (n, _) in entries.items() if not first <= pc < bound) & U64_MAX
    seeds = dict.fromkeys(blocks, 0)
    seeds[first] = entry
    active = True
    shape, weights = [], {}
    for pc, rows in blocks.items():
        targets = successors[pc]
        words = [(0, 0)] * len(targets)
        if len(rows) >= 2:
            prior = rows[-2]
            dest = prior.direct_target()
            if prior.instruction.opcode.startswith('JCC_') and dest in targets:
                words[targets.index(dest)] = outgoing.get(prior.address, {}).get(dest, (0, 0))
        branch = rows[-1].address
        for dest in targets:
            index = targets.index(dest)
            count, misses = outgoing.get(branch, {}).get(dest, (0, 0))
            words[index] = ((words[index][0] + count) & U64_MAX, misses)
        weights[pc] = tuple(words)
        peak = 0
        for row in rows:
            name = row.instruction.opcode
            if name == 'JMP64r' and row.address not in tables:
                active = False
            target = row.direct_target()
            if target is not None and (name.startswith('CALL') or name in DIRECT_JUMPS and target not in blocks):
                peak = max(peak, sum(n for n, _ in outgoing.get(row.address, {}).values()) & U64_MAX)
        shape.append(CountBlock(pc, branch + rows[-1].size, branch, targets, peak))
    if active:
        counts = lifted_branch_counts(shape, [tuple(n for n, _ in group) for group in weights.values()], seeds)
    else:
        counts = dict.fromkeys(blocks, U64_MAX)
        counts[first] = entry
    return frequency, active, counts, weights


@dataclass
class SelectedFlow:
    groups: dict
    edges: dict
    tables: dict
    functions: dict
    opcodes: dict


def selected_flow(section, ends, mc):
    selected_tables = {pc: t for pc, t in section.tables.items() if t.owner in ends}
    bodies = {r: decode_source(mc, section.mapped[r:end], r) for r, end in ends.items()}
    cases = {pc: (t.owner, t.address, t.targets) for pc, t in selected_tables.items()}
    opcodes = instruction_flags(mc)
    groups, edges = partition(bodies, cases, opcodes)
    expanded = section.flow.expanded_branches(section.outgoing)
    functions = {r: lifted_flow(r, blocks, edges, selected_tables, expanded, section.incoming)
                 for r, blocks in groups.items()}
    return SelectedFlow(groups, edges, selected_tables, functions, opcodes)
