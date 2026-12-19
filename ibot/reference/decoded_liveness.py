"""Compute the default Intel x86 live-in masks used to choose branch-conversion temporaries."""

from collections import deque
from functools import cache
from typing import NamedTuple

from .false_dependencies import is_zeroing_gpr_xor
from .inline_module import call_graph_postorder, is_tail_call
from .liveness import refine_live_registers, solve_liveness
from .mispredict import TEMPORARY_GPR_CANDIDATES
from .x86_shortening import prime_operand_count


EFLAGS, RSP, SSP = 28, 61, 69
RETURN_REGISTERS = (51, 56, 54, 135, 136)  # RAX, RDX, RCX, XMM0, XMM1
ARGUMENT_REGISTERS = (60, 55, 56, 54, 119, 120)  # RSI, RDI, RDX, RCX, R8, R9
FULL_WIDTH_GPRS = TEMPORARY_GPR_CANDIDATES | {RSP}


class DecodedLiveness(NamedTuple):
    before: dict[int, tuple[frozenset[int], ...]]
    live_out: dict[int, frozenset[int]]


def call_symbol(row):
    if row.operands and row.operands[0][0] == 5:
        return row.operands[0][1]
    return None


def primary_register_summaries(functions, symbols, descriptors, aliases, opcode_flags, *, tail_sites=None,
                               indirect_profiles=None):
    """Compute the default RegAnalysis primary map used for both call queries in liveness."""
    unknown = frozenset(range(len(aliases)))
    local, calls, outgoing, incoming = {}, {}, {}, {}
    for owner in sorted(functions):
        function = functions[owner]
        outgoing.setdefault(owner, {})
        direct = set()
        modified = set()
        tails = tail_sites.get(owner, ()) if tail_sites is not None else ()
        blocks = {block.label: block for block in function.blocks}
        for label in function.layout:
            for i, row in enumerate(blocks[label].code):
                if opcode_flags[row.opcode] & (1 << 7) or (label, i) in tails or is_tail_call(row):
                    target = symbols.get(call_symbol(row))
                    if target is None:
                        modified.update(unknown)
                        # Profiled indirect targets affect graph traversal. The call's register mask stays unknown.
                        entries = (indirect_profiles(row)
                                   if indirect_profiles is not None and row.opcode in ('CALL64r', 'CALL64m') else ())
                        destinations = (symbols[e.symbol].function for e in entries if e.symbol in symbols)
                    else:
                        direct.add(target.function)
                        destinations = (target.function,)
                    for destination in destinations:
                        if destination in functions:
                            outgoing[owner][destination] = None
                            outgoing.setdefault(destination, {})
                            incoming.setdefault(destination, {})[owner] = None
                else:
                    descriptor = descriptors[row.opcode]
                    for register in descriptor.implicit_definitions:
                        modified.update(aliases[register])
                    for kind, register in row.operands[:descriptor.explicit_definitions]:
                        if kind == 1:
                            modified.update(aliases[register])
        local[owner] = (frozenset(modified) if function.translatable and function.state in (2, 3, 4)
                        else unknown)
        calls[owner] = direct

    primary = {}
    queue = deque(call_graph_postorder(outgoing))
    pending = set(queue)
    while queue:
        owner = queue.popleft()
        pending.remove(owner)
        mask = local[owner].union(*(primary.get(target, ()) for target in calls[owner]))
        if calls[owner] and not primary:
            mask = unknown
        if primary.get(owner) != mask:
            primary[owner] = mask
            for caller in incoming.get(owner, ()):
                if caller not in pending:
                    pending.add(caller)
                    queue.append(caller)
    return primary


def register_transfer(row, descriptor, aliases, subregisters, *, call_summary=None, tail_call=False, is_call=False):
    """Return the killed and generated registers with the default assume-ABI option clear."""
    operands = row.operands[:prime_operand_count(row.operands)]
    tail = tail_call or is_tail_call(row)
    if tail or is_call or row.opcode.startswith("CALL"):
        reads = {r for kind, r in operands if kind == 1} | set(descriptor.implicit_reads)
        if call_summary is None or len(call_summary) == len(aliases):
            killed = frozenset().union(*(aliases[r] for r in RETURN_REGISTERS))
            reads.update(ARGUMENT_REGISTERS)
        else:
            killed = call_summary
        generated = killed.union(*(aliases[r] for r in reads))
        if not (tail and EFLAGS in descriptor.implicit_reads):
            generated -= {EFLAGS}
        return killed, generated

    definitions = set(descriptor.implicit_definitions)
    definitions.update(r for kind, r in operands[:descriptor.explicit_definitions] if kind == 1)
    killed = frozenset().union(*(subregisters[r] for r in definitions))
    if row.opcode == "CFI_INSTRUCTION" or is_zeroing_gpr_xor(row):
        return killed, frozenset()
    reads = set(descriptor.implicit_reads)
    reads.update(r for kind, r in operands[descriptor.explicit_definitions:] if kind == 1)
    return killed, frozenset().union(*(aliases[r] for r in reads))


def raw_block_live_out(function, descriptors, aliases, subregisters, call_summaries, opcode_flags):
    """Solve the unrefined live-out masks read at terminal switches by indirect promotion."""
    @cache
    def mask(registers):
        return sum(1 << register for register in registers)

    successors = {block.label: tuple(edge.target for edge in block.successors) for block in function.blocks}
    predecessors = {label: [] for label in successors}
    transfers = {}
    for block in function.blocks:
        killed = generated = 0
        for row in reversed(block.code):
            kills, reads = register_transfer(
                row, descriptors[row.opcode], aliases, subregisters,
                call_summary=call_summaries.get(call_symbol(row)), is_call=bool(opcode_flags[row.opcode] & (1 << 7)))
            kill = mask(kills)
            killed |= kill
            generated = (generated & ~kill) | mask(reads)
        transfers[block.label] = killed, generated
        for successor in successors[block.label]:
            predecessors[successor].append(block.label)

    entries = dict.fromkeys(successors, 0)
    outputs = {}
    exit_mask = ((1 << len(aliases)) - 1) & ~(1 << EFLAGS)
    queue = deque(reversed(function.layout))
    pending = set(queue)
    while queue:
        label = queue.popleft()
        pending.remove(label)
        live = 0 if successors[label] else exit_mask
        for successor in successors[label]:
            live |= entries[successor]
        outputs[label] = live
        killed, generated = transfers[label]
        entry = (live & ~killed) | generated
        if entries[label] != entry:
            entries[label] = entry
            for previous in predecessors[label]:
                if previous not in pending:
                    queue.append(previous)
                    pending.add(previous)
    return outputs


def decoded_live_registers(function, descriptors, aliases, subregisters, *, call_summaries=None, tail_sites=(),
                           opcode_flags=None):
    """Compute the refined instruction live-in and block live-out masks."""
    labels = {block.label: i for i, block in enumerate(function.blocks)}
    children = tuple(members - {r} for r, members in enumerate(subregisters))
    count = len(aliases)

    @cache
    def transfer(row, tail):
        summary = call_summaries.get(call_symbol(row)) if call_summaries is not None else None
        call = bool(opcode_flags and opcode_flags[row.opcode] & (1 << 7))
        return register_transfer(row, descriptors[row.opcode], aliases, subregisters, call_summary=summary,
                                 tail_call=tail, is_call=call)

    @cache
    def refine(live):
        return refine_live_registers(live, count, FULL_WIDTH_GPRS, children, aliases)

    blocks = [(tuple(transfer(row, (block.label, i) in tail_sites) for i, row in enumerate(block.code)),
               tuple(labels[edge.target] for edge in block.successors))
              for block in function.blocks]
    outputs, before = solve_liveness(blocks, set(range(count)) - {EFLAGS})
    return DecodedLiveness(
        {b.label: tuple(refine(frozenset(mask)) for mask in masks)
         for b, masks in zip(function.blocks, before, strict=True)},
        {b.label: refine(frozenset(mask)) for b, mask in zip(function.blocks, outputs, strict=True)},
    )
