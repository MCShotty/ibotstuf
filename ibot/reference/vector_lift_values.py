"""Construct register-value graphs for x86 functions lifted by Intel's vectorizer."""

from __future__ import annotations
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import NamedTuple

from .vector_call_outputs import RETURN_REGISTERS
from .vector_exit_values import ExitPhi, exported_registers
from .vector_lift_operands import LiftedOperands


class Value(NamedTuple):
    kind: str
    block: int
    index: int


class CalleeValue(NamedTuple):
    function: int
    source: Producer | ExitPhi[Producer]


class CallDefinition(NamedTuple):
    block: int
    ordinal: int
    register: int


Producer = Value | CalleeValue | CallDefinition


class CallEffect(NamedTuple):
    outputs: Mapping[int, Producer]
    defines_locally: bool


def function_value(function: int, value: Producer | ExitPhi[Producer]) -> CalleeValue:
    """Identify a producer across functions, preserving its original owner through nested calls."""
    return value if isinstance(value, CalleeValue) else CalleeValue(function, value)


def defining_block(value: CalleeValue) -> int | None:
    source = value.source
    if isinstance(source, CallDefinition) or isinstance(source, Value) and source.kind in ("instruction", "merge"):
        return source.block
    return None


def resolved_call(function: int, outputs: Sequence[Producer | ExitPhi[Producer]], entry: Sequence[Producer]) -> CallEffect:
    """Share the callee's exported definitions across all calls to that function."""
    replacements = {}
    for r in exported_registers(outputs, entry, RETURN_REGISTERS):
        replacements[r] = function_value(function, outputs[r])
    return CallEffect(replacements, False)


def unresolved_call(block: int, ordinal: int) -> CallEffect:
    """Create a distinct local definition for each possible return register at this call site."""
    return CallEffect({r: CallDefinition(block, ordinal, r) for r in sorted(RETURN_REGISTERS)}, True)


@dataclass
class BlockValues:
    entry: tuple[Producer, ...]
    exit: tuple[Producer, ...]
    merges: dict[int, tuple[Producer, ...]]
    reads: dict[int, tuple[Producer, ...]]
    deferred: bool
    snapshots: dict[int, tuple[Producer, ...]] = field(default_factory=dict)


def link_register_body(block, entry, body, calls):
    """Link an ordinary instruction sequence against the incoming register definitions."""
    current, reads, snapshots = list(entry), {}, {}
    for ordinal, operands in body:
        reads[ordinal] = tuple(current[r] for r in operands.reads)
        call = calls.get((block, ordinal))
        if call is not None:
            snapshots[ordinal] = tuple(current)
        value = Value("instruction", block, ordinal)
        for r in operands.additional:
            current[r] = value
        if operands.primary:
            current[operands.primary] = value
        if call is not None:
            for r, output in call.outputs.items():
                current[r] = output
    return tuple(current), reads, snapshots


def initial_value_graph(order: Sequence[int], predecessors: Sequence[Sequence[int]], roots: Collection[int],
                        register_count: int, bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]], *,
                        calls: Mapping[tuple[int, int], CallEffect] | None = None):
    """Link register reads before each write, in the first traversal of a physical-register function."""
    seeds = tuple(Value("entry", -1, r) for r in range(register_count))
    calls = {} if calls is None else calls
    blocks: dict[int, BlockValues] = {}
    for block in order:
        parents = predecessors[block]
        merges: dict[int, tuple[Producer, ...]] = {}
        deferred = False
        if block in roots:
            entry = seeds
        else:
            available = [blocks[p].exit for p in parents if p in blocks]
            if not available:
                raise ValueError(f"Reached block {block} before any incoming register state")
            deferred = len(available) != len(parents)
            current = list(available[-1])
            if len(available) > 1 and not deferred:
                for r, incoming in enumerate(zip(*available, strict=True)):
                    if len(set(incoming) - {seeds[r]}) > 1:
                        merges[r] = incoming
                        current[r] = Value("merge", block, r)
            entry = tuple(current)
        end, reads, snapshots = link_register_body(block, entry, bodies[block], calls)
        blocks[block] = BlockValues(entry, end, merges, reads, deferred, snapshots)
    return blocks


def reset_inherited_registers(blocks, bodies, calls, seeds):
    """Prepare an already lifted graph for another recovery sweep after the machine CFG changes."""
    def retained(value):
        while isinstance(value, CalleeValue):
            value = value.source
        return isinstance(value, ExitPhi) or isinstance(value, Value) and value.kind in ("entry", "merge")

    result = {}
    for b, before in blocks.items():
        entry = tuple(v if retained(v) else seeds[r] for r, v in enumerate(before.entry))
        local, defined, reads = set(), set(), {}
        for i, op in bodies[b]:
            reads[i] = tuple(entry[r] if r not in defined and v == before.entry[r] else v
                             for r, v in zip(op.reads, before.reads[i], strict=True))
            writes = (*op.additional, op.primary) if op.primary else op.additional
            local.update(writes)
            defined.update(writes)
            call = calls.get((b, i))
            if call:
                defined.update(call.outputs)
                if call.defines_locally:
                    local.update(call.outputs)
        end = tuple(v if r in local or retained(v) else seeds[r] for r, v in enumerate(before.exit))
        result[b] = BlockValues(entry, end, before.merges, reads, before.deferred, before.snapshots)
    return result


def recover_value_graph(initial: Mapping[int, BlockValues], predecessors: Sequence[Sequence[int]],
                        roots: Collection[int], bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]], *,
                        calls: Mapping[tuple[int, int], CallEffect] | None = None):
    """Follow the original recovery sweeps for physical-register reads and ordinary definitions.

    A deferred join searches all physical registers for distinct incoming definitions. Creating a
    merge switches it to ordinary refresh on the next sweep. Refresh visits the registers read
    before a local definition somewhere in the function. A changed outgoing value requests a
    further sweep even when later blocks have already observed it.
    """
    live_inputs, local_outputs, block_inputs = set(), {}, {}
    calls = {} if calls is None else calls
    for b in initial:
        defined, used = set(), set()
        for ordinal, operands in bodies[b]:
            used.update(r for r in operands.reads if r not in defined)
            defined.update(operands.additional)
            if operands.primary:
                defined.add(operands.primary)
            call = calls.get((b, ordinal))
            if call is not None and call.defines_locally:
                defined.update(call.outputs)
        local_outputs[b], block_inputs[b] = defined, used
        live_inputs.update(used)
    blocks = dict(initial)
    sweeps = []
    while True:
        changed = []
        for b, before in blocks.items():
            if b in roots:
                continue
            current, merges = list(before.entry), dict(before.merges)
            sources = [blocks[p].exit for p in predecessors[b] if p in blocks]
            for r, values in enumerate(zip(*sources, strict=True)):
                if not before.deferred and r not in live_inputs:
                    continue
                definitions = {v for v in values if not isinstance(v, Value) or v.kind != "entry"}
                if r in merges or len(definitions) > 1:
                    merges[r] = values
                    current[r] = Value("merge", b, r)
                elif not before.deferred and definitions:
                    current[r] = next(iter(definitions))
            deferred = before.deferred and len(merges) == len(before.merges)
            entry = tuple(current)
            changed_inputs = {r for r, (old, new) in enumerate(zip(before.entry, entry, strict=True)) if old != new}
            end = list(before.exit)
            for r in changed_inputs - local_outputs[b]:
                end[r] = entry[r]
            end = tuple(end)
            # A resolved call's result can still feed a local user when recovery updates the block exit.
            reads = before.reads
            redirected = changed_inputs & block_inputs[b]
            if redirected:
                reads = {i: tuple(entry[r] if r in redirected and old == before.entry[r] else old
                                  for r, old in zip(operands.reads, before.reads[i], strict=True))
                         for i, operands in bodies[b]}
            blocks[b] = BlockValues(entry, end, merges, reads, deferred, before.snapshots)
            if end != before.exit:
                changed.append(b)
        sweeps.append(tuple(changed))
        if not changed:
            return blocks, tuple(sweeps)
