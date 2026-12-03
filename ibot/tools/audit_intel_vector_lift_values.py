"""Compare the first register-value graph from decoded x86 with the original vectorizer."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RIP

from ibot.reference.decoded_module import X86_NOPS
from ibot.reference.vector_lift_operands import EXPRESSION_INDEX, IMMEDIATE_INDEX, lift_operands, llvm_lift_tables
from ibot.reference.vector_lift_values import Value, initial_value_graph, recover_value_graph
from .audit_intel_compiled_vectorizer_admission import compile_image, decode_graph, digest
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_deferred_joins import FIRST_SWEEP_END, SETTLED, SWEEP
from .audit_intel_vectorizer_lift_branches import CANONICAL_CONDITIONS, VectorizerLiftBranchProbe
from .audit_intel_vectorizer_lift_memory import VectorizerLiftMemoryProbe
from .audit_intel_vectorizer_lift_order import reference as binary_walk
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


class ValueProbe(VectorizerLiftMemoryProbe, VectorizerLiftBranchProbe):
    def __init__(self, vendor):
        super().__init__(vendor)
        self.conditions = []


def operands_and_order(tables, edges, rows):
    roots, descriptors = tables
    order = tuple(range(len(edges)))
    decoded = {}
    traversal = list(edges)
    for b, body in enumerate(rows):
        decoded[b] = [(i, lift_operands(row.operands, descriptors[row.opcode], roots))
                      for i, row in enumerate(body) if row.opcode not in X86_NOPS]
        if body and len(edges[b]) == 2 and body[-1].opcode in ("JCC_1", "JCC_4"):
            condition = body[-1].operands[-1][1]
            if CANONICAL_CONDITIONS[condition] != condition:
                traversal[b] = edges[b][::-1]
    return decoded, binary_walk(traversal, order, (), order, ((),) * len(edges))


def compare_graph(p, tables, edges, parents, make_rows, *, recover=False, finish=None):
    roots, _ = tables
    function, blocks, module, context, compiler = p.prepare_decoded_blocks(edges, parents, ((),) * len(edges))
    rows = make_rows(blocks)
    immediates = {value for group in rows for row in group for kind, value in row.operands if kind == IMMEDIATE}
    p.seed_constants(module, context, compiler, immediates)
    for b, body in enumerate(rows):
        p.write_block_code(blocks[b], body, 0)
    decoded, walk = operands_and_order(tables, edges, rows)
    model = initial_value_graph(walk, parents, {0}, len(roots), decoded)
    first, passes = model, ()
    if recover:
        model, passes = recover_value_graph(first, parents, {0}, decoded)
    abstract = p.run_native_lift(function, module, context)
    assert p.list_blocks(abstract + 0x18, blocks) == walk
    owners = p.read_tree(p.get(abstract, "Q")[0])
    lifted = {b: owners[blocks[b]] for b in walk}
    if recover:
        snapshots = []
        def snapshot(*_):
            snapshots.append({b: p.read_vector(block + 0x40) for b, block in lifted.items()})

        hook = p.machine.hook_add(UC_HOOK_CODE, snapshot, begin=SWEEP, end=SWEEP)
        try:
            p.machine.emu_start(FIRST_SWEEP_END, SETTLED, count=5_000_000)
        finally:
            p.machine.hook_del(hook)
        assert p.machine.reg_read(UC_X86_REG_RIP) == SETTLED
        snapshot()
        native_passes = tuple(tuple(b for b in walk if prior[b] != after[b])
                              for prior, after in zip(snapshots[:-1], snapshots[1:], strict=True))
        assert passes == native_passes, (passes, native_passes)
    result, ids, _ = check_register_state(p, blocks, parents, rows, decoded, model, lifted,
                                          first=first if recover else None, passes=passes)
    if finish is not None:
        result["function_outputs"] = finish(p, abstract, blocks, edges, model, ids)
    return result


def check_register_state(p, blocks, parents, rows, decoded, model, lifted, *, first=None, passes=(), external_ids=None):
    walk = tuple(model)
    recover = first is not None
    entry = p.read_vector(lifted[0] + 0x28)
    ids = {v: Value("entry", -1, r) for r, v in enumerate(entry)}
    assert len(ids) == len(model[0].entry)
    if external_ids:
        assert ids.keys().isdisjoint(external_ids)
        ids.update(external_ids)
    instructions, phis = {}, {}
    for b, block in lifted.items():
        start, = p.get(blocks[b], "Q")
        native_rows, native_merges = [], []
        for node in p.read_vector(block + 0x10):
            mc, = p.get(node + 0x38, "Q")
            if mc:
                ordinal, rem = divmod(mc - start, 32)
                assert rem == 0 and p.instruction(mc)[0] == rows[b][ordinal].opcode
                ids[node] = Value("instruction", b, ordinal)
                instructions[b, ordinal] = node
                native_rows.append(ordinal)
            else:
                r, = p.get(node + 0x110, "I")
                ids[node] = Value("merge", b, r)
                phis[b, r] = node
                native_merges.append(r)
        assert native_rows == [i for i, _ in decoded[b]]
        assert native_merges == list(reversed(model[b].merges)), (b, native_merges, model[b].merges.keys())
    counts = Counter(blocks=len(walk), instructions=len(instructions), merges=len(phis))
    checksum, witnesses = hashlib.sha256(), []
    reverse_uses = defaultdict(set)
    for b, state in model.items():
        for offset, expected in ((0x28, state.entry), (0x40, state.exit)):
            actual = tuple(ids[v] for v in p.read_vector(lifted[b] + offset))
            assert actual == expected, (b, hex(offset), [(r, x, y) for r, (x, y) in enumerate(zip(actual, expected)) if x != y][:5])
            counts["register_state_entries"] += len(actual)
            checksum.update(json.dumps(expected, separators=(",", ":")).encode() + b"\n")
        assert p.get(lifted[b] + 0x12A, "B") == (int(state.deferred),)
        counts["deferred_joins"] += state.deferred
        for r, values in state.merges.items():
            node = phis[b, r]
            assert p.read_vector(node + 0x68) == tuple(blocks[i] for i in parents[b])
            slots = p.operand_slots(node)
            actual = tuple(ids[p.get(slot, "Q")[0]] for slot in slots)
            assert actual == values
            if recover:
                for value, slot in zip(values, slots, strict=True):
                    reverse_uses[value].add(slot)
            counts["merge_inputs"] += len(values)
            witnesses.append(dict(block=b, register=p.names[r], predecessors=parents[b], values=values))
        for ordinal, operands in decoded[b]:
            node = instructions[b, ordinal]
            indices = p.read_vector(node + 0x1B8)
            assert indices == operands.indices
            slots = p.operand_slots(node)[:len(indices)]
            actual = tuple(ids[p.get(slot, "Q")[0]] for i, slot in zip(indices, slots, strict=True)
                           if i not in (EXPRESSION_INDEX, IMMEDIATE_INDEX))
            assert actual == state.reads[ordinal], (b, ordinal, actual, state.reads[ordinal])
            if recover:
                reg_slots = (s for i, s in zip(indices, slots, strict=True) if i not in (EXPRESSION_INDEX, IMMEDIATE_INDEX))
                for value, slot in zip(state.reads[ordinal], reg_slots, strict=True):
                    reverse_uses[value].add(slot)
            counts["operand_links"] += len(actual)
    result = dict(counts=dict(counts), order=walk, deferred=[b for b in walk if model[b].deferred],
                  state_sha256=checksum.hexdigest(), merges=witnesses)
    if recover:
        tracked_slots = set().union(*reverse_uses.values())
        for node, value in ids.items():
            assert p.uses(node) & tracked_slots == reverse_uses.get(value, set())
        counts.update(sweeps=len(passes), new_merges=len(phis) - sum(len(s.merges) for s in first.values()),
                      reverse_use_slots=len(tracked_slots),
                      changed_entry_values=sum(x != y for b in walk for x, y in zip(first[b].entry, model[b].entry, strict=True)),
                      redirected_reads=sum(x != y for b in walk for i in first[b].reads
                                           for x, y in zip(first[b].reads[i], model[b].reads[i], strict=True)))
        result.update(counts=dict(counts), changed_outputs_per_sweep=passes)
    return result, ids, instructions


def source_rows(graph, branch_reference, data_reference):
    rows = []
    for group in graph.blocks:
        body = []
        for source in group:
            row = source.instruction
            operands = list(row.operands)
            target = source.direct_target()
            if target is not None:
                operands[0] = (SYMBOL, branch_reference(target))
            if source.address in graph.loads:
                operands[4] = (SYMBOL, data_reference(graph.loads[source.address]))
            body.append(Row(row.opcode, source.address, tuple(operands), row.flags))
        rows.append(body)
    return rows


def compiled_rows(p, graph, blocks):
    symbols = {body[0].address: p.get(block + 0x70, "Q")[0] for body, block in zip(graph.blocks, blocks, strict=True)}
    data = {rva: p.reserve(0x30) for rva in sorted(set(graph.loads.values()))}
    return source_rows(graph, lambda target: p.symbolic_reference(symbols[target], 0),
                       lambda target: p.symbolic_reference(data[target], 0))


def join_controls(vendor, tables, *, recover=False, finish=None):
    # Visit every predecessor before the join while varying the stored predecessor order.
    edges = ((2, 1), (2,), (), ())
    results = {}
    for name, incoming in (("both", (0, 1, 2)), ("repeated", (1, 1, 2)), ("reversed", (2, 1, 0)),
                           ("one_definition", (0, 1)), ("seed_last", (1, 0))):
        p = ValueProbe(vendor)
        rows = ((), (p.row("MOV32rr", 10, "EAX", "ECX"), p.row("ADD64rr", 14, "R9", "R9", "RCX")),
                (p.row("MOV64rr", 20, "RAX", "RDX"), p.row("SUB64rr", 24, "R9", "R9", "RDX")),
                (p.row("ADC64rr", 30, "R11", "RAX", "R9"),))
        graph = tuple((3,) * incoming.count(b) + targets for b, targets in enumerate(edges))
        parents = ((), (0,), (0, 1), incoming)
        results[name] = compare_graph(p, tables, graph, parents, lambda _: rows, recover=recover, finish=finish)
    return results


def audit(dll, directory, tool, *, recover=False, finish=None):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    tables = llvm_lift_tables(tool)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    controls = join_controls(vendor, tables, recover=recover, finish=finish)
    variants, totals = {}, Counter()
    for label, loads, auto in (("scalar", 16, False), ("scalar_15", 15, False), ("auto", 16, True)):
        work = directory / label
        work.mkdir()
        raw, image, rvas, sizes = compile_image(work, loads, False, auto)
        for name in (("twice",) if label == "scalar_15" else ("twice", "saxpy")):
            p = ValueProbe(vendor)
            graph = decode_graph(tool, decoder, cs, image, rvas[name], sizes[name])
            result = compare_graph(p, tables, graph.successors, graph.predecessors, lambda blocks: compiled_rows(p, graph, blocks),
                                   recover=recover, finish=finish)
            totals.update(result["counts"])
            variants[label + "_" + name] = dict(source_pe_sha256=digest(raw), function_rva=rvas[name],
                                                  source_sha256=digest(image.get_data(rvas[name], sizes[name])), **result)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), compiled=variants, join_controls=controls)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
