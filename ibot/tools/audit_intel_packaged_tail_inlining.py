"""Replay the original inliner on two packaged numerical functions with measured tail transfers."""

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.inline_module import DirectTarget, TAIL_CALL_TAG, inline_decoded_calls
from ibot.reference.inline_traversal import InlineInstruction, inline_candidate_summary
from ibot.reference.llvm_split_replay import TRANSFER_SIZES
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_hfsort_graph import SUPPORT as GRAPH_SUPPORT
from .audit_intel_hfsort_layout import SUPPORT as HASH_SUPPORT
from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_interprocedural import NAMES
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_pass_multiblock import InlineMultiblockPassProbe
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_linked_scoring_pair import decoded_function
from .audit_intel_packaged_profiled_scopes import read_source, symbolize
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import ScoreTrace, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END, CallerTrace
from .audit_intel_profiled_tail_order import RVAS
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_split_profile_preparation import RANGES as CACHE_RANGES
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, map_ranges
from .llvm19_mc import build_encoder


class PackagedInliner(InlineMultiblockPassProbe):
    heap_size = 0x80000

    def __init__(self, image):
        super().__init__(image)
        # Copying eleven source blocks grows both the clone map and the function's label cache.
        growth = ((0x34A320, 0x34A3D2), GRAPH_SUPPORT["ceil_load_factor"],
                  CACHE_RANGES["allocate_and_rehash_block_caches"],
                  *(HASH_SUPPORT[key] for key in ("rehash_seen_clusters", "grow_seen_cluster_buckets", "free_bucket_storage")))
        map_ranges(self.machine, image, growth, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1753EF4, 0x1753F04),), UC_PROT_READ, reuse_pages=True)

    def prepare_module(self, source, visits, arcs, tagged, rvas, external=(), *, expression_bytes=0x4000,
                       edge_order=None, source_base=None):
        _, result = self.initialize_inliner(NAMES, True)
        self.mc_context, self.new_labels = EMIT_CONTEXT, []
        expressions = self.reserve(expression_bytes)
        self.put(EMIT_CONTEXT + 0xE8, '2Q', expressions, expressions + expression_bytes)
        self.put(result, 'Q', 1)
        base = self.image.OPTIONAL_HEADER.ImageBase if source_base is None else source_base
        addresses = tuple(base + rva for rva in rvas)
        self.register_function_tree(addresses)
        associations = (*range(len(rvas)), *(None for _ in external))
        public = write_profile_call_symbols(self, self.context, self.functions, associations)
        symbol_addresses = (*addresses, *(base + rva for rva in external))
        self.put(TOP_DOWN, 'B', 0)
        self.put(BUILDER + 0x88, 'QI', 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, 'Q', stream)
        self.put(stream + 0x10, '3Q', buffer, buffer + 0x800, buffer)
        self.block_ids = {}
        for ordinal, (rva, owner, address) in enumerate(zip(rvas, self.functions, addresses, strict=True)):
            code = source[rva]
            labels = (public[ordinal], *(self.reserve(0x68) for _ in code[1:]))
            nodes = self.setup_function(owner, labels, visits[rva][0], 1.0)
            self.block_ids.update({ptr: (ordinal, i) for i, ptr in enumerate(nodes)})
            self.put(owner + 0x60, 'Q', address)
            self.put(owner + 0xF8, 'B', 1)
            heads = {b.offset: ptr for b, ptr in zip(code, nodes, strict=True)}
            symbols = dict(zip(symbol_addresses, public, strict=True))
            symbols.update({address + b.offset: label for b, label in zip(code, labels, strict=True)})
            bound = symbolize(self, (row for b in code for row in b.rows), symbols, tagged)
            for block, ptr in zip(code, nodes, strict=True):
                self.put(ptr + 0x80, 'I', block.offset)
                self.put(ptr + 0x98, 'Q', visits[rva][block.offset])
                self.write_block_code(ptr, [bound[r.address] for r in block.rows], 0)
                if edge_order is None:
                    for dst in block.successors:
                        self.add_edge(ptr, heads[dst], arcs[rva][block.offset, dst], 0)
            if edge_order is not None:
                for src, dst in edge_order[rva]:
                    self.add_edge(heads[src], heads[dst], arcs[rva][src, dst], 0)
        return result, public

    def run_prepared(self, rvas, result, public, *, instruction_budget=4_000_000):
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        returned = self.call(PASS, ((reg.UC_X86_REG_RCX, 0), (reg.UC_X86_REG_RDX, result),
                                    (reg.UC_X86_REG_R8, self.context)), count=instruction_budget)
        assert returned == result and self.get(result, 'Q') == (0,) and not self.locked
        graphs = {}
        for rva, owner in zip(rvas, self.functions, strict=True):
            owned = self.pointer_vector(owner + 0x3E0)
            assert owned == self.pointer_vector(owner + 0x410)
            assert tuple(self.get(b + 0xA0, '2I') for b in owned) == tuple((i, i) for i in range(len(owned)))
            graphs[rva] = self.describe_graph(owned, public)
        return graphs

    def run_pair(self, source, visits, arcs, tagged):
        result, public = self.prepare_module(source, visits, arcs, tagged, RVAS)
        return self.run_prepared(RVAS, result, public)


def read_pair(image, tool, opcodes):
    return {rva: read_source(image, rva, end, (), tool, opcodes, external_entries={CHILD})[0]
            for rva, end in ((CHILD, CHILD_END), (BEGIN, END))}


def measured_profiles(image, source):
    solver = ExtTSPLayoutProbe(image)
    caller, child = CallerTrace(image, source[BEGIN]), ScoreTrace(source[CHILD])
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=BEGIN, end=END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=CHILD, end=CHILD_END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, child.observe, begin=CHILD, end=CHILD_END - 1)
    for eighths in solver_workloads(image, solver):
        assert caller.args is None and child.pending is None and caller.visits[0] == len(caller.calls)
        assert len(child.calls) == child.visits[0] == sum(caller.tail_counts.values())
        yield eighths, {BEGIN: caller.visits, CHILD: child.visits}, {BEGIN: caller.edges, CHILD: child.arcs}
        caller.clear()
        child.visits.clear()
        child.arcs.clear()
        child.calls.clear()


def instruction_descriptor(image, source):
    names, uses, _ = decode_aliases(image)
    stack = uses[names.index('RSP')]
    sizes = {r.address: len(r.encoded) for blocks in source.values() for b in blocks for r in b.rows}

    def describe(row):
        size = TRANSFER_SIZES[row.opcode] if row.opcode in TRANSFER_SIZES else sizes[row.location]
        return InlineInstruction(size, returns=row.opcode == 'RET64',
                                 tail=annotation_value(row, TAIL_CALL_TAG) is not None,
                                 calls=row.opcode.startswith('CALL'),
                                 accesses_stack_pointer=any(kind == REGISTER and value in stack for kind, value in row.operands))
    return describe


def decoded_pair(image, source, visits, arcs, tagged):
    functions = {}
    for rva in RVAS:
        blocks = source[rva]
        fn, _ = decoded_function(blocks, rva, image.OPTIONAL_HEADER.ImageBase, tuple(b.offset for b in blocks),
                                 visits[rva], arcs[rva], {})
        cleaned = tuple(replace(b, code=tuple(
            row._replace(operands=row.operands[:1])
            if annotation_value(row, TAIL_CALL_TAG) is not None and row.location not in tagged else row
            for row in b.code)) for b in fn.blocks)
        functions[rva] = replace(fn, blocks=cleaned)
    return functions


def graph_rows(fn, source_rvas=RVAS):
    indices = {b.label: i for i, b in enumerate(fn.blocks)}
    symbols = {rva: ('source', i) for i, rva in enumerate(source_rvas)}
    symbols.update(indices)
    incoming = [[] for _ in fn.blocks]
    result = []
    for i, b in enumerate(fn.blocks):
        rows = tuple(Row(r.opcode, r.location, tuple((kind, symbols[value] if kind == SYMBOL else value)
                                                    for kind, value in r.operands), r.flags) for r in b.code)
        edges = tuple((indices[e.target], e.samples, e.misses) for e in b.successors)
        for dst, _, _ in edges:
            incoming[dst].append(i)
        result.append((b.count, rows, edges))
    return tuple((*row, tuple(preds)) for row, preds in zip(result, incoming, strict=True))


def graph_digest(graph):
    return hashlib.sha256(json.dumps(graph, separators=(',', ':')).encode()).hexdigest()


def compare(image, tool):
    probe = PackagedInliner(image)
    source = read_pair(image, tool, probe.opcodes)
    describe = instruction_descriptor(image, source)
    tail_sites = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    symbols = {rva: DirectTarget(rva) for rva in RVAS}
    caller_va = image.OPTIONAL_HEADER.ImageBase + BEGIN
    cases = []
    for eighths, visits, arcs in measured_profiles(image, source):
        for tagged in (tail_sites, set()):
            functions = decoded_pair(image, source, visits, arcs, tagged)
            actual = probe.run_pair(source, visits, arcs, tagged)
            result = inline_decoded_calls(functions, symbols, describe)
            ordinals = {(a, b.label): (i, j) for i, a in enumerate(RVAS)
                        for j, b in enumerate(result.functions[a].blocks)}
            assert tuple(RVAS[i] for i in probe.function_order) == result.order
            assert probe.pops == [ordinals[key] for key in result.heap_pops]
            calls = [(ordinals[s.caller, s.block], s.location, RVAS.index(s.callee)) for s in result.clones]
            assert probe.clones == calls
            assert probe.stats == (sum(s.charged_count for s in result.clones), 0, len(calls),
                                   len({s.caller for s in result.clones}), sum(s.size_change for s in result.clones))
            assert probe.stats[0] == (visits[CHILD][0] if tagged else 0)
            for module, observed in ((functions, probe.before), (result.functions, probe.after)):
                summaries = tuple(inline_candidate_summary([[describe(row) for row in b.code] for b in module[a].blocks],
                                                           admitted=True, inline_non_leaf=False) for a in RVAS)
                assert summaries == observed, (summaries, observed)
            for rva, owner in zip(RVAS, probe.functions, strict=True):
                fn = result.functions[rva]
                assert fn.count == probe.get(owner + 0x1A8, 'Q')[0]
                assert tuple(b.label for b in fn.blocks) == fn.layout
                assert graph_rows(fn) == actual[rva], (eighths, rva)
            caller = actual[BEGIN]
            remaining = [r.location - caller_va for _, rows, _, _ in caller for r in rows if r.location in tail_sites]
            copies = [dict(caller_offset=s.location - caller_va, charged=s.charged_count) for s in result.clones]
            assert {c['caller_offset'] for c in copies} == {b.rows[-1].address - caller_va for b in source[BEGIN]
                                                             if b.rows[-1].address in tagged and visits[BEGIN][b.offset]}
            cases.append(dict(taken_eighths=eighths, tagged=bool(tagged), caller_entries=visits[BEGIN][0],
                              child_entries=visits[CHILD][0], clones=copies, surviving_jump_offsets=remaining,
                              remaining_child_entries=result.functions[CHILD].count,
                              caller_size_estimate=probe.after[1][0], caller_blocks=len(caller),
                              caller_instructions=sum(len(rows) for _, rows, _, _ in caller),
                              caller_returns=sum(r.opcode == 'RET64' for _, rows, _, _ in caller for r in rows),
                              graph_sha256={str(rva): graph_digest(actual[rva]) for rva in RVAS}))
    return dict(sha256=REFERENCE_SHA256, rvas=RVAS, cases=cases,
                scope=['Measured block and edge counts from five executions of the packaged layout solver',
                       'Two admitted functions in original block order at the default inliner',
                       'Matched native candidate sizes, scheduling, clone charges, surviving instructions, '
                       'local and external branch symbols, ordered edges, predecessors and remaining profiles',
                       'Control clears the tail markers while preserving both jump instructions and their symbols'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
