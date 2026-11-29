"""Replay native block and function ordering on the same decoded program."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.alignment import select_block_alignments
from ibot.reference.function_order import CallSample, FunctionNode, ProfiledFunction, normalize_call_graph
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe, ORIGINAL_BASE
from .audit_intel_function_order_pipeline import NativeFunctionOrderPipeline, verify_placement
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_call_graph import NativeCallGraphBuilder
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import InlineProfileLayoutProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_split_profile_call_graph import RANGES as CALL_RANGES, write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe
from .audit_intel_x86_shortening import BUILDER, SUBTARGET, map_ranges


ADDRESSES = tuple(ORIGINAL_BASE + 0x1000 + i * 0x1000 for i in range(3))
GRAPH_DEFAULTS = (1, 1, 0, 1, 1)
LOCK, UNLOCK = 0x3B5EB8, 0x3B5EC8
SUPPORT = (CALL_RANGES["find_function_for_symbol"], (0xA0CC0, 0xA0E7B))


class ModuleLayoutProbe(NativeFunctionOrderPipeline, NativeCallGraphBuilder, InlineProfileLayoutProbe):
    max_allocation_size = 0x8000
    addresses = ADDRESSES

    def __init__(self, image):
        super().__init__(image)
        self.install_call_graph_builder(image)
        self.install_function_order_pipeline(image)
        map_ranges(self.machine, image, (*SUPPORT, (LOCK, LOCK + 1), (UNLOCK, UNLOCK + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, callback in ((LOCK, self.lock_symbols), (UNLOCK, self.unlock_symbols)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def lock_symbols(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = True

    def unlock_symbols(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = False

    def make_caller(self):
        stride = 0x560
        tree = self.reserve((len(self.addresses) + 1) * stride)
        records = put_address_tree(self, tree, ((address, 0) for address in self.addresses), stride=stride)
        self.put(self.context + 0xB0, "2Q", tree, len(self.addresses))
        self.functions = tuple(records[address] for address in self.addresses)
        self.caller = self.functions[0]
        return self.caller

    def restore_inlined_caller(self, graph, count):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.workers = False, []
        self.context, self.mc_context, expressions, asm_info = (self.reserve(size) for size in (0x480, 0x800, 0x600, 0x40))
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        caller = self.make_caller()
        labels = tuple(self.reserve(0x28) for _ in graph)
        blocks = self.setup_function(caller, labels, count, 1.0)
        for block, (block_count, rows, edges, _) in zip(blocks, graph, strict=True):
            self.put(block + 0x98, "Q", block_count)
            decoded = []
            for row in rows:
                operands = []
                for kind, value in row.operands:
                    if kind == SYMBOL:
                        expression = self.reserve(0x20)
                        self.put(expression, "B7xQQ", 2, 0, labels[value])
                        value = expression
                    operands.append((kind, value))
                decoded.append(row._replace(operands=tuple(operands)))
            self.write_block_code(block, decoded, 0)
            for target, hits, misses in edges:
                self.add_edge(block, blocks[target], hits, misses)
        assert self.describe_graph(blocks, ()) == graph

    def prepare_companions(self, rows, edge_count, pad):
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2))
        self.function_symbols = symbols
        for i, function in enumerate(self.functions[1:], 1):
            label = self.reserve(0x28)
            block, = self.setup_function(function, (label,), rows[i].count, 1.0)
            self.put(block + 0x98, "Q", edge_count if i == 1 else rows[i].count)
            code = (Row("RET64", 40),)
            if i == 1:
                target = self.reserve(0x20)
                self.put(target, "B7xQQ", 2, 0, symbols[0])
                call = Row("CALL64pcrel32", 32, ((SYMBOL, target),))
                code = (Row("NOOP", 12),) * pad + (call, *code)
            self.write_block_code(block, code, 0)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        self.prepare_function_order(rows, (2, 2, 2))

    def order_module(self, inlined, encoder, writer, rows, edge_count, padding):
        self.prepare_companions(rows, edge_count, padding)
        nodes = (FunctionNode(measure_caller(inlined, self, encoder), rows[0].count),
                 FunctionNode(padding + 6, rows[1].count), FunctionNode(1, rows[2].count))
        graph = normalize_call_graph(nodes, (CallSample(1, 0, edge_count, padding),))
        clusters, placement = self.order_prepared(rows, GRAPH_DEFAULTS)
        emission = verify_placement(self, writer, (0, 1, 2), graph, rows, clusters, placement)
        return graph, clusters, placement, emission


def measure_caller(inlined, probe, encoder):
    size = 0
    for _, instructions, _, _ in inlined:
        for row in instructions:
            operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
            encoder.set_instruction(probe.opcodes[row.opcode], operands)
            data, _ = encoder.encode()
            size += len(data)
    return size


def prepare_caller_blocks(probe, inlined, encoder, function_count):
    final_graph, survivor_order, alignments, removed = probe.repair_and_align(inlined)
    body, blocks, profiles = encode_inputs(final_graph, encoder, probe.opcodes)
    decisions = select_block_alignments(profiles, function_count, 1.0, True)
    assert alignments == tuple(row or (1, 0) for row in decisions)
    blocks = tuple(block._replace(alignment=boundary, optional_alignment=bool(limit))
                   for block, (boundary, limit) in zip(blocks, alignments, strict=True))
    return body, blocks, survivor_order, removed


def finish_caller(probe, inlined, encoder, fixups, alignment, decoder, *, function_count, **emit_options):
    body, blocks, survivor_order, removed = prepare_caller_blocks(probe, inlined, encoder, function_count)
    binary, branches, pad_bytes = emit(blocks, body, fixups, alignment, decoder, **emit_options)
    return binary, branches, pad_bytes, survivor_order, removed


def compare(image):
    probe, writer = ModuleLayoutProbe(image), FunctionEmissionOrderProbe(image)
    encoder, fixups, alignment = EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    rows = tuple(ProfiledFunction(address, None, count, 1.0)
                 for address, count in zip(ADDRESSES, (100, 300, 1), strict=True))
    for profile, count, prefix, edge_count, padding in product(((30, 4), (4, 30)), (100, 9000), (1, 9, 16), (0, 300), (1, 7)):
        inlined = probe.inline_caller(count, prefix, profile)
        block_order, changed = probe.reorder(inlined)
        graph, clusters, placement, emission = probe.order_module(inlined, encoder, writer, rows, edge_count, padding)
        binary, branches, pad_bytes, survivor_order, removed = finish_caller(
            probe, inlined, encoder, fixups, alignment, decoder, function_count=rows[0].count,
        )
        totals.update(runs=1, block_reorders=changed, merged_functions=sum(len(cluster.functions) > 1 for cluster in clusters),
                      forwarded_blocks=removed, writer_records=len(emission.emitted), caller_branch_targets=len(branches),
                      caller_padding_bytes=pad_bytes)
        digest.update(repr((graph, block_order, survivor_order, clusters, placement, emission, binary)).encode("ascii"))
        if count == 9000 and prefix == 9 and padding == 7:
            examples.append(dict(edge_weight=edge_count, block_order=block_order, cluster_members=[c.functions for c in clusters],
                                 function_order=emission.emitted, branch_targets=branches))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, components=["inline-profile-layout.json", "function-order-pipeline.json", "inline-late-cfg.json"],
                  support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                  for start, end in SUPPORT},
                  synthetic_inputs=["three decoded functions and profile counts", "runtime allocation and locks",
                                    "writer context rebuilt from the output index handoff"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
