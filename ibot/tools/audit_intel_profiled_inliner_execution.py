"""Trace raw profiles through Intel's inliner decision and native module output."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_order import ProfiledFunction
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import CALLEE_NOP, CALLER_EXIT, CALLER_NOP, EXIT_BODY, expected_graph
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_pass_multiblock import InlineMultiblockPassProbe
from .audit_intel_inline_pipeline import NAMES, TAGS
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import COUNT_NAME
from .audit_intel_module_layout import ModuleLayoutProbe
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_module_execution import write_inlined_module
from .audit_intel_optimized_static_execution import BASES, execute
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_module_execution import (
    CALLEE_RVA, CALLER, TEXT_RVA, RawModuleProfileProbe, attach_profile, branch_records, verify_profile_addresses,
)
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EMIT_CONTEXT, EmissionProbe
from .audit_intel_x86_shortening import BUILDER
from .audit_package_block_counts import BlockCountProbe


class ProfiledInlinerProbe(InlineMultiblockPassProbe):
    def run_profiled(self, prefix, top_down, caller_count, call_count, callee_entry, edges, profile, *, decoded=None):
        _, result = self.initialize_inliner(tuple(addr for addr, _, _ in NAMES), cascade=True)
        self.put(result, "Q", 1)
        self.mc_context = EMIT_CONTEXT
        expressions = self.reserve(0x1800)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", expressions, expressions + 0x1800)
        self.new_labels = []
        self.register_function_tree((BASES[0] + CALLER, BASES[0] + CALLEE_RVA))
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1))
        self.put(TOP_DOWN, "B", int(top_down))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        caller, callee = self.functions
        caller_labels = tuple(self.reserve(0x28) for _ in range(2))
        callee_labels = tuple(self.reserve(0x28) for _ in range(3))
        source, continuation = self.setup_function(caller, caller_labels, caller_count, 1.0)
        head, taken, fallthrough = self.setup_function(callee, callee_labels, callee_entry, 1.0)
        self.put(caller + 0xF8, "B", 1)
        self.put(callee + 0xF8, "B", 1)
        self.block_ids = {block: (owner, i) for owner, group in enumerate(((source, continuation), (head, taken, fallthrough)))
                          for i, block in enumerate(group)}
        for block, count in zip((source, continuation, head, taken, fallthrough),
                                (call_count, profile.continuation_count, callee_entry, *profile.arm_counts), strict=True):
            self.put(block + 0x98, "Q", count)

        call_expression, branch_expression, owner = self.reserve(0x20), self.reserve(0x20), self.reserve(0x10)
        self.put(call_expression, "B7xQQ", 2, 0, symbols[1])
        self.put(branch_expression, "B7xQQ", 2, 0, callee_labels[1])
        self.put(owner + 8, "Q", call_count)
        call_operands = ((SYMBOL, call_expression), (MARKER, 0), (IMMEDIATE, (TAGS[COUNT_NAME] << 56) | owner))
        if decoded is None:
            call = Row("CALL64pcrel32", CALLER + prefix, call_operands)
            branch = Row("JCC_1", 0x301, ((SYMBOL, branch_expression), (IMMEDIATE, 5)))
            program = ((CALLER_NOP,) * prefix + (call,), (CALLER_EXIT,), (CALLEE_NOP, branch), EXIT_BODY, EXIT_BODY[-1:])
        else:
            source_code, continuation_code, head_code, taken_code, fallthrough_code = decoded
            call = source_code[-1]
            assert call.opcode == "CALL64pcrel32" and call.location == CALLER + prefix
            branch = head_code[-1]
            assert branch.opcode == "JCC_1" and branch.operands[0][0] == SYMBOL
            program = ((*source_code[:-1], call._replace(operands=call_operands)), continuation_code,
                       (*head_code[:-1], branch._replace(operands=((SYMBOL, branch_expression), *branch.operands[1:]))),
                       taken_code, fallthrough_code)
        for block, code, spare in zip((source, continuation, head, taken, fallthrough), program, (3, 0, 0, 0, 0), strict=True):
            self.write_block_code(block, code, spare)
        self.add_edge(source, continuation, *profile.continuation_edge)
        for block, count, miss in zip((taken, fallthrough), edges, profile.edge_misses, strict=True):
            self.add_edge(head, block, count, miss)
        original = self.describe_graph((source, continuation), symbols)

        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        accepted = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)),
                             count=1_000_000)
        assert accepted == result and self.get(result, "Q") == (0,) and not self.locked
        assert tuple(self.function_order) == ((1, 0) if top_down else (0, 1))
        blocks = self.pointer_vector(caller + 0x3E0)
        assert blocks == self.pointer_vector(caller + 0x410)
        graph = self.describe_graph(blocks, symbols)
        remaining, = self.get(callee + 0x1A8, "Q")
        if call_count:
            expected, _, _, _ = expected_graph("reuse", False, 1.0, 1.0, call_count, callee_entry, edges, profile)
            first = (expected[0][0], (CALLER_NOP,) * prefix + expected[0][1][1:], *expected[0][2:])
            expected = (first, *expected[1:])
            if decoded is None:
                assert graph == expected, (graph, expected)
            else:
                for (count, instructions, successors, predecessors), (hits, specs, targets, sources) in zip(graph, expected, strict=True):
                    assert (count, successors, predecessors) == (hits, targets, sources)
                    assert tuple(row._replace(location=0) for row in instructions) == tuple(row._replace(location=0) for row in specs)
            assert self.clones == [((0, 0), CALLER + prefix, 1)]
            assert self.stats[:4] == (call_count, call_count, 1, 1) and remaining == callee_entry - call_count
        else:
            assert graph == original and not self.clones and self.stats[:4] == (0, 0, 0, 0) and remaining == callee_entry
        return graph, remaining


def compare(image):
    raw, blocks = RawModuleProfileProbe(image), BlockCountProbe(image)
    inliner, optimizer, encoder = ProfiledInlinerProbe(image), ModuleLayoutProbe(image), EmissionProbe(image)
    writer = ModuleRelocationWriter(image, optimizer.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    addresses = tuple(BASES[0] + TEXT_RVA + offset for offset in SOURCE_OFFSETS)
    optimizer.addresses = addresses
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for count, weight, shared, favor_taken, prefix, top_down in product(
        (0, 300, 1500), (0, 300), (False, True), (False, True), (1, 9), (False, True),
    ):
        if weight > count or not (count or shared):
            continue
        pad = 7
        baseline, original_extents = original_module(prefix, pad)
        verify_profile_addresses(decoder, baseline, prefix, pad)
        records = branch_records(prefix, pad, count, weight, max(1, count // 2) if shared else 0, favor_taken, shared)
        counts, edge_counts, call_weight, call_count, profile = attach_profile(raw, blocks, records, original_extents, prefix, pad)
        graph, remaining = inliner.run_profiled(prefix, top_down, counts[0][0], call_count, counts[-1][1], edge_counts, profile)
        totals.update(inliner_runs=1, visits=len(inliner.function_order), accepted_calls=len(inliner.clones),
                      declined_calls=not bool(inliner.clones), input_records=len(records))
        digest.update(repr((graph, remaining, inliner.stats, inliner.function_order)).encode("ascii"))
        if not inliner.clones:
            continue
        rows = tuple(ProfiledFunction(addr, None, counts[i][0], 1.0) for i, addr in enumerate(addresses))
        optimizer.restore_inlined_caller(graph, counts[0][0])
        optimized = write_inlined_module(optimizer, writer, encoder, graph, rows, call_weight, pad)
        translated = optimized.image
        output, _, static_rva, image_hash = write_linked_image(
            pe_writer, decoder, translated, baseline, original_extents, entry_offset=SOURCE_OFFSETS[1],
        )
        for i, zero, base in product(range(3), (False, True), BASES):
            inputs = dict(zero_flag=zero, accumulator=0x123456789ABCDEF, argument=19)
            start = translated.metadata[addresses[i], 0][0]
            assert execute(output, base + static_rva, entry_offset=start, **inputs) == execute(
                baseline, base + TEXT_RVA, entry_offset=SOURCE_OFFSETS[i], **inputs,
            )
            totals["execution_pairs"] += 1
        totals.update(images=1, fixups=len(translated.fixups), function_extents=len(translated.metadata))
        digest.update(bytes.fromhex(image_hash))
        if shared and prefix == 9 and top_down and weight == 0:
            witnesses.append(dict(caller_count=count, remaining_callee_count=remaining, inliner_order=inliner.function_order,
                                  block_order=optimized.block_order, statistics=inliner.stats, file_sha256=image_hash))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, components=["inline-pass-multiblock.json", "profiled-module-execution.json"],
                  fixtures=["constructed profile records on a decoded caller and callee", "native inliner decision and scheduling",
                            "decoded graph copied into the following optimizer context", "native PE writer and in-memory execution"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
