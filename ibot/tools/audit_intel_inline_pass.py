"""Replay the original AngelFire inliner from pass entry through cleanup."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R13, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_hfsort_layout import SUPPORT as GRAPH_SUPPORT
from .audit_intel_inline_call_graph import BUILD, InlineCallGraphProbe
from .audit_intel_inline_interprocedural import NAMES, compare_schedule, write_call_chain
from .audit_intel_inline_pipeline import MOV, NOOP, RET
from .audit_intel_inline_schedule import NativeInlineScheduling, SCHEDULE, STOP, TOP_DOWN
from .audit_intel_inline_tail_clone import install_native_tail_clone
from .audit_intel_inline_traversal import ALLOW_TAIL, WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_shortening import BUILDER, map_ranges


PASS, INITIALIZE, DRIVER = 0x3657C0, 0x3660F0, 0x367830
RANGES = {
    "original_inline_pass_entry": (PASS, 0x3658AB),
    "initialize_inline_pass_state": (INITIALIZE, 0x3662C8),
    "run_inline_pass": (DRIVER, 0x36815A),
    "move_built_call_graph": (0x365D30, 0x36602F),
    "destroy_call_graph_nodes": (0x3658B0, 0x36593F),
    "find_or_insert_inline_candidate": (0x3691E0, 0x369496),
    "finish_call_graph_storage": (0x179500, 0x1795B3),
    "release_graph_function_index": (0x76CF0, 0x76E65),
    "release_graph_arc_index": (0x179040, 0x1791B5),
    "release_graph_nodes": (0x179220, 0x17938A),
    "write_summary_number": (0x2C0150, 0x2C016D),
    "write_summary_text": (0x2C0590, 0x2C0693),
    "append_summary_data": (0x2C1100, 0x2C118C),
    "write_unsigned_number": (0x2BD4E0, 0x2BD4F3),
    "format_unsigned_number": (0x2BDC50, 0x2BDDAB),
    "format_short_unsigned_number": (0x2BDDB0, 0x2BDEF0),
    "release_bucket_storage": GRAPH_SUPPORT["free_bucket_storage"],
}
LOG_DATA = (
    (0x1FA7900, 0x1FA7913), (0x1FA65B8, 0x1FA65C7), (0x1FAB108, 0x1FAB114), (0x1FAB0E8, 0x1FAB102),
    (0x1FA78B0, 0x1FA78CA), (0x1FA5A60, 0x1FA5A7E), (0x1FAB138, 0x1FAB160),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in (
        (0x3657DB, INITIALIZE), (0x3657E9, DRIVER), (0x3661B8, 0x366050), (0x3661C7, 0x366050),
        (0x3678A5, BUILD), (0x3678B1, 0x365D30), (0x36797B, 0x368190),
        (0x36799B, 0x3691E0), (0x367E12, WORKER),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == ("call", f"{target:#x}"), hex(site)
    return dict(ranges=ranges, log_data=[hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in LOG_DATA],
                audited_components=["inline-interprocedural.json", "inline-call-graph.json"],
                fixtures=["decoded functions, counts, symbols and annotations", "assembler context, output stream and allocation services"])


class InlinePassProbe(NativeInlineScheduling, InlineCallGraphProbe):
    max_allocation_size = 0x8000

    def __init__(self, image):
        super().__init__(image)
        self.install_inline_schedule(image)
        install_native_tail_clone(self, image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, LOG_DATA, UC_PROT_READ, reuse_pages=True)
        for address, callback in ((SCHEDULE, self.note_candidates), (WORKER, self.note_function), (STOP, self.note_summary)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def read_candidates(self, pass_state):
        sentinel, count = self.get(pass_state + 8, "2Q")
        current, = self.get(sentinel, "Q")
        rows = {}
        while current != sentinel:
            following, _, function, present, size, tail = self.get(current, "3QB3xIB")
            assert present == 1 and len(rows) < count
            rows[function] = (size, bool(tail))
            current = following
        assert len(rows) == count == len(self.functions)
        return tuple(rows[function] for function in self.functions)

    def note_candidates(self, uc, address, size, data):
        pass_state = uc.reg_read(UC_X86_REG_R13)
        self.before = self.read_candidates(pass_state)
        self.graph = self.read_graph(pass_state + 0x40)

    def note_function(self, uc, address, size, data):
        self.function_order.append(self.functions.index(uc.reg_read(UC_X86_REG_RDX)))

    def note_summary(self, uc, address, size, data):
        pass_state = uc.reg_read(UC_X86_REG_R13)
        self.after = self.read_candidates(pass_state)
        self.stats = tuple(self.get(pass_state + offset, "Q")[0] for offset in (0x100, 0x108, 0x110, 0x118, 0x120))

    def execute_pass(self, tail, counts, leaf, top_down, cascade, allow_tail):
        _, result = self.initialize_inliner(NAMES, cascade)
        self.put(result, "Q", 1)
        self.register_function_tree((0x400000, 0x401000, 0x402000))
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2))
        self.put(TOP_DOWN, "B", int(top_down))
        self.put(ALLOW_TAIL, "B", int(allow_tail))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        source, blocks = write_call_chain(self, symbols, tail, counts, leaf)
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        initial_allocations = set(self.allocations)
        returned = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, result),
                                    (UC_X86_REG_R8, self.context)), count=1_000_000)
        assert returned == result and self.get(result, "Q") == (0,) and not self.locked
        assert self.graph[0] == (0, 1, 2) and self.graph[2:4] == (((1,), (2,), ()), ((), (0,), (1,)))
        code_allocations = set()
        for block in blocks:
            begin, end = self.get(block, "2Q")
            code_allocations.add(begin)
            code_allocations.update(self.get(slot + 0x10, "Q")[0] for slot in range(begin, end, 32))
        assert set(self.allocations) - initial_allocations <= code_allocations
        code = tuple(self.read_block_code(block) for block in blocks)
        remaining = tuple(self.get(function + 0x1A8, "Q")[0] for function in self.functions)
        block_counts = tuple(self.get(block + 0x98, "Q")[0] for block in blocks)
        end, = self.get(stream + 0x20, "Q")
        output = bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")
        return source, (code, self.before, self.after, remaining, block_counts, self.function_order, self.clones, self.stats), output


def compare(image):
    probe = InlinePassProbe(image)
    totals, witnesses = Counter(), []
    for tail, counts, leaf, top_down, cascade, allow_tail in product(
        (False, True), ((20, 40, 11), (40, 30, 4), (10, UNKNOWN_COUNT, 11), (0, 40, 11)),
        ((RET,), (NOOP, MOV, RET)), (False, True), (False, True), (False, True),
    ):
        source, actual, output = probe.execute_pass(tail, counts, leaf, top_down, cascade, allow_tail)
        expected = compare_schedule(source, counts, top_down, cascade, allow_tail)
        assert actual == expected, (tail, counts, leaf, top_down, cascade, allow_tail, actual, expected)
        _, _, _, _, _, order, clones, stats = actual
        requested, annotated, sites, callers, _ = stats
        unique_callees = len({callee for _, _, callee in clones})
        expected_output = (
            f"IBOT-INFO: Inlined {sites} call sites in {callers} functions.\n"
            f"IBOT-INFO: Inlined {unique_callees} unique callee functions.\n"
            f"IBOT-INFO: Inlining saved {requested} (from BB execution count) or {annotated} (from call instruction profile) calls.\n"
        )
        assert output == expected_output
        totals.update(cases=1, call_graph_arcs=len(probe.graph[-1]), function_visits=len(order), clone_operations=len(clones),
                      changed_functions=stats[3], report_bytes=len(output))
        if counts == (20, 40, 11) and leaf == (RET,) and cascade and allow_tail:
            witnesses.append(dict(tail_site=tail, top_down_option=top_down, functions=order, calls=clones, report=output.rstrip()))
    return dict(comparisons=dict(totals), pass_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
