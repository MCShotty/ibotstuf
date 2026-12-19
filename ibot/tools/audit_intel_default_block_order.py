"""Run the default Intel block ordering callback through both native strategies."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.block_order import ext_tsp_inputs, precise_tsp_order
from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, solve_ext_tsp
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_ext_tsp_graph import INPUT_RANGES, SUPPORT as GRAPH_SUPPORT
from .audit_intel_ext_tsp_inputs import NO_THREADS, ORDER as EXT_TSP, RANGES as INPUT_SUPPORT, SOLVER as EXT_SOLVER
from .audit_intel_ext_tsp_layout import READ_ONLY, SUPPORT as SOLVER_SUPPORT
from .audit_intel_ext_tsp_score import CONSTANTS, OPTIONS
from .audit_intel_function_data_emission import SHIMS as EMISSION_SERVICES
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_pipeline import MOV, RET
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE, InlineProfileLayoutProbe
from .audit_intel_layout_modes import BLOCK_TABLES, DEFAULT_BLOCK_MODE, DEFAULT_SMALL_THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe
from .audit_intel_x86_shortening import BUILDER, SUBTARGET, map_ranges


TABLES = {BLOCK_TABLES[DEFAULT_BLOCK_MODE]: (EXT_TSP, RELEASE), 0x1B6E260: (0x813500, 0x813BB0, 0x331AA0)}
RANGES = {
    "construct_default_ext_tsp_strategy": (0x330545, 0x330608),
    "allocate_and_initialize_reorder_context": (0x331900, 0x331A05),
    "destroy_reorder_context": (0x331AA0, 0x331AD4),
    "call_strategy_install_layout_and_release": (0x3306BD, 0x330716),
}
SUPPORT = ((0x331730, 0x331BD3), (0x282760, 0x282795), *INPUT_RANGES.values(), *INPUT_SUPPORT.values(),
           *GRAPH_SUPPORT.values(), *SOLVER_SUPPORT.values())


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x3305F9], 1) == BLOCK_TABLES[DEFAULT_BLOCK_MODE]
    assert instructions[0x3306CB].op_str == "qword ptr [rax]"
    assert instructions[0x3306F7].op_str == hex(INSTALL)
    for table, expected in TABLES.items():
        raw = struct.unpack(f"<{len(expected)}Q", read_rva(image, table, 8 * len(expected)))
        assert tuple(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in raw) == expected
    return dict(ranges=ranges, components=["layout-modes.json", "inline-profile-layout.json", "ext-tsp-pipeline.json", "inline-late-cfg.json"],
                synthetic_inputs=["conditional two-arm functions with decoded x86 instructions and supplied profiles",
                                  "local assembler state and simulated memory services"])


class DefaultBlockOrderProbe(InlineProfileLayoutProbe):
    heap_size = 0x40000
    max_allocation_size = 0x18000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        constants = (*READ_ONLY, *((address, address + length) for address, length in CONSTANTS))
        table_ranges = tuple((table, table + 8 * len(entries)) for table, entries in TABLES.items())
        map_ranges(self.machine, image, (*constants, *table_ranges), UC_PROT_READ, reuse_pages=True)
        for table, entries in TABLES.items():
            self.put(table, f"{len(entries)}Q", *entries)
        for page in {option.address & -0x1000 for option in OPTIONS.values()}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for name, option in OPTIONS.items():
            self.put(option.address, "I" if option.store == option.initializer else "d", getattr(DEFAULT_PARAMETERS, name))
        fill = EMISSION_SERVICES["zero"]
        self.machine.mem_write(fill, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=fill, end=fill)
        self.put(NO_THREADS, "B", 1)
        for worker in (EXT_TSP, EXT_SOLVER):
            self.machine.hook_add(UC_HOOK_CODE, self.record_layout_call, begin=worker, end=worker)

    def prepare_function(self, count, quality, samples=100):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.workers, self.locked = [], False
        self.context, self.mc_context, info, expressions = (self.reserve(n) for n in (0x480, 0x800, 0x40, 0x400))
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.mc_context + 0xB8, "Q", info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x400)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        caller = self.make_caller()
        labels = tuple(self.reserve(0x28) for _ in range(count))
        return self.setup_function(caller, labels, samples, quality), labels

    def prepare(self, count, right_hot, empty, quality):
        blocks, labels = self.prepare_function(count, quality)
        expression = self.reserve(0x20)
        self.put(expression, "B7xQQ", 2, 0, labels[1])
        branch = Row("JCC_1", 0x102, ((SYMBOL, expression), (IMMEDIATE, 5)))
        left, right, last = tuple(range(1, count - 1, 2)), tuple(range(2, count - 1, 2)), count - 1
        hot, cold = 90, 10
        left_count, right_count = (cold, hot) if right_hot else (hot, cold)
        self.add_edge(blocks[0], blocks[left[0]], left_count, 2)
        self.add_edge(blocks[0], blocks[right[0]], right_count, 3)
        counts = [100] * count
        instructions = [(MOV,)] * count
        instructions[0], instructions[last] = (MOV, branch), (RET,)
        empty_index = left[len(left) // 2] if empty else -1
        for arm, hits in ((left, left_count), (right, right_count)):
            for source, destination in zip(arm, (*arm[1:], last), strict=True):
                self.add_edge(blocks[source], blocks[destination], hits, 0)
                counts[source] = hits
                if source == empty_index:
                    instructions[source] = ()
        for ptr, code, hits in zip(blocks, instructions, counts, strict=True):
            self.put(ptr + 0x98, "Q", hits)
            self.write_block_code(ptr, code, 0)
        sizes = tuple(5 if i == 0 else 1 if i == last else 0 if i == empty_index else 3 for i in range(count))
        return self.describe_graph(blocks, ()), sizes, tuple(counts)


def profile_graph(rows):
    return Graph(0, tuple(Block(i, successors=tuple(Edge(dst, EdgeKind.TAKEN, hits, misses)
                          for dst, hits, misses in edges)) for i, (_, _, edges, _) in enumerate(rows)))


def compare(image):
    probe, encoder, fixups, padding = DefaultBlockOrderProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, right_hot, empty, quality in product((9, 10, 11, 12), (False, True), (False, True), (1.0, 0.75)):
        original, sizes, counts = probe.prepare(count, right_hot, empty, quality)
        graph = profile_graph(original)
        chosen, changed = probe.run_reorder(original, instruction_limit=8_000_000)
        if quality != 1.0:
            expected, calls, strategy = tuple(range(count)), [], "profile declined"
        elif count <= DEFAULT_SMALL_THRESHOLD:
            expected, calls, strategy = precise_tsp_order(graph), [SOLVE, INSTALL, RELEASE], "Precise TSP"
        else:
            expected = solve_ext_tsp(ext_tsp_inputs(graph, sizes, counts)).order
            calls, strategy = [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE], "ExtTSP"
        assert chosen == expected and probe.layout_calls == calls, (count, quality, chosen, expected, probe.layout_calls)
        compiled, survivors, alignments, removed = probe.repair_and_align(original)
        assert alignments == ((1, 0),) * len(compiled)
        body, blocks, _ = encode_inputs(compiled, encoder, probe.opcodes)
        encoded, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(cases=1, changed_layouts=changed, forwarded_blocks=removed, verified_targets=len(branches),
                      small_solver=strategy == "Precise TSP", large_solver=strategy == "ExtTSP", declined=not calls)
        digest.update(bytes(chosen) + len(encoded).to_bytes(4, "little") + encoded)
        if count in (10, 11) and quality == 1.0 and empty:
            witnesses.append(dict(blocks=count, right_arm_hot=right_hot, strategy=strategy, first_order=chosen,
                                  final_order=survivors, final_branches=branches))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
