"""Trace calls to excluded source functions through Intel's original inliner."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R14

from ibot.reference.profile_records import BRANCH
from .audit_intel_function_admission_execution import compare as compare_admission
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_pass_multiblock import InlineMultiblockPassProbe
from .audit_intel_inline_pipeline import NAMES, TAGS
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import COUNT_NAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_shortening import BUILDER


LOOKUP_RETURN = 0x3672B5
RANGES = {"resolve_direct_callee_and_skip_an_unmapped_target": (0x36729C, 0x3672C1)}


def observe(path, image):
    nodes, ranges = observe_instruction_ranges(path, image, RANGES)
    assert nodes[0x3672B0].op_str == "0x2ffc00"
    assert nodes[LOOKUP_RETURN].op_str == "r13, rax"
    assert nodes[0x3672B8].op_str == "rax, rax"
    assert nodes[0x3672BB].op_str == "0x367772" and nodes[0x3672BB].mnemonic == "je"
    return ranges


class ExcludedCalleeProbe(InlineMultiblockPassProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.record_lookup, begin=LOOKUP_RETURN, end=LOOKUP_RETURN)
        self.totals, self.witnesses = Counter(), []

    def record_lookup(self, uc, address, size, data):
        instruction = uc.reg_read(UC_X86_REG_R14)
        site, = self.get(instruction + 8, "Q")
        self.lookups.append((site, uc.reg_read(UC_X86_REG_RAX)))

    def replay(self, source, profile, branch_data, callee, top_down):
        _, result = self.initialize_inliner(tuple(addr for addr, _, _ in NAMES), cascade=True)
        self.put(result, "Q", 1)
        self.new_labels, self.lookups = [], []
        self.register_function_tree((BASES[0] + source[0].address,))
        # The source symbol exists without a translated function association.
        symbols = write_profile_call_symbols(self, self.context, self.functions, (None,))
        self.put(symbols[0] + 0x18, "Q", BASES[0] + callee)
        self.put(TOP_DOWN, "B", int(top_down))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        caller, = self.functions
        labels = tuple(self.reserve(0x28) for _ in source)
        blocks = self.setup_function(caller, labels, max(profile["block_counts"]), 1.0)
        self.block_ids = {block: (0, index) for index, block in enumerate(blocks)}
        self.put(caller + 0xF8, "B", 1)
        target_symbols = {block.address: label for block, label in zip(source, labels, strict=True)}
        target_symbols[callee] = symbols[0]
        edges = {(src, dst): count for src, dst, count in profile["edge_counts"]}
        transfers = {(src, dst): (count, miss) for _, _, src, dst, count, miss in BRANCH.iter_unpack(branch_data)}
        block_indices = {block.address: i for i, block in enumerate(source)}
        call, = (row for block in source for row in block.rows if row.opcode == "CALL64pcrel32")
        call_count, _ = transfers[call.location, callee]
        assert call_count > 0
        count_owner = self.reserve(16)
        self.put(count_owner + 8, "Q", call_count)
        count_annotation = (MARKER, 0), (IMMEDIATE, (TAGS[COUNT_NAME] << 56) | count_owner)
        for i, (decoded, block, count) in enumerate(zip(source, blocks, profile["block_counts"], strict=True)):
            code = []
            for row in decoded.rows:
                operands = []
                for kind, operand in row.operands:
                    if kind == SYMBOL:
                        expression = self.reserve(0x20)
                        self.put(expression, "B7xQQ", 2, 0, target_symbols[operand])
                        operand = expression
                    operands.append((kind, operand))
                if row == call:
                    operands.extend(count_annotation)
                code.append(row._replace(operands=tuple(operands)))
            self.write_block_code(block, code, 0)
            self.put(block + 0x98, "Q", count)
            for target in decoded.successors:
                j = block_indices[target]
                self.add_edge(block, blocks[j], edges[i, j], transfers.get((decoded.rows[-1].location, target), (0, 0))[1])

        before = self.describe_graph(blocks, symbols)
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        returned = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)),
                             count=1_000_000)
        assert returned == result and self.get(result, "Q") == (0,) and not self.locked
        assert self.function_order == [0] and not self.graph[-1]
        assert self.lookups == [(call.location, 0)] and not self.clones and self.stats[:4] == (0, 0, 0, 0)
        assert blocks == self.pointer_vector(caller + 0x3E0) == self.pointer_vector(caller + 0x410)
        after = self.describe_graph(blocks, symbols)
        assert after == before
        rewritten = []
        for decoded, (_, rows, successors, _) in zip(source, after, strict=True):
            code = []
            for row in rows:
                operands = row.operands
                if row.opcode == "CALL64pcrel32":
                    symbol, *annotations = operands
                    assert symbol == (SYMBOL, ("source", 0)) and tuple(annotations) == count_annotation
                    operands = ((SYMBOL, callee),)
                else:
                    operands = tuple((kind, source[value].address if kind == SYMBOL else value) for kind, value in operands)
                code.append(row._replace(operands=operands))
            rewritten.append(decoded._replace(rows=tuple(code), successors=tuple(source[i].address for i, _, _ in successors)))
        assert tuple(rewritten) == source
        self.totals.update(passes=1, preserved_calls=len(self.lookups), function_visits=len(self.function_order),
                           profiled_call_count=call_count)
        if len(self.witnesses) < 4:
            self.witnesses.append(dict(top_down=top_down, site=call.location, original_target=callee,
                                       profile_count=call_count, candidate=self.lookups[0][1], clone_count=len(self.clones)))
        return tuple(rewritten)


def compare(image):
    inliner = ExcludedCalleeProbe(image)
    admission = compare_admission(image, preserve_source_call=inliner.replay)
    assert inliner.totals["passes"] == inliner.totals["preserved_calls"] == admission["totals"]["calls_into_source"] == 64
    return dict(inliner=dict(inliner.totals), witnesses=inliner.witnesses, pipeline=admission)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["function-admission-execution.json", "profiled-inliner-execution.json"],
                  fixtures=["decoded CFGs and surviving index copied into the native inliner context",
                            "the excluded callee's original symbol and raw call count",
                            "inliner output adapted to the native writer"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
