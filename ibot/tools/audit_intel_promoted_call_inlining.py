"""Pass repaired indirect-call promotion graphs into Intel's original inliner."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_decoded_call_promotion import MODULE_RVA, compare as compare_selection
from .audit_intel_decoded_promotion_guards import GuardReplay
from .audit_intel_guard_address_annotation import TAG, GuardAnnotationProbe
from .audit_intel_icp_index_vector import DESTINATIONS, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL, SECOND_SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_pass_multiblock import InlineMultiblockPassProbe
from .audit_intel_inline_pipeline import NAMES
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_promotion_guard_execution import INPUT_FORMS, TARGETS
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER


class PromotedInliningProbe(InlineMultiblockPassProbe):
    def __init__(self, image, on_inlined=None):
        super().__init__(image)
        self.register_ids = {name: index for index, name in enumerate(decode_aliases(image)[0])}
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()
        self.on_inlined = on_inlined

    def leaf(self, rva, mark):
        ecx, edx = ((REGISTER, self.register_ids[name]) for name in ("ECX", "EDX"))
        return (Row("MOV32ri", rva, (ecx, (IMMEDIATE, mark))),
                Row("XOR32rr", rva + 5, (edx, edx, edx)), Row("RET64", rva + 7))

    def setup(self, builder, built, rewritten, repair, admitted, top_down):
        _, result = self.initialize_inliner(tuple(addr for addr, _, _ in NAMES), True)
        self.mc_context = EMIT_CONTEXT
        expressions = self.reserve(0x1800)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", expressions, expressions + 0x1800)
        self.new_labels = []
        self.put(result, "Q", 1)
        self.put(TOP_DOWN, "B", int(top_down))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)

        target_rvas = tuple(TARGETS[row.symbol] for row in admitted)
        self.register_function_tree(tuple(BASES[0] + rva for rva in (MODULE_RVA, *target_rvas)))
        symbols = write_profile_call_symbols(self, self.context, self.functions, tuple(range(len(self.functions))))
        caller, *callees = self.functions
        for function in self.functions:
            self.put(function + 0xF8, "B", 1)
        order = (0, *repair.inserted_blocks)
        counts = dict(zip(repair.inserted_blocks, repair.block_counts, strict=True))
        counts[0] = counts[repair.continuation]
        labels = tuple(self.reserve(0x28) for _ in order)
        blocks = self.setup_function(caller, labels, counts[0], 1.0)
        by_id = dict(zip(order, blocks, strict=True))
        labels_by_symbol = {built[group][0]: label for group, label in zip(order, labels, strict=True)}
        known = {FIRST_SYMBOL: DESTINATIONS, SECOND_SYMBOL: DESTINATIONS + 0x40}
        labels_by_symbol.update((known[row.symbol], symbol) for row, symbol in zip(admitted, symbols[1:], strict=True))
        self.block_ids = {block: (0, ordinal) for ordinal, block in enumerate(blocks)}
        helpers = {}
        for owner, (function, rva, record) in enumerate(zip(callees, target_rvas, admitted, strict=True), 1):
            mark = 1 if record.symbol == FIRST_SYMBOL else 2
            body = self.leaf(rva, mark)
            helpers[owner] = body[:-1]
            leaf, = self.setup_function(function, (self.reserve(0x28),), record.count, 1.0)
            self.put(leaf + 0x98, "Q", record.count)
            self.write_block_code(leaf, body, 0)
            self.block_ids[leaf] = owner, 0
        for group, block in by_id.items():
            self.put(block + 0x98, "Q", counts[group])
            instructions = []
            for opcode, location, raw in rewritten[group]:
                operands = []
                for kind, value in raw:
                    if kind == SYMBOL:
                        symbol = builder.symbol_value((SYMBOL, value))
                        value = self.reserve(0x20)
                        self.put(value, "B7xQQ", 2, 0, labels_by_symbol[symbol])
                    elif kind == IMMEDIATE and value >> 56 == TAG:
                        old_owner = value & ((1 << 56) - 1)
                        owner = self.reserve(16)
                        self.put(owner, "QB", *builder.get(old_owner, "QB"))
                        value = (TAG << 56) | owner
                    operands.append((kind, value if value < 1 << 63 else value - (1 << 64)))
                instructions.append(Row(self.opcode_name(opcode), location, tuple(operands)))
            self.write_block_code(block, instructions, 2)
        for edge in repair.added_edges:
            self.add_edge(by_id[edge.source], by_id[edge.target], edge.count, edge.misses)
        return result, blocks, symbols, helpers

    def run_promoted(self, builder, built, rewritten, repair, admitted, top_down):
        result, blocks, symbols, helpers = self.setup(builder, built, rewritten, repair, admitted, top_down)
        before = self.describe_graph(blocks, symbols)
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        returned = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)),
                             count=1_000_000)
        assert returned == result and self.get(result, "Q") == (0,) and not self.locked
        assert set(self.graph[-1]) == {(0, owner) for owner in helpers}
        expected_order = list(range(len(self.functions)))
        assert self.function_order == (expected_order[::-1] if top_down else expected_order)
        caller = self.functions[0]
        assert blocks == self.pointer_vector(caller + 0x3E0) == self.pointer_vector(caller + 0x410)
        after = self.describe_graph(blocks, symbols)
        wanted, counts, fallback = [], {}, []
        for block, (count, code, edges, preds) in enumerate(before):
            replacement = []
            for row in code:
                if row.opcode == "CALL64pcrel32":
                    kind, (origin, owner) = row.operands[0]
                    assert kind == SYMBOL and origin == "source"
                    replacement.extend(helpers[owner])
                    counts[owner] = count
                    wanted.append(((0, block), row.location, owner))
                elif row.opcode in ("CALL64r", "CALL64m"):
                    fallback.append(row)
                    replacement.append(row)
                else:
                    replacement.append(row)
            assert after[block] == (count, tuple(replacement), edges, preds), (before[block], after[block])
        assert sorted(self.clones) == sorted(wanted) and len(self.clones) == len(admitted)
        assert len(fallback) == 1 and self.stats[:4] == (sum(counts.values()), 0, len(admitted), 1)
        for owner, (function, record) in enumerate(zip(self.functions[1:], admitted, strict=True), 1):
            assert self.get(function + 0x1A8, "Q") == (max(0, record.count - counts[owner]),)
        return after, tuple(counts[i] for i in helpers), fallback[0], symbols

    def replay(self, decoded, builder, built, rewritten, repair, admitted, relative):
        if any(not row.symbol for row in admitted):
            return
        for top_down in (False, True):
            graph, counts, fallback, symbols = self.run_promoted(builder, built, rewritten, repair, admitted, top_down)
            if self.on_inlined is not None:
                source_symbols = {symbol: TARGETS[row.symbol] for symbol, row in zip(symbols[1:], admitted, strict=True)}
                self.on_inlined(decoded, self, source_symbols, relative, top_down)
            self.totals.update(passes=1, clones=len(self.clones), retained_fallbacks=1, charged_samples=sum(counts),
                               call_graph_edges=len(self.graph[-1]), function_visits=len(self.function_order))
            self.digest.update(repr((decoded, graph, counts, self.function_order, self.stats)).encode("ascii"))
            key = f"{fallback.opcode}_{len(admitted)}_{relative}_{top_down}"
            self.witnesses.setdefault(key, dict(source=decoded, relative=relative, top_down=top_down,
                                               sites=self.clones, counts=counts, function_order=self.function_order,
                                               fallback=fallback.opcode, instruction_counts=[len(row[1]) for row in graph]))


def compare(image, *, on_inlined=None):
    inliner = PromotedInliningProbe(image, on_inlined)
    guard = GuardReplay(image, on_rewrite=inliner.replay, builder=GuardAnnotationProbe(image), continuation_profile=None)
    compare_selection(image, forms=INPUT_FORMS, on_selection=guard.replay)
    assert inliner.totals["clones"] == inliner.totals["call_graph_edges"]
    return dict(totals=dict(inliner.totals), result_sha256=inliner.digest.hexdigest(), witnesses=inliner.witnesses)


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
    result = dict(sha256=digest, components=["decoded-promotion-guards.json", "profiled-inliner-execution.json"],
                  fixtures=["native promoted instructions and CFG copied into the inliner context",
                            "admitted symbolic targets with supplied leaf function bodies",
                            "both absolute and RIP-relative guards and both inliner traversal options"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
