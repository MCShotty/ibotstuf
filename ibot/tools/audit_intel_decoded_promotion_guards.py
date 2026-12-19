"""Run selected profile targets through Intel's indirect call guard and CFG workers."""

import argparse
from collections import Counter
from dataclasses import astuple
import hashlib
import json
from pathlib import Path

import pefile

from ibot.reference.profile_records import U64_MAX
from ibot.reference.promotion import ProfiledEdge, TargetProfile, fix_call_promotion_layout
from .audit_intel_decoded_call_promotion import FORMS, compare as compare_selection
from .audit_intel_icp_call_cfg import EXISTING_TARGET, CallCfgProbe
from .audit_intel_icp_index_vector import DESTINATIONS, OPERANDS, REGISTER, SOURCE
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL, SECOND_SYMBOL
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_icp_source_rewrite import RewriteProbe, located, with_offset
from .audit_intel_icp_target_vector import R10, R11, TargetVectorProbe, compare_blocks
from .audit_intel_inline_heap import IntelHeap, compare_pop_order
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_shortening import OPCODE_COUNT


class GuardReplay:
    def __init__(self, image, *, on_rewrite=None, builder=None, continuation_profile=(17, 4)):
        self.builder = TargetVectorProbe(image) if builder is None else builder
        self.rewriter = RewriteProbe(image)
        self.cfg = CallCfgProbe(image)
        self.heap = IntelHeap(image)
        self.opcodes = {self.builder.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()
        self.on_rewrite = on_rewrite
        self.continuation_profile = continuation_profile

    def rewrite(self, decoded, source, built):
        offset = decoded.address - FUNCTION_ADDRESS
        generated = tuple((label, tuple((self.opcodes[name], tuple((kind, value & U64_MAX) for kind, value in operands))
                                        for name, _, _, operands in instructions)) for label, instructions in built)
        suffix = ((self.opcodes["RET64"], ()),)
        first, inserted, body = self.rewriter.rewrite("call", (), suffix, offset, 0, transfer=source, generated=generated)
        expected = [located(with_offset(rows, offset), 0x900 + 0x10 * i) for i, rows in enumerate(body)]
        expected[-1] += located(suffix, 0x101)
        assert (first, *inserted) == tuple(expected), (first, inserted, expected)
        return (first, *inserted)

    def replay(self, decoded, opcode, operands, block_count, candidates, admitted):
        symbols = {FIRST_SYMBOL: DESTINATIONS, SECOND_SYMBOL: DESTINATIONS + 0x40, 0: 0}
        targets = tuple((symbols[row.symbol], row.address) for row in admitted)
        profiles = tuple(TargetProfile(row.count, row.misses) for row in candidates)
        self.builder.put_instruction(SOURCE, OPERANDS, opcode, 0, decoded.address, operands)
        used = {register for kind, register in operands if kind == REGISTER}
        scratch_exhausted = {R10, R11} <= used
        source = opcode, tuple((kind, value & U64_MAX) for kind, value in operands)
        for relative in (False, True):
            self.totals["builder_runs"] += 1
            built = self.builder.run_targets(targets, (), relative)
            if scratch_exhausted:
                assert not built and not self.builder.labels and not self.builder.annotation_values
                self.totals["scratch_exhausted"] += 1
                self.witnesses.setdefault("occupied_scratch_registers", dict(source=decoded, selected=len(targets)))
                continue
            checked = compare_blocks(self.builder, built, targets, operands, (), tail=False, relative=relative, location=decoded.address)
            rewritten = self.rewrite(decoded, source, built)
            generated = tuple(range(1, len(rewritten)))
            actual = self.cfg.layout(block_count, profiles, generated, False, continuation_profile=self.continuation_profile)
            expected = fix_call_promotion_layout(0, block_count, profiles, generated)
            assert (actual.inserted_blocks, actual.block_counts, actual.continuation) == (
                expected.inserted_blocks, expected.block_counts, expected.continuation,
            )
            existing = () if self.continuation_profile is None else (ProfiledEdge(actual.continuation, EXISTING_TARGET, *self.continuation_profile),)
            assert actual.added_edges == (*existing, *expected.added_edges)
            if self.on_rewrite is not None:
                self.on_rewrite(decoded, self.builder, built, rewritten, actual, admitted, relative)
            counts = dict(zip(actual.inserted_blocks, actual.block_counts, strict=True))
            counts[0] = block_count
            pops = compare_pop_order(self.heap, (0, *actual.inserted_blocks), counts)
            fallback = counts[2 * len(targets)]
            self.totals.update(rewrites=1, generated_blocks=len(generated), direct_calls=sum(bool(symbol) for symbol, _ in targets),
                               numeric_calls=sum(not symbol for symbol, _ in targets), fallback_blocks=1,
                               cfg_edges=len(actual.added_edges), heap_pops=len(pops))
            self.digest.update(repr((decoded, targets, rewritten, actual, pops)).encode("ascii"))
            source_kind = "register" if opcode == 0x455 else "memory"
            target_kind = "symbol" if targets[0][0] else "numeric"
            name = f"{source_kind}_{target_kind}_{checked['scratch']}_{relative}"
            self.witnesses.setdefault(name, dict(source=decoded, relativized=relative, targets=[astuple(row) for row in admitted],
                                                 **checked, fallback_count=fallback, inserted=actual.inserted_blocks,
                                                 counts=actual.block_counts, heap_order=pops))


def compare(image):
    replay = GuardReplay(image)
    selection = compare_selection(image, forms=(*FORMS, "41ffd2", "43ff54daa0"), on_selection=replay.replay)
    assert replay.totals["builder_runs"] == replay.totals["rewrites"] + replay.totals["scratch_exhausted"]
    return dict(guards=dict(replay.totals), result_sha256=replay.digest.hexdigest(), witnesses=replay.witnesses,
                selection=selection)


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
    result = dict(sha256=digest, components=["decoded-call-promotion.json", "icp-target-vector.json", "icp-source-rewrite.json",
                                             "icp-call-cfg.json", "inline-heap.json"],
                  fixtures=["source and builder instruction vectors copied between isolated native probes",
                            "translated and original target symbol identities supplied to guard builder",
                            "the CFG probe supplies an existing continuation edge with Count 17 and Miss 4"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
