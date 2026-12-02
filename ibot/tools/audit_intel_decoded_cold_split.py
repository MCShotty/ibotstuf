"""Compare a size prediction from decoded caller instructions with Intel's profile2 measurements."""

import argparse
from collections import Counter
from functools import cache
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.guarded_block_layout import JCC, JMP
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_competing_scalar_fragments import padding
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_direct_call_profiles import CALLER
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def decoded_input(source, address=CALLER):
    owner = source.functions[address]
    owned = source.vector(owner + 0x3e0)
    layout = source.vector(owner + 0x410)
    labels = {b: source.owned.index(b) if address == CALLER else i for i, b in enumerate(owned)}
    symbols = {labels[b]: source.get(b + 0x70, "Q")[0] for b in owned}
    samples, quality = source.get(owner + 0x1a8, "Qf")
    blocks = []
    for b in owned:
        converted = []
        for row in source.read_block_code(b):
            operands = tuple((kind, source.get(value + 0x10, "Q")[0] if kind == SYMBOL else value)
                             for kind, value in row.operands)
            converted.append(Instruction(row.opcode, row.flags, row.location, operands))
        edges = source.pointer_vector(b + 0x28)
        weights, length = source.get(b + 0x38, "QI")
        assert len(edges) == length
        kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH) if len(edges) == 2 else (EdgeKind.FALLTHROUGH,) * len(edges)
        successors = tuple(Edge(labels[target], kind, *source.get(weights + i * 16, "2Q"))
                           for i, (target, kind) in enumerate(zip(edges, kinds, strict=True)))
        blocks.append(DecodedBlock(labels[b], tuple(converted), source.get(b + 0x98, "Q")[0], successors))
    function = DecodedFunction(labels[layout[0]], tuple(blocks), tuple(labels[b] for b in layout), samples,
                               profile_quality=quality)
    movable = {labels[b] for b in owned if source.get(b + 0xc0, "B")[0]}
    alignments = {labels[b]: source.get(b + 0x90, "2I") for b in owned}
    return function, movable, symbols, alignments


def fixed_instruction_size(source, encoder, cs):
    @cache
    def encoded_size(opcode, operands):
        encoder.set_instruction(source.opcodes[opcode], operands)
        data, fixup = encoder.encode()
        assert (fixup is not None) == (opcode == "CALL64pcrel32" or opcode in JCC or opcode in JMP)
        assert sum(ins.size for ins in cs.disasm(data, 0)) == len(data)
        return len(data)

    def size(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value)
                         for kind, value in row.operands[:prime_operand_count(row.operands)])
        return encoded_size(row.opcode, operands)

    return size


def compare_measurements(function, plan, actual):
    assert plan.retained == actual["retained"] and plan.fragments == tuple(actual["final_fragments"])
    assert function.layout == tuple(actual["final_order"])
    results = []
    for pred, native in zip(plan.measurements, actual["measured"], strict=True):
        assert (pred.hot, pred.cold, pred.ranges) == (native["hot"], native["cold"], native["block_ranges"])
        assert function.layout == tuple(native["block_order"])
        sections = dict(zip(function.layout, native["fragments"], strict=True))
        # The object streamer submits PC-relative relocations for the cross-section jumps.
        relocations = []
        for source, target, at, condition, width in pred.branches:
            if sections[source] != sections[target]:
                assert width == 4
                prefix = b"\xe9" if condition is None else bytes((0x0f, 0x80 + condition))
                relocations.append((sections[source], at, len(prefix), (prefix + b"\xfc\xff\xff\xff").hex()))
        native_relocations = [(r["section"], r["instruction_offset"], r["field"], r["encoding"])
                              for r in native["branch_relocations"]]
        assert all(r["kind"] == 136 for r in native["branch_relocations"])
        assert relocations == native_relocations
        results.append(dict(hot=pred.hot, cold=pred.cold, fragments=native["fragments"], ranges=pred.ranges,
                            branches=[b._asdict() for b in pred.branches], cross_section_fixups=relocations))
    return results


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    # With a conditional arm, extending the exit moves its branch target.
    # With the conditional move installed, the long transfer is the backedge.
    shapes = [(m, 0, 0, n, False) for m, n in product((0, 22_224), (0, 3, 4, 5, 6, 8))]
    shapes += [(0, 0, 120, n, a) for n, a in product((0, 1, 6, 12), (False, True))]
    shapes += [(22_224, n, 8, 0, a) for n, a in product((35, 36, 39, 60), (False, True))]
    for condition, (misses, loop_bytes, exit_bytes, nops, align) in product((4, 5), shapes):
        source, info = counted_module(image, decoder, regs, cs, condition, 10_000, bytes.fromhex(PAIRS[0][0]),
                                      "default", sampled_misses=misses, exit_nops=nops, exit_code=padding(exit_bytes),
                                      loop_code=padding(loop_bytes))
        dependency_pass(source)
        layout = source.vector(source.functions[CALLER] + 0x410)
        if align:
            boundaries = ((1, 0), (16, 7), (32, 0), (8, 2))
            for i, b in enumerate(layout):
                source.put(b + 0x90, "2I", *boundaries[i % len(boundaries)])

        fixed_size = fixed_instruction_size(source, encoder, cs)

        controls = ("source",)
        if condition == 4 and misses == loop_bytes == exit_bytes == nops == 0:
            controls += ("partial_quality", "unknown_block", "hot_blocks", "immovable_exit")
        for control in controls:
            block_counts = [source.get(b + 0x98, "Q")[0] for b in layout]
            movable = [source.get(b + 0xc0, "B")[0] for b in layout]
            if control == "partial_quality":
                source.put(source.functions[CALLER] + 0x1b0, "f", 0.5)
            elif control == "unknown_block":
                source.put(layout[-1] + 0x98, "Q", UNKNOWN_COUNT)
            elif control == "hot_blocks":
                for b, value in zip(layout, block_counts, strict=True):
                    if value == 0:
                        source.put(b + 0x98, "Q", 1)
            elif control == "immovable_exit":
                source.put(layout[-1] + 0xc0, "B", 0)
            function, allowed, symbols, alignments = decoded_input(source)
            plan = plan_decoded_split(function, fixed_size, splittable=allowed, symbols=symbols,
                                      block_alignments=alignments if align else None)
            probe = ProfiledSplitProbe(image)
            probe.import_functions(source)
            probe.put(ALIGN_BLOCKS, "B", int(align))
            result = compare_measurements(function, plan, probe.run())
            for item in result:
                by_label = dict(zip(function.layout, item["fragments"], strict=True))
                totals.update(ranges=len(item["ranges"]), cross_section_fixups=len(item["cross_section_fixups"]),
                              same_section_near=sum(b["width"] == 4 and by_label[b["source"]] == by_label[b["target"]]
                                                    for b in item["branches"]))
            totals.update(callers=1, measurements=len(result), retained=plan.retained, rollback=len(result) == 2 and not plan.retained,
                          unchanged=len(result) == 1, unmeasured=not result, aligned=align)
            cases.append(dict(condition=condition, mispredictions=misses, conditional_move=info["conversion_installed"],
                              loop_padding=loop_bytes, exit_padding=exit_bytes, exit_nops=nops, align=align,
                              control=control, layout=function.layout,
                              retained=plan.retained, final_fragments=plan.fragments, measured=result))
            source.put(source.functions[CALLER] + 0x1b0, "f", 1.0)
            for b, value, flag in zip(layout, block_counts, movable, strict=True):
                source.put(b + 0x98, "Q", value)
                source.put(b + 0xc0, "B", flag)
            del probe
            gc.collect()
        del source
        gc.collect()
    assert all(totals[k] for k in ("retained", "rollback", "unchanged", "unmeasured", "aligned", "same_section_near"))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                scope=["decoded counting loops after native inlining, conditional conversion, block order and scalar dependency recovery",
                       "fixed instruction sizes from the pinned x86 encoder, all local branch roles, widths and section offsets predicted independently",
                       "original profile2 worker and measurement assembler, ordinary blocks without exception bridges"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
