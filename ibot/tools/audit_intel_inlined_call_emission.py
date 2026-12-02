"""Verify the emitted PE after raw-profile decisions keep or inline a direct call."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.block_order import precise_tsp_order
from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from ibot.reference.function_order import CallSample
from ibot.reference.profile_records import U64_MAX
from .audit_intel_direct_call_inlining import ConnectedInliner
from .audit_intel_direct_call_layout import block_padding_limits, check_image, encode_module
from .audit_intel_direct_call_profiles import CALLER, CALLEE
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inline_late_cfg import REPAIR
from .audit_intel_inline_profile_layout import REORDER
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def place_blocks(probe, owner):
    owned = probe.vector(owner + 0x3E0)
    assert owned == probe.vector(owner + 0x410)
    symbols = (probe.call_symbol,)
    initial = probe.describe_graph(owned, symbols)
    # A clone's identity is its owned block, even when it shares a source offset with another block.
    graph = Graph(0, tuple(Block(i, successors=tuple(Edge(dst, EdgeKind.TAKEN, count, miss) for dst, count, miss in edges))
                           for i, (_, _, edges, _) in enumerate(initial)))
    expected = precise_tsp_order(graph)
    callback, stats = probe.reserve(0x20), probe.reserve(8)
    probe.put(callback, "2Q", BC, stats)
    probe.layout_calls = []
    probe.call(REORDER, ((x86.UC_X86_REG_RCX, callback), (x86.UC_X86_REG_RDX, owner)), count=400_000)
    ordered = probe.vector(owner + 0x410)
    actual = tuple(owned.index(b) for b in ordered)
    assert actual == expected and probe.describe_graph(owned, symbols) == initial
    return actual, ordered


def repair_blocks(probe, owner):
    owned = probe.vector(owner + 0x3E0)
    order = probe.vector(owner + 0x410)
    symbols = (probe.call_symbol,)
    before = probe.describe_graph(owned, symbols)
    probe.call(REPAIR, ((x86.UC_X86_REG_RCX, owner),), count=120_000)
    assert not probe.locked and order == probe.vector(owner + 0x410)
    for old, new in zip(before, probe.describe_graph(owned, symbols), strict=True):
        assert (old[0], sorted(old[2]), old[3]) == (new[0], sorted(new[2]), new[3])


def check_cloned_profile(probe, states):
    caller = probe.vector(probe.functions[CALLER] + 0x3E0)
    code = probe.describe_graph(caller, (probe.call_symbol,))
    assert len(code) == 4
    entry = states[CALLEE]["block_counts"][0]
    weight, = states[CALLER]["block_counts"]
    assert code[0][0] == weight and code[1][0] == weight and code[1][1][0].opcode == "RET64"

    def scaled(value):
        return U64_MAX if value == U64_MAX else weight * value // entry

    for (clone_arm, hits, miss), (offset, source_hits, source_miss) in zip(
        code[0][2], states[CALLEE]["blocks"][0]["successors"], strict=True,
    ):
        original_index = (0, 2, 6).index(offset)
        callee_arm = probe.vector(probe.functions[CALLEE] + 0x3E0)[original_index]
        source_mov, source_ret = probe.read_block_code(callee_arm)
        cloned_mov, = code[clone_arm][1]
        assert source_ret.opcode == "RET64" and source_mov.opcode == cloned_mov.opcode == "MOV64rr"
        assert cloned_mov.operands[:2] == source_mov.operands[:2]
        assert (hits, miss) == (scaled(source_hits), scaled(source_miss))
        count = scaled(states[CALLEE]["block_counts"][original_index])
        assert code[clone_arm][0] == count and code[clone_arm][2] == ((1, count, 0),)
    return [row[0] for row in code], code[0][2]


def compare(image):
    probe, decoder = ConnectedInliner(image), NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    encoder = EmissionProbe(image)
    writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for (entry, registered), variant, caller_count, external, infer in product(
        ((0, ()), (0, (6,)), (6, (6,))), ("missing", "zero", "sampled", "above_entry"),
        (0, 73), (23, 180), (False, True),
    ):
        source, call_at, states, count = probe.profile(decoder, regs, cs, 1, entry, variant, external, infer,
                                                      caller_entries=caller_count, registered=registered)
        probe.inline(False)
        block_weight, = states[CALLER]["block_counts"]
        inlined = bool(probe.clone_count)
        assert inlined == (not registered and block_weight > 0)
        clone_counts, clone_edges = check_cloned_profile(probe, states) if inlined else ([], ())
        orders = {}
        for address, owner in probe.functions.items():
            ordinals, placed = place_blocks(probe, owner)
            orders[address] = ordinals
            if address == CALLEE:
                callee_offsets = tuple(probe.get(block + 0x80, "I")[0] for block in placed)
        sizes = {}
        widths = {"MOV64rr": 3, "JCC_1": 2, "RET64": 1, "CALL64pcrel32": 5}
        for address, owner in probe.functions.items():
            sizes[address] = sum(widths[row.opcode] for block in probe.vector(owner + 0x410) for row in probe.read_block_code(block))
        calls = () if inlined else (CallSample(1, 0, block_weight, call_at),)
        writer.put(FRAGMENT_MODE, "I", 1)
        functions, clusters = probe.order_functions(sizes, calls, writer)
        for owner in probe.functions.values():
            repair_blocks(probe, owner)
        bodies, transfers, fragments = encode_module(probe, encoder)
        repaired_sizes = dict.fromkeys(source, 0)
        for (address, _), (_, instructions) in bodies.items():
            repaired_sizes[address] += sum(len(data) for _, data in instructions)
        checked = check_image(
            source, call_at, entry, callee_offsets, not inlined, bodies, transfers, fragments, writer, pe_writer, cs,
            padding_limits=block_padding_limits(probe))
        assert len(probe.graph.arcs) == len(calls) and len(checked.translation.fixups) == len(transfers)
        record = dict(target_entry=entry, registered=registered, samples=variant, caller_entries=caller_count,
                      other_callee_entries=external, infer_fall_throughs=infer, site_count=count, block_count=block_weight,
                      inlined=inlined, cloned_block_counts=clone_counts, cloned_successor_count_miss=clone_edges,
                      caller_block_order=orders[CALLER], callee_source_offsets=callee_offsets, callee_positions=checked.callee_positions,
                      function_order=functions, clusters=clusters, graph_sizes=sizes, repaired_sizes=repaired_sizes,
                      arc_weights=[arc.weight for arc in probe.graph.arcs],
                      native_fixups=checked.translation.fixups, output_call=checked.call_site,
                      output_target=checked.call_target, displacement=checked.displacement,
                      output=checked.code.hex(), image_sha256=checked.file_sha256)
        totals.update(images=1, inlined_calls=int(inlined), retained_calls=int(not inlined), resolved_fixups=len(checked.translation.fixups),
                      execution_pairs=checked.comparisons, inlined_execution_pairs=checked.comparisons if inlined else 0,
                      caller_size_changed_after_ordering=int(repaired_sizes[CALLER] != sizes[CALLER]),
                      reordered_cloned_callers=int(inlined and orders[CALLER] != tuple(range(len(orders[CALLER])))))
        digest.update(repr(record).encode("ascii"))
        if caller_count == 73 and external == 23 and variant == "sampled":
            examples.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=examples)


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
    dispatch = {"inline": (0x1768D8, 0x3657C0), "reorder_blocks": (0x1769BC, 0x3307C0),
                "reorder_functions": (0x176DA8, 0x3824B0), "repair_branches": (0x176E19, 0x331480)}
    sites = {rva: row for row in observe_dispatch(args.dll)["pass_sites"] for rva in row["invocation_rvas"]}
    order = []
    for name, (site, target) in dispatch.items():
        assert sites[site]["run_method_rva"] == target
        order.append(dict(pass_name=name, call_rva=site, method_rva=target, invocation=sites[site]["invocation_kind"]))
    result = dict(sha256=digest, dispatcher_order=order, components=["direct-call-inlining.json", "direct-call-layout.json", "pass-dispatch.json"],
                  fixtures=["same native CFG objects from raw attachment through enabled inliner, block ordering, HFSort and branch repair",
                            "two retained source function extents, writer tables rebuilt from physical block and symbol identities",
                            "two synthetic image bases with a direct-call stack write in the source and independently checked translated stack"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
