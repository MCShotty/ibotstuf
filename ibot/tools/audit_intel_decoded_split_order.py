"""Follow decoded cold-split decisions through the original HFSort graph and writer order."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.function_order import CallSample, ProfiledFunction
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_module import DirectTarget
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.promotion import CallProfileEntry
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_competing_scalar_fragments import NAMES, padding
from .audit_intel_converted_loop_dependencies import dependency_pass
from .audit_intel_decoded_cold_split import decoded_input, fixed_instruction_size
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_function_order_hot_size import FunctionOrderHotSizeProbe
from .audit_intel_function_order_pipeline import ADDRESSES, verify_placement
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inlined_function_placement import compare_graph
from .audit_intel_module_layout import GRAPH_DEFAULTS
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_image import adopt_split, link_split_module
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_split_direct_call_image import object_call, prepare_call
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def graph_arcs(sequence):
    return sorted((a.caller, a.callee, a.weight, a.average_offset) for a in sequence)


def executable_rows(block):
    return [(r.opcode, r.operands[:prime_operand_count(r.operands)]) for r in block.code]


def profiled_module(image, decoder, encoder, regs, cs, condition, entry, prefix, external, *, on_image=None):
    vm, raw, case = prepare_call(image, decoder, regs, cs, condition, prefix, "sampled", external, entry=entry)
    dependency_pass(vm)
    fixed_size = fixed_instruction_size(vm, encoder, cs)
    def describe(row):
        return InlineInstruction(fixed_size(row))

    split = ProfiledSplitProbe(image)
    split.import_functions(vm, (CALLEE, CALLER))
    functions, tags, measurements = {}, {}, {}
    for fn in (CALLEE, CALLER):
        source, movable, symbols, _ = decoded_input(vm, fn)
        plan = plan_decoded_split(source, fixed_size, splittable=movable, symbols=symbols)
        native = split.run(fn)
        assert plan.retained == native["retained"] and plan.retained
        assert plan.fragments == native["final_fragments"]
        assert [(x.hot, x.cold, x.ranges) for x in plan.measurements] == [
            (x["hot"], x["cold"], x["block_ranges"]) for x in native["measured"]]
        tags[fn] = dict(zip(source.layout, plan.fragments, strict=True))
        functions[fn] = fix_guarded_branches(source, symbols, fragments=tags[fn])
        measurements[fn] = native["measured"]
    adopt_split(vm, split)
    for fn in (CALLEE, CALLER):
        installed, _, _, _ = decoded_input(vm, fn)
        predicted = {b.label: b for b in functions[fn].blocks}
        # Compare the executable operands of every instruction in the actual
        # handoff to graph construction, including the jumps added by splitting.
        assert all(executable_rows(b) == executable_rows(predicted[b.label]) for b in installed.blocks)
    targets = {vm.call_symbol: DirectTarget(CALLEE, int(entry != 0))}
    order = order_decoded_functions(functions, targets, describe, block_fragments=tags)
    unsplit = order_decoded_functions(functions, targets, describe)
    call_at, = {object_call(t) for t in measurements[CALLER]}
    writer = ModuleRelocationWriter(image, vm.opcodes["CALL64pcrel32"])
    output, sizes, native_tags, emitted, clusters = link_split_module(
        vm, encoder, writer, (CallSample(1, 0, case["caller_head_count"], call_at),))
    compare_graph(vm.graph, order.graph)
    assert [c.functions for c in order.clusters] == clusters and tuple(emitted) == order.emission.emitted
    assert sizes == {fn: node.size for fn, node in zip(order.node_addresses, order.graph.nodes, strict=True)}
    assert all(tuple(tags[fn].values()) == native_tags[fn] for fn in tags)
    branch, = order.graph.arcs
    assert branch.average_offset == call_at and branch.weight == case["caller_head_count"]
    if on_image is not None:
        on_image(vm, raw, functions, tags, order.emission.emitted, targets, output)
    return dict(condition=condition, entry=entry, prefix=prefix.hex(), external_count=external,
                size={NAMES[fn]: sizes[fn] for fn in sizes}, single_fragment_sizes=[n.size for n in unsplit.graph.nodes],
                measured={NAMES[fn]: [(x["hot"], x["cold"]) for x in rows] for fn, rows in measurements.items()},
                arc=branch._asdict(), function_order=[NAMES[fn] for fn in emitted],
                emitted_section_sha256=hashlib.sha256(output.code).hexdigest())


def graph_controls(image, encoder, cs):
    vm, writer = FunctionOrderHotSizeProbe(image), FunctionEmissionOrderProbe(image)
    rows = tuple(ProfiledFunction(a, None, n, 1.0) for a, n in zip(ADDRESSES, (30, 15, 7), strict=True))
    cases = []
    for entry_count, cold_count, indirect_count in product((0, 22, UNKNOWN_COUNT), (0, 6, UNKNOWN_COUNT), (0, 13)):
        counts = (entry_count, cold_count, indirect_count)
        symbols = vm.prepare_order((0, 2, 1), counts, rows, (2, 2, 2), True)
        vm.seed_fragments((21, 7), True)
        owned, count = vm.get(vm.functions[0] + 0x3e0, "QI")
        cold = vm.get(owned, f"{count}Q")[1]
        nop, tail = vm.read_block_code(cold)
        vm.write_block_code(cold, (nop, Row("CALL64pcrel32", tail.location, tail.operands[:1]), Row("RET64", 0)), 0)
        fixed_size = fixed_instruction_size(vm, encoder, cs)
        module, tags = {}, {}
        for profile, owner in zip(rows, vm.functions, strict=True):
            storage, length = vm.get(owner + 0x410, "QI")
            blocks = vm.get(storage, f"{length}Q")
            decoded = []
            for b in blocks:
                instructions = tuple(Instruction(r.opcode, r.flags, r.location, tuple(
                    (k, vm.get(v + 0x10, "Q")[0] if k == SYMBOL else v) for k, v in r.operands)) for r in vm.read_block_code(b))
                decoded.append(DecodedBlock(b, instructions, vm.get(b + 0x98, "Q")[0]))
            module[profile.address] = DecodedFunction(blocks[0], tuple(decoded), blocks, profile.count)
            tags[profile.address] = {b: vm.get(b + 0xbc, "I")[0] for b in blocks}

        def indirect(row):
            handle = row.operands[-1][1] & ((1 << 56) - 1)
            start, count = vm.get(handle + 8, "QI")
            return tuple(CallProfileEntry(*vm.get(start + i * 32, "4Q")) for i in range(count))

        direct = {s: DirectTarget(a, 0) for s, a in zip(symbols[:3], ADDRESSES, strict=True)}
        order = order_decoded_functions(module, direct, lambda r: InlineInstruction(fixed_size(r)),
                                        indirect_profiles=indirect, block_fragments=tags)
        clusters, placement = vm.order_prepared(rows, GRAPH_DEFAULTS)
        node_order = tuple(ADDRESSES.index(a) for a in order.node_addresses)
        published = verify_placement(vm, writer, node_order, order.graph, rows, clusters, placement,
                                     expected_clusters=order.clusters)
        assert published == order.emission and placement == order.placement
        cases.append(dict(counts=counts, caller_size=order.graph.nodes[0].size, arcs=graph_arcs(order.graph.arcs),
                          order=[ADDRESSES.index(a) for a in published.emitted]))
    return cases


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    controls = graph_controls(image, encoder, cs)
    cases, totals = [], Counter()
    for condition, entry, prefix in product((4, 5), (0, 6), (b"", padding(6) + b"\x90")):
        for external in ((999_973, 999_974) if entry == 0 else (999_990, 999_991)):
            result = profiled_module(image, decoder, encoder, regs, cs, condition, entry, prefix, external)
            totals.update(modules=1, retained_splits=2, caller_first=result["function_order"][0] == "caller",
                          secondary_calls=entry != 0, equality=result["arc"]["probability"] == 0.1)
            cases.append(result)
            gc.collect()
    assert 0 < totals["caller_first"] < len(cases) and totals["equality"]
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals, graph_controls=len(controls)), cases=cases, controls=controls,
                scope=["default graph flags, current quality-one profiles, four-byte direct-call fixups",
                       "original profile2 installed on two decoded functions before original HFSort and final section layout",
                       "additional three-function controls with a direct call in a cold fragment and an indirect call profile in the primary"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
