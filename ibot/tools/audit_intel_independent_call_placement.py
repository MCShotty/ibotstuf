"""Carry two independent sources of leaf traffic through the shipped profile reader, inliner, HFSort and section writer."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.inline_module import DirectTarget
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_function_order_pipeline import FLAGS, verify_placement
from .audit_intel_independent_pe_inlining import PLACEMENTS, host_checks, trace_caller, write_callers
from .audit_intel_independent_pe_selection import NAME, build, native_extents, sample_entries, select
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import native_blocks
from .audit_intel_module_writer_layout import ModuleBlockOrderProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_retained_block_placement import RegionLayout, RegionSource
from .audit_intel_retained_cold_split import RegionSplit
from .audit_intel_retained_final_layout import RetainedFinalLayout
from .audit_intel_retained_function_order import RegionFunctionOrder
from .audit_intel_retained_module_inlining import compare_inline_module, read_source
from .audit_intel_retained_profile_exchange import codeview, exchange, match_image
from .audit_intel_wrapper_profile import decoded_call
from .audit_package_btf0 import TRACE_AGENT_SHA256
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe
from .llvm19_mc import build_encoder


FIXTURE = Path(__file__).with_name("fixtures") / "independent_leaf_calls.S"
WORKLOADS = ((11, 4), (11, 5), (21, 0), (21, 10), (21, 11), (21, 17), (21, 18), (24, 19), (24, 20), (24, 21))


def read_traffic(translator, agent, raw, image, outer_calls, independent_calls):
    base = BASES[0]
    extents = native_extents(translator, image, base)
    entry = image.OPTIONAL_HEADER.AddressOfEntryPoint
    driver, independent_driver = extents[entry]
    direct = independent_driver[0]
    assert len(image.DIRECTORY_ENTRY_EXCEPTION) == 5 and driver[0] == entry and entry != direct
    branches, ranges, results, calls = sample_entries(image, base, (entry,) * outer_calls + (direct,) * independent_calls)
    (_, outer), (site, leaf) = calls[:2]
    if independent_calls:
        assert len(calls) == 3 and calls[2][1] == leaf and branches[calls[2]] == independent_calls
    else:
        assert len(calls) == 2
    assert branches[calls[0]] == branches[site, leaf] == outer_calls and len(results) == outer_calls + independent_calls
    wire = write_codeview_profile(NAME, *codeview(image), [(*e, n, 0) for e, n in sorted(branches.items())],
                                  [(*e, n) for e, n in sorted(ranges.items())])
    producer, client = AgentTraceResponseProbe(agent), IntelTraceClientProbe(translator)
    response, proof, _, input_hash = exchange(producer, client, wire)
    identity = IdentityProbe(translator, file_view=0x30000000, file_size=len(raw))
    identity.machine.mem_write(identity.file_view, raw)
    assert match_image(identity, response, proof["profile_root"], NAME)[0]
    module, measured_site = {}, []

    def collect(probe):
        for va, fn in probe.read_index(FRAME + 0xC0):
            module[va - base] = (probe.get(fn + 8, "Q")[0], *native_blocks(probe, fn, base))
            if va == base + outer:
                measured_site.append(decoded_call(probe, fn, base, site, leaf))

    sections = select(translator, raw, image, base, extents, response, proof["profile_root"], observe_section=collect)
    caller_section, driver_section = sections
    assert tuple(module) == caller_section["final"] and not driver_section["final"]
    counts = dict(caller_section["block_count_maxima"])
    assert (counts[outer], counts[leaf]) == (2 * outer_calls, outer_calls + 2 * independent_calls)
    assert tuple(module) == ((outer, leaf) if counts[leaf] > 20 else (outer,)) and measured_site == [outer_calls]
    audit = dict(btf0_sha256=input_hash, gtr0_sha256=proof["sha256"], observed_returns=len(results),
                 branches=sorted((*e, n) for e, n in branches.items()), ranges=sorted((*e, n) for e, n in ranges.items()),
                 hottest_block_counts=[counts[outer], counts[leaf]], retained=list(module), decoded_call_count=measured_site[0])
    return outer, leaf, module, dict(extents[min(extents)]), audit


def order_and_finish(translator, image, worker, public, graphs, modeled, describe, functions, module):
    base = image.OPTIONAL_HEADER.ImageBase
    owners = dict(zip(module, worker.functions, strict=True))
    layout = RegionLayout(translator)
    layout.adopt(worker)
    layout.public = tuple(public)
    for a, owner in owners.items():
        selected = layout.place(owner, graphs[a], modeled.functions[a], describe)
        assert selected["order"] == (0,) and selected["solver"] == "PreciseTSP" and not selected["changed"]
    split = RegionSplit(translator)
    split.import_region(layout, owners, modeled.functions)
    for address in owners:
        decision = split.run(address)
        assert not decision["retained"] and decision["final_fragments"] == (0,)

    order = RegionFunctionOrder(translator)
    order.adopt(layout, split, owners)
    active = {base + a: modeled.functions[a] for a in owners}
    records = tuple(ProfiledFunction(a, None, fn.count, fn.profile_quality) for a, fn in active.items())
    assert all(order.get(owner + 0x2B, "B") == (2,) for owner in owners.values())
    order.prepare_function_order(records, (2,) * len(records))
    clusters, placement = order.order_prepared(records, tuple(option[-1] for option in FLAGS))
    model = order_decoded_functions(active, {a: DirectTarget(base + a) for a in owners}, describe)
    node_order = tuple(tuple(owners).index(address - base) for address in model.node_addresses)
    emitted = verify_placement(order, ModuleBlockOrderProbe(translator), node_order, model.graph, records, clusters, placement,
                               expected_clusters=model.clusters)
    assert placement == model.placement and emitted == model.emission
    indices = {address - base: i for address, i in placement.indices.items()}
    sequence = tuple(address - base for address in emitted.emitted)

    final = RetainedFinalLayout(translator)
    final.import_module(layout, split, modeled.functions)
    final_graphs = {}
    for a in sequence:
        fn = modeled.functions[a]
        finished = final.finish_function(owners[a], fn, dict.fromkeys(fn.layout, 0), functions, lambda row: describe(row).size)
        assert not finished["blocks_changed_since_placement"] and not finished["alignment_requests"]
        blocks = final.vector(owners[a] + 0x410)
        assert final.get(blocks[0] + 0x90, "2I") == (1, 0)
        final_graphs[a] = final.describe_graph(blocks, ())
        assert final_graphs[a] == graphs[a]

    nodes = [dict(rva=address - base, bytes=n.size, samples=n.samples)
             for address, n in zip(model.node_addresses, order.graph.nodes, strict=True)]
    cluster_members = [[model.node_addresses[i] - base for i in c.functions] for c in clusters]
    return final_graphs, dict(nodes=nodes, clusters=cluster_members, indices=indices, writer_order=sequence), order.graph.arcs


def place_after_inlining(translator, image, worker, public, graphs, modeled, describe, functions, source, module, tool, directory):
    outer, leaf = functions
    final_graphs, result, arcs = order_and_finish(translator, image, worker, public, graphs, modeled, describe, functions, module)
    assert not arcs
    indices, sequence = result["indices"], result["writer_order"]
    outputs, entries = [], []
    caller_instructions = 4 if leaf in module else 10
    for loc in PLACEMENTS:
        written = write_callers(translator, tool, worker.opcodes, modeled, final_graphs, source, functions,
                                module, loc, placement_indices=indices)
        assert tuple(sorted(module, key=lambda a: written.extents[a][0])) == sequence
        traces = {}
        for address in sequence:
            offset, _ = written.extents[address]
            trace = trace_caller(image, address, leaf, loc, written.code, offset)
            assert trace["instructions"] == (caller_instructions if address == outer else 2)
            traces[str(address)] = trace
            entries.append((address, loc, written.code, offset))
        assert len(written.original_fixups) == traces[str(outer)]["calls"] == int(leaf not in module)
        outputs.append(dict(placement=loc, code=written.code.hex(), extents=written.extents, original_fixups=written.original_fixups, traces=traces))
    return dict(**result, outputs=outputs, hardware=host_checks(directory, image, entries))


def compile_call_profile(outer_calls, independent_calls, dll, agent_dll, directory, tool, *, fixture, placement_check):
    work = directory / f"profile_{outer_calls}_{independent_calls}"
    work.mkdir()
    translator = pefile.PE(str(dll), fast_load=True)
    translator.parse_data_directories(directories=[1])
    raw, image = build(work, 4, source=fixture)
    outer, leaf, module, ends, traffic = read_traffic(translator, pefile.PE(str(agent_dll), fast_load=True), raw, image,
                                                       outer_calls, independent_calls)
    inliner = RegionSource(translator)
    source, edge_order = {}, {}
    for a in (outer, leaf):
        edge_order[a] = []
        source[a], _ = read_source(image, a, ends[a], (), tool, inliner.opcodes, translator=translator, edge_order=edge_order[a])
    placement = None

    def after(worker, public, graphs, modeled, describe):
        nonlocal placement
        placement = placement_check(translator, image, worker, public, graphs, modeled, describe, (outer, leaf), source, module, tool, work)

    inlining = compare_inline_module(inliner, {a: source[a] for a in module}, module, edge_order, image.OPTIONAL_HEADER.ImageBase, after_inline=after)
    return (outer, leaf), dict(source_pe_sha256=digest(raw), outer_calls=outer_calls, independent_leaf_calls=independent_calls,
                               profile=traffic, inlining=inlining, placement=placement)


def run_profile(outer_calls, independent_calls, dll, agent_dll, directory, tool):
    (outer, leaf), case = compile_call_profile(outer_calls, independent_calls, dll, agent_dll, directory, tool,
                                              fixture=FIXTURE, placement_check=place_after_inlining)
    placement, inlining = case["placement"], case["inlining"]
    nodes = {n["rva"]: n for n in placement["nodes"]}
    assert nodes[outer]["samples"] == 2 * outer_calls
    if leaf in nodes:
        (_, charged, change), = inlining["clones"]
        assert (charged, change) == (2 * outer_calls, -2)
        assert nodes[leaf]["samples"] == max(0, 2 * independent_calls - outer_calls)
        assert (nodes[outer]["bytes"], nodes[leaf]["bytes"]) == (12, 4)
        # At equal sample density the original order placed this lower-address caller first.
        leaf_denser = nodes[leaf]["samples"] * 12 > nodes[outer]["samples"] * 4
        assert placement["writer_order"] == ((leaf, outer) if leaf_denser else (outer, leaf))
    else:
        assert not inlining["clones"] and nodes[outer]["bytes"] == 14
    return case


def measure_workloads(dll, agent, directory, tool, workloads, run):
    if digest(dll.read_bytes()) != REFERENCE_SHA256 or digest(agent.read_bytes()) != TRACE_AGENT_SHA256:
        raise ValueError("Expected the pinned Intel compiler and trace agent")
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = workers.starmap(run, [(*pair, dll, agent, directory, tool) for pair in workloads], chunksize=1)
    assert len({c["source_pe_sha256"] for c in cases}) == 1
    assert len({c["profile"]["btf0_sha256"] for c in cases}) == len(cases)
    return cases


def audit(dll, agent, directory, tool):
    cases = measure_workloads(dll, agent, directory, tool, WORKLOADS, run_profile)
    totals = Counter()
    for c in cases:
        r = c["placement"]
        totals.update(profiles=1, measured_entries=c["profile"]["observed_returns"], inlined_callsites=len(c["inlining"]["clones"]),
                      placed_sections=len(r["outputs"]), host_return_checks=r["hardware"]["result_checks"],
                      matched_bytes=sum(len(bytes.fromhex(o["code"])) for o in r["outputs"]))
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, totals=dict(totals), cases=cases)


def run_cli(auditor, description):
    cli = argparse.ArgumentParser(description=description)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--agent", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    agent = args.agent or args.dll.resolve().parent.parent / TRACE_AGENT_SHA256[:16] / "trace-agent.exe"
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        result = auditor(args.dll, agent, root, build_encoder(root))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    run_cli(audit, __doc__)
