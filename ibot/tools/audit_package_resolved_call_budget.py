"""Trace two shipped branch distributions through symbol resolution, the default call budget and a numerical caller."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile

from ..reference.decoded_call_promotion import annotation_value
from ..reference.profile_records import BRANCH, RANGE, attach_section, profile_vectors
from ..reference.promotion import CallProfileEntry, call_promotion_candidates
from .audit_intel_default_guard_execution import DefaultGuardExecution
from .audit_intel_dispatched_call_promotion import ICP, prepare_dispatcher
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import (
    ArithmeticCaller, HOST_SECTION, HOST_STRIDE, HostRuns, MODULE_RVA, RCX, encodings, expected_paths,
    memory, run_image, runtime_copies, trace_calls,
)
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import DATA_OBJECTS, DATA_TREE, FIRST_ALIAS, FLAGGED_ALIAS, FUNCTIONS, HW_TREE, SECOND_ALIAS
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_module_callsite_selection import CALL_REGISTER, DO_TAG
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_selected_call_rewrites import TARGETS
from .audit_package_btf0 import installed_files
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe


# This second source in the same shipped profile falls just below the two-site marking cutoff.
SECONDARY_SOURCE = 0x253be41
VISIBILITY = {"all_three": (0, 1, 2), "hottest_unresolved": (1, 2), "smallest_unresolved": (0, 1), "middle_only": (1,)}


def read_sites(tables, members):
    receipt = EVIDENCE / "package-promotion-thresholds.json"
    prior = json.loads(receipt.read_bytes())
    main, = (w for w in prior["three_target_examples"] if (w["call_prefix"], w["table_prefix"]) == (0, 3))
    name = main["profile"]
    files, hashes = installed_files(tables)
    raw = (members / files[name]["member"]).read_bytes()
    assert prior["dll_sha256"] == REFERENCE_SHA256 and hashes == prior["msi_table_sha256"]
    assert hashlib.sha256(raw).hexdigest() == prior["profiles"][name]["sha256"]
    branch, intervals = profile_vectors(raw, struct.unpack_from("<I", raw)[0])
    sources = main["source_rva"], SECONDARY_SOURCE
    edges = [r for r in BRANCH.iter_unpack(branch) if r[2] in sources]
    ranges = [r for r in RANGE.iter_unpack(intervals) if r[3] in sources]
    sites = []
    for source in sources:
        records = sorted((r[3:] for r in edges if r[2] == source), key=lambda row: -row[1])
        landings = [(r[2], r[4]) for r in ranges if r[3] == source]
        sites.append(dict(source_rva=source, raw_targets=records, ranges_ending_here=landings,
                          fixture_block_count=sum(weight for _, weight in landings)))
    assert [list(r[:2]) for r in sites[0]["raw_targets"]] == main["targets"] and len(sites[1]["raw_targets"]) == 1
    assert min(s["fixture_block_count"] for s in sites) >= 100
    return dict(filename=name, module=prior["profiles"][name]["module"], profile_sha256=hashlib.sha256(raw).hexdigest(),
                threshold_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), sites=sites), edges, ranges


def attach_call_sites(image, measured, edges, ranges):
    reader = RecordAttachmentProbe(image)
    branches = b"".join(BRANCH.pack(*row) for row in edges)
    intervals = b"".join(RANGE.pack(*row) for row in ranges)
    base = FUNCTION_ADDRESS
    native = reader.attach(branches, intervals, (base,), 0, base, 1 << 32)
    assert native == attach_section(edges, ranges, (base,), 0, base, 1 << 32)
    matcher = NativeTransferProbe(image)
    matcher.load_profile(reader)
    variants = {}
    for variant, visible in VISIBILITY.items():
        attached = []
        for i, site in enumerate(measured["sites"]):
            # Reuse the fixture's three function objects and alias nodes for this call's real addresses.
            # The secondary site's single target always resolves to the middle arithmetic helper.
            symbols, data_nodes = {}, []
            for j, (rva, _, _) in enumerate(site["raw_targets"]):
                address = base + rva
                symbol = TARGETS[j] if i == 0 else TARGETS[1]
                excluded = i == 0 and j not in visible
                function, data = FUNCTIONS + 0x300 * j, DATA_OBJECTS + 0x80 * j
                matcher.put(function + 0x60, "Q", address)
                matcher.put(function + 0x100, "Q", symbol)
                matcher.put(function + 0xf9, "B", int(excluded))
                matcher.put(data + 0x10, "2Q", data + 0x30, data + 0x38)
                matcher.put(data + 0x30, "Q", (FIRST_ALIAS, SECOND_ALIAS, FLAGGED_ALIAS)[j])
                data_nodes.append((address, data))
                symbols[address] = 0 if excluded else symbol
            put_address_tree(matcher, DATA_TREE, data_nodes)
            put_address_tree(matcher, HW_TREE, [(address, n + 1) for n, (address, _) in enumerate(data_nodes)])
            matcher.reset_attachment()
            result = matcher.match((0x452, memory(RCX, 8 * i), None, "indirect"), site["source_rva"])
            rows = result[CALL_PROFILE_TAG]
            outgoing = native[0][base + site["source_rva"]]
            expected = tuple(CallProfileEntry(symbols[t], 0 if symbols[t] else t, n, 0) for t, (n, _) in outgoing.items())
            assert rows == expected and matcher.collect_attached(False) == call_promotion_candidates(expected)
            attached.append((CALL_REGISTER, site["fixture_block_count"], rows))
        variants[variant] = tuple(attached)
    return variants


class MeasuredCaller(ArithmeticCaller):
    def graph_program(self, groups, forms, offsets, *, permuted=False):
        # Keep the five-function arithmetic fixture. Only the first two indirect calls have profiles.
        plain = CALL_REGISTER, 100, None
        callers = ((*self.measured_calls, plain), (plain, plain))
        super().graph_program((*callers, *groups[2:]), forms, offsets, permuted=permuted)


def marked_calls(dispatch):
    caller = dispatch.boundaries[ICP][dispatch.module.owners[0]]
    sites = {0x1001: 0, 0x1021: 1}
    return sorted({sites[row.location] for block in caller.blocks for row in block.code
                   if row.location in sites and row.opcode == "CALL64m" and annotation_value(row, DO_TAG) == 1})


def audit(dll, tables, members):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Expected the pinned Intel compiler")
    measured, edges, ranges = read_sites(tables, members)
    image = pefile.PE(str(dll), fast_load=True)
    variants = attach_call_sites(image, measured, edges, ranges)
    sha, dispatch = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=MeasuredCaller)
    writer = DefaultGuardExecution(image)
    cases, totals = [], Counter()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        host = HostRuns(directory)
        encode, describe = encodings(directory)
        for name, calls in variants.items():
            for inline in (True, False):
                settings = {} if inline else {"DoInline": 0}
                vm = dispatch.module
                vm.measured_calls = calls
                source, order, native, portable, static, pe_hash, stats = run_image(
                    dispatch, writer, encode, describe, (99, settings, False, False, 0, False))
                index = len(cases)
                base = HOST_SECTION + index * HOST_STRIDE - MODULE_RVA
                linked = runtime_copies(writer, native, portable, base)
                hot = expected_paths(dispatch)
                modes, _ = trace_calls(source, linked[0], base, MODULE_RVA + 0x2000, order, hot, encode)
                has_absolute = any(r[0] == 0 for r in native.original_fixups)
                host.add(index, source, *linked, None if has_absolute else static, order)
                markers = marked_calls(dispatch)
                expected_weights = sorted((sum(e.count for e in rows if e.symbol) for _, _, rows in calls), reverse=True)
                assert list(vm.weights) == expected_weights
                assert markers == ([0] if name == "all_three" else [0, 1])
                main_helpers = set(VISIBILITY[name]) if name != "all_three" else set()
                assert set(hot) == ({(0, target) for target in main_helpers} | ({(1, 1)} if 1 in markers else set()))
                assert sum(modes.values()) == 3 * 64
                expected_route = "inline" if inline else "direct"
                assert all(route == expected_route for route in hot.values())
                cases.append(dict(visible_primary_targets=list(VISIBILITY[name]), variant=name, inlining=inline,
                                  ranked_site_weights=vm.weights, budget=vm.budget, marked_calls=markers,
                                  hot_paths=[[site, target, mode] for (site, target), mode in sorted(hot.items())],
                                  observed_paths=dict(modes), source_section_sha256=hashlib.sha256(source).hexdigest(),
                                  emitted_bytes=len(native.code), emitted_sha256=hashlib.sha256(native.code).hexdigest(),
                                  static_pe_sha256=pe_hash, pass_boundaries=stats["compared_boundaries"]))
                totals.update(modules=1, checked_paths=64, observed_call_visits=sum(modes.values()),
                              pass_boundaries=stats["compared_boundaries"])
        totals["hardware_entry_executions"] = host.run()
    assert len({c["source_section_sha256"] for c in cases}) == 1
    return dict(dll_sha256=sha, input=measured, cases=cases, totals=dict(totals),
                scope=["Original branch and range records from two selected source RVAs in one shipped profile.",
                       "A separate three-call arithmetic fixture supplies the decoded calls. Only the function-exclusion bytes in the lookup fixture change.",
                       "Counts of intervals ending at each source supply the test block counts. Both stay fixed as symbol visibility changes."])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("tables", type=Path)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")
