"""Replay Intel's caller split when a callee edge returns to its entry."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import (
    CALLER_NOP, EXIT_BODY, InlineMultiblockProbe, expected_graph,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


RANGES = {"split_at_call_for_entry_predecessor": (0x36635E, 0x3663B6)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x366377, "cmp", "dword ptr [rdx + 0x20], 0"),
        (0x36637D, "cmp", "rbx, qword ptr [rsi]"),
        (0x366388, "call", "0x2c52a0"),
        (0x3663B1, "call", "0x35fa10"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, clone_and_split_receipt="inline-multiblock.json")


def backedge_model(mode, tail, host_quality, callee_quality, count, entry):
    original, cursor, registered, cfi = expected_graph(mode, tail, host_quality, callee_quality, count, entry)
    entry_clone = 1 if mode == "end" else 2
    true_arm, false_arm = (registered[-2] + 1, registered[-1] + 1)
    continuation = cursor[0] if mode != "end" else None

    def map_block(index):
        if index == 0:
            return entry_clone
        return index + int(index >= entry_clone)

    def rewrite_targets(rows):
        return tuple(row._replace(operands=tuple((kind, map_block(value) if kind == SYMBOL else value)
                                                 for kind, value in row.operands))
                     for row in rows)

    graph = [(count, (CALLER_NOP,), ((entry_clone, count, 0),), ())]
    for index in range(1, entry_clone):
        hits, rows, outgoing, incoming = original[index]
        if index == continuation:
            incoming = tuple(i for i in incoming if i != registered[-2])
        graph.append((hits, rows, tuple((map_block(target), c, m) for target, c, m in outgoing),
                      tuple(map_block(i) for i in incoming)))
    hits, rows, outgoing, _ = original[0]
    graph.append((hits, rewrite_targets(rows[1:]),
                  tuple((map_block(target), c, m) for target, c, m in outgoing), (0, true_arm)))
    for index in range(entry_clone, len(original)):
        hits, rows, outgoing, incoming = original[index]
        if index == continuation:
            incoming = tuple(i for i in incoming if i != registered[-2])
        rows = rewrite_targets(rows)
        outgoing = tuple((map_block(target), c, m) for target, c, m in outgoing)
        if index + 1 == true_arm:
            rows = (EXIT_BODY[0], Row("JMP_4", 0x308, ((SYMBOL, entry_clone),)))
            profiled = host_quality == callee_quality == 1.0 and entry != UNKNOWN_COUNT
            fraction = count / entry if profiled and entry else 0
            outgoing = ((entry_clone, int(16 * fraction), int(7 * fraction)),)
        graph.append((hits, rows, outgoing, tuple(map_block(i) for i in incoming)))
    assert graph[false_arm][3] == (entry_clone,)
    new_cursor = (entry_clone, 2) if continuation is None else (map_block(continuation), 0)
    return tuple(graph), new_cursor, tuple(map_block(i) for i in registered), (*cfi[:entry_clone], 7, *cfi[entry_clone:])


def compare(image):
    probe = InlineMultiblockProbe(image)
    totals, witnesses = Counter(), []
    for mode, tail, host_quality, callee_quality, count, entry in product(
        ("end", "reuse", "split"), (False, True), (0.5, 1.0), (0.5, 1.0), (10, 20, 60), (0, 40, UNKNOWN_COUNT),
    ):
        if tail and mode != "end":
            continue
        actual = probe.multiblock(mode=mode, tail=tail, host_quality=host_quality, callee_quality=callee_quality,
                                  count=count, entry=entry, entry_backedge=True)
        expected = backedge_model(mode, tail, host_quality, callee_quality, count, entry)
        assert actual == expected, (mode, tail, host_quality, callee_quality, count, entry, actual, expected)
        graph, cursor, registered, _ = actual
        totals.update(cases=1, new_blocks=len(probe.new_labels), edges=sum(len(row[2]) for row in graph),
                      caller_entry_splits=1, separate_continuation_splits=int(mode == "split"))
        if host_quality == callee_quality == 1.0 and count == 20 and entry == 40:
            witnesses.append(dict(mode=mode, tail_call=tail, cursor=cursor, registered=registered,
                                  edges=[row[2] for row in graph]))
    return dict(comparisons=dict(totals), backedge_witnesses=witnesses)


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
