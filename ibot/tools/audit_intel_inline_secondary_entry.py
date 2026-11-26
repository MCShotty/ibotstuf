"""Verify Intel's clone behavior for an independently named callee entry."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_inline_candidates import SUMMARY, install_native_candidate_worker
from .audit_intel_inline_clone_worker import CLONE, Row
from .audit_intel_inline_entry_backedge import backedge_model
from .audit_intel_inline_multiblock import CALLEE_NOP, InlineMultiblockProbe, expected_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


RANGES = {
    "candidate_additional_entry_guard": (0x3681ED, 0x3681FA),
    "identify_extra_entry_block": (0x2C5210, 0x2C529B),
    "test_terminal_trap": (0x39E120, 0x39E12A),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3681ED, "cmp", "dword ptr [rdx + 0xe8], 0"), (0x3681F4, "jne", "0x36854e"),
        (0x2C5223, "mov", "eax, dword ptr [rdx + 0xf0]"), (0x39E120, "cmp", "dword ptr [rdx], 0x767"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, audited_components=["inline-multiblock.json", "inline-entry-backedge.json", "inline-candidates.json"])


class SecondaryEntryProbe(InlineMultiblockProbe):
    def __init__(self, image):
        super().__init__(image)
        install_native_candidate_worker(self, image)
        self.machine.hook_add(UC_HOOK_CODE, self.note_callee, begin=CLONE, end=CLONE)

    def note_callee(self, uc, address, size, data):
        self.callee, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q")

    def candidate(self):
        result = self.reserve(16)
        self.put(self.callee + 0xF8, "B", 1)
        assert self.get(self.callee + 0xE8, "I") == (1,)
        output = self.call(SUMMARY, ((UC_X86_REG_RCX, result), (UC_X86_REG_RDX, self.callee)), count=2000)
        assert output == result and self.get(result, "B3xIB") == (0, 0, 1)


def with_secondary_entry(base, mode, tail, host_quality, callee_quality, count, entry, kind):
    graph, cursor, registered, cfi = base
    graph = list(graph)
    index = len(graph)
    copied_count = 1 if callee_quality == 1.0 and entry != UNKNOWN_COUNT else count
    if host_quality == 1.0:
        copied_count = int(copied_count * (count / entry if entry not in (0, UNKNOWN_COUNT) else 0))
    edges = ()
    if mode != "end" and not tail and kind != "trap":
        continuation = cursor[0]
        edges = ((continuation, copied_count, 0),)
        hits, rows, outgoing, incoming = graph[continuation]
        graph[continuation] = (hits, rows, outgoing, (*incoming, index))
    rows = (CALLEE_NOP, Row("INT3", 0x309)) if kind == "trap" else (CALLEE_NOP,)
    graph.append((copied_count, rows, edges, ()))
    return tuple(graph), cursor, (*registered, index), (*cfi, 7)


def compare(image):
    probe = SecondaryEntryProbe(image)
    totals, witnesses = Counter(), []
    for mode, tail, host_quality, callee_quality, count, entry, backedge, kind in product(
        ("end", "reuse", "split"), (False, True), (0.5, 1.0), (0.5, 1.0), (20, 60),
        (40, UNKNOWN_COUNT), (False, True), ("nop", "trap"),
    ):
        if tail and mode != "end":
            continue
        actual = probe.multiblock(mode=mode, tail=tail, host_quality=host_quality, callee_quality=callee_quality,
                                  count=count, entry=entry, entry_backedge=backedge, secondary=kind)
        baseline = (backedge_model if backedge else expected_graph)(mode, tail, host_quality, callee_quality, count, entry)
        expected = with_secondary_entry(baseline, mode, tail, host_quality, callee_quality, count, entry, kind)
        assert actual == expected, (mode, tail, host_quality, callee_quality, count, entry, backedge, kind, actual, expected)
        probe.candidate()
        graph, cursor, registered, _ = actual
        totals.update(cases=1, copied_extra_entries=1, candidate_rejections=1, added_continuation_edges=len(graph[-1][2]))
        if mode == "split" and host_quality == callee_quality == 1.0 and count == 60 and entry == 40 and not backedge:
            witnesses.append(dict(secondary_end=kind, exit_block=len(graph) - 1, cursor=cursor, registered=registered,
                                  extra_entry_edges=graph[-1][2]))
    return dict(comparisons=dict(totals), secondary_entry_witnesses=witnesses)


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
