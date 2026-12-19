"""Follow secondary entries and raw edge weights through native CFG normalization."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.profile_records import U64_MAX
from .audit_intel_cdsort_layout import ALIGNED_ALLOCATE, ALIGNED_FREE
from .audit_intel_early_cfg import NativeEarlyCFG, RANGES as EARLY_RANGES
from .audit_intel_icp_call_cfg import RANGES as CFG_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import RANGES as CLONE_RANGES
from .audit_intel_inline_multiblock import RANGES as INLINE_RANGES
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_ntstore_loop import RANGES as X86_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_raw_branch_pairs import RANGES as RAW_RANGES
from .audit_intel_secondary_entry_cfg import CASES
from .audit_intel_secondary_entry_ordinals import ORDINAL
from .audit_intel_secondary_entry_profiles import CFGProfileProbe, profile_records
from .audit_intel_split_branch_sizing import RANGES as BRANCH_RANGES
from .audit_intel_split_exception_bridges import RANGES as BRIDGE_RANGES
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


NOP_ENTRY = ("nop_entry", bytes.fromhex("48 89 c8 90 48 89 d0 c3"), (3, 4), (3, 4))
ANNOTATE = BRIDGE_RANGES["set_typed_operand_annotation"][0]
METHODS = ((0x5D8, 0x3A2B20), (0x940, 0x39DE20))
SUPPORT = {
    "locate_entry_block": CLONE_RANGES["locate_entry_block"],
    "clear_successors": CFG_RANGES["clear_successors"],
    "read_branch_label": INLINE_RANGES["read_branch_label"],
    "set_typed_operand_annotation": BRIDGE_RANGES["set_typed_operand_annotation"],
    "detect_tail_call_annotation": RAW_RANGES["detect_tail_call_annotation"],
    **{name: BRANCH_RANGES[name] for name in (
        "resolve_branch_target", "find_cfg_successor", "update_pseudo_count", "move_remaining_instructions",
    )},
    **{name: X86_RANGES[name] for name in ("read_x86_condition", "is_x86_jcc_opcode", "dynamic_branch_predicate")},
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, {**EARLY_RANGES, **SUPPORT})
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    for site, operands in (
        (0x32FEE3, "0x2c5210"), (0x32FF69, "0x2c4800"), (0x32FFB7, "0x29d5e0"),
        (0x32FFF0, "dword ptr [rsi + 0x30], 2"), (0x330003, "r12"), (0x33001C, "0x2a71b0"),
        (0x2A73A8, "0x30ee10"), (0x2A745F, "0x2c4c30"), (0x2C4D31, "rcx, [rax + rdx]"),
        (0x2C4D44, "qword ptr [rsp + 0x28], rdi"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ProfileNormalizationProbe(NativeEarlyCFG, CFGProfileProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_early_cfg(image)
        map_ranges(self.machine, image, SUPPORT.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        for address, service in ((ALIGNED_ALLOCATE, self.allocate), (ALIGNED_FREE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, service, begin=address, end=address)

    def prepare_normalizer(self, owner):
        tree = self.reserve(0x40)
        put_address_tree(self, tree, ())
        self.put(owner + 0x3A8, "2Q", tree, 0)
        self.put(owner + 0x3F0, "Q2I", owner + 0x400, 0, 0)

    def snapshot(self, owner):
        def offset(block):
            return self.get(block + 0x80, "I")[0]

        blocks = self.vector(owner + 0x3E0)
        assert self.vector(owner + 0x410) == blocks
        fragment, = self.vector(owner + 0x400)
        assert self.get(fragment + 0x10, "I") == (len(blocks),)
        rows = []
        for pos, block in enumerate(blocks):
            assert self.get(block + 0xA0, "2I") == (pos, pos)
            assert self.get(block + 0xC1, "B") == (1,)
            first, last = self.get(block, "2Q")
            insts = [self.instruction(addr)[0] for addr in range(first, last, 32)]
            targets = self.vector(block + 0x28)
            info, n = self.get(block + 0x38, "QI")
            assert n == len(targets)
            rows.append(dict(start=offset(block), code=insts, predecessors=[offset(p) for p in self.vector(block + 0x18)],
                             successors=[(offset(dst), *self.get(info + 16 * i, "2Q")) for i, dst in enumerate(targets)]))
        retired = self.vector(owner + 0x3F0)
        assert all(self.get(block + 0xC1, "B") == (0,) for block in retired)
        return rows, [offset(block) for block in retired]

    def replay(self, decoder, registers, disassembly, case, start, requested, variant, dynamic, remove_nops):
        _, body, offsets, _ = case
        owner, partition, graph, ordinals = self.build_graph(decoder, registers, disassembly, case, start, requested)
        records = profile_records(disassembly, body, start, offsets[0], variant)
        self.attach(owner, start, body, partition, graph, records)
        self.prepare_normalizer(owner)
        if case != NOP_ENTRY:
            first = self.vector(owner + 0x3E0)[0]
            begin, end = self.get(first, "2Q")
            assert end == begin + 32 and self.instruction(begin)[0].startswith("JCC")
            if dynamic:
                self.invoke(ANNOTATE, BUILDER, begin, 9, 13)
            assert self.invoke(SUPPORT["dynamic_branch_predicate"][0], BUILDER, begin) & 0xFF == dynamic
        before, retired = self.snapshot(owner)
        assert not retired
        primary_count = self.get(owner + 0x1A8, "Q")
        blocks = self.vector(owner + 0x3E0)
        counts = {block: self.get(block + 0x98, "Q") for block in blocks}
        stats = self.normalize_native(owner, remove_nops)
        after, retired = self.snapshot(owner)
        assert self.get(owner + 0x1A8, "Q") == primary_count
        assert all(self.get(block + 0x98, "Q") == counts[block] for block in self.vector(owner + 0x3E0))
        for start_offset, ordinal in ordinals.items():
            assert self.invoke(ORDINAL, owner, self.labels[owner, start_offset][1]) == ordinal
        repeat_stats = self.normalize_native(owner, remove_nops)
        assert self.snapshot(owner) == (after, retired)
        return dict(before=before, after=after, retired=retired, statistics=stats, repeat_statistics=repeat_stats,
                    ordinals=ordinals)


def check_branch(result, duplicate, variant, dynamic):
    before = result["before"]
    first, target = before[:2]
    count = 0 if variant == "empty" else 17
    misses = {"empty": 0, "entries_and_edges": 3, "unknown_misses": U64_MAX}[variant]
    taken = 2 if duplicate else 6
    assert first["code"] == ["JCC_1"]
    assert first["successors"] == [(taken, count * (2 if duplicate else 1), misses), (2, 0, 0)]
    assert target["predecessors"] == ([0, 0] if duplicate else [0])
    expected = before.copy()
    if duplicate and not dynamic:
        expected[0] = {**first, "code": [], "successors": [(taken, count * 2, 0)]}
    assert result["after"] == expected and not result["retired"]
    assert result["statistics"] == (0, 0, int(duplicate))
    assert result["repeat_statistics"] == (0, 0, int(duplicate and dynamic))


def check_nop_entry(result, requested, remove_nops):
    entry, padding, target = result["before"]
    assert padding == dict(start=3, code=["NOOP"], predecessors=[0], successors=[(4, 0, 0)])
    assert entry["successors"] == [(3, 0, 0)] and target["predecessors"] == [3]
    retire = remove_nops and 3 not in requested
    if retire:
        expected = [{**entry, "successors": [(4, 0, 0)]}, {**target, "predecessors": [0]}]
    else:
        expected = [entry, {**padding, "code": [] if remove_nops else ["NOOP"]}, target]
    assert result["after"] == expected and result["retired"] == ([3] if retire else [])
    assert result["statistics"] == (int(remove_nops), int(retire), 0)
    assert result["repeat_statistics"] == (0, 0, 0)


def compare(image):
    probe, decoder = ProfileNormalizationProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for case in (CASES[-1], CASES[1], NOP_ENTRY):
        name, body, offsets, _ = case
        if case == NOP_ENTRY:
            combinations = product((NORMAL, FRAGMENT), ((), (3,), (4,), (3, 4)),
                                   ("empty", "secondary_only"), (False,), (False, True))
        else:
            combinations = product((NORMAL, FRAGMENT), ((), (offsets[0],), (offsets[0], offsets[-1])),
                                   ("empty", "entries_and_edges", "unknown_misses"), (False, True), (False,))
        for start, requested, variant, dynamic, remove_nops in combinations:
            result = probe.replay(decoder, registers, disassembly, case, start, requested, variant, dynamic, remove_nops)
            totals.update(graphs=1, normalization_calls=2, secondary_ordinals=len(result["ordinals"]),
                          duplicates_encountered=result["statistics"][2], retired_blocks=len(result["retired"]))
            if case == NOP_ENTRY:
                check_nop_entry(result, requested, remove_nops)
                totals.update(nops_removed=int(remove_nops), empty_secondary_entries_retained=int(remove_nops and 3 in requested))
                save = start == NORMAL and variant == "secondary_only" and remove_nops and requested in ((), (3,))
            else:
                duplicate = case == CASES[-1]
                check_branch(result, duplicate, variant, dynamic)
                totals.update(ordinary_pairs_collapsed=int(duplicate and not dynamic),
                              dynamic_pairs_retained=int(duplicate and dynamic), distinct_pairs=int(not duplicate))
                save = start == NORMAL and len(requested) == 1 and (variant == "entries_and_edges" or
                        (duplicate and not dynamic and variant == "unknown_misses"))
            record = dict(case=name, source=body.hex(), registered=requested, profile=variant,
                          dynamic=dynamic, remove_nops=remove_nops, **result)
            digest.update(repr((start, record)).encode("ascii"))
            if save:
                witnesses.append(record)
    return dict(totals=dict(totals), statistics_fields=["function_had_nops_removed", "blocks_retired", "duplicate_pairs_found"],
                witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["secondary-entry-profiles.json", "early-cfg.json"],
                  fixtures=["same native blocks consumed by the CFG builder, profile writers and normalizer",
                            "well-formed x64 functions, constructed BTF0 records, empty jump-table directory, supplied allocator",
                            "optional type-nine annotation set by the native annotation writer",
                            "isolated worker entries, intervening profile and pass dispatch omitted"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
