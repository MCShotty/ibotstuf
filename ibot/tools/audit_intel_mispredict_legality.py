"""Replay the native conditional-region legality check with cached live-register masks."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import build_nested_regions, region_flags_are_legal
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_live_state import RANGES as LIVE_RANGES, STATE_TAG
from .audit_intel_icp_live_transfer import METHODS, REGISTER_COUNT, WORD_COUNT, words
from .audit_intel_mispredict_nested_regions import NestedRegionProbe
from .audit_intel_mispredict_region_entry import OWNER, block, node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, VTABLE


LEGALITY, CHECK, LOOKUP, FILL = 0x8622F0, 0x863460, 0x35D8E0, 0x172CE00
REGION, PAIR, MANAGER, ANALYSIS, BUCKETS, SENTINEL, ALIASES = (
    0x5380000 + offset for offset in (0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600)
)
BUCKET_COUNT = 8
RANGES = {
    "legality_stage": (LEGALITY, 0x862332),
    "walk_region_and_check_live_flags": (CHECK, 0x863B3D),
    "get_region_context": (0x859DA0, 0x859DAC),
    "push_pending_node": (0x8315C0, 0x83168D),
    "grow_pending_storage": (0x2AA090, 0x2AA22E),
    "destroy_pending_storage": (0x2A9F90, 0x2AA058),
    "copy_mask_words": (0x277700, 0x2777BE),
    "intersect_live_and_alias_masks": (0x390BD0, 0x390CB2),
    "flags_register": (0x3A1070, 0x3A1076),
    "aliases": (0x30EF10, 0x30EF36),
    **{name: LIVE_RANGES[name] for name in ("get_or_initialize_liveness_analysis", "read_live_out_state",
                                          "get_live_in_annotation")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for role in ("flags_register", "aliases"):
        slot, target = METHODS[role]
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x862314, "xor", "r9d, r9d"), (0x862327, "call", "0x863460"),
        (0x86358E, "je", "0x86375c"), (0x863A12, "jne", "0x863ac9"),
        (0x86376C, "je", "0x86388f"), (0x86377F, "cmp", "rax, 0x20"),
        (0x8637AE, "call", "0x823440"), (0x8637BD, "call", "qword ptr [rdx + 0x548]"),
        (0x8637DC, "call", "0x35d8e0"), (0x863827, "call", "qword ptr [rax + 0x608]"),
        (0x863834, "call", "0x390bd0"), (0x863854, "jne", "0x863ae0"),
        (0x863898, "mov", "r11, qword ptr [rbx + 0x68]"),
        (0x3A1070, "mov", "eax, 0x1c"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    names, uses, _ = decode_aliases(image)
    return dict(ranges=ranges, flags_register=EFLAGS, aliases=[names[i] for i in sorted(uses[EFLAGS])],
                synthetic_inputs=["decoded blocks, postdominators and cached live-in masks",
                                  "instruction suitability and runtime allocation and byte fill"])


class LegalityProbe(NestedRegionProbe):
    def __init__(self, image):
        super().__init__(image)
        mapped = {page for start, end, _ in self.machine.mem_regions() for page in range(start, end + 1, 0x1000)}
        for start, end in RANGES.values():
            for page in range(start & -0x1000, end, 0x1000):
                if page not in mapped:
                    self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
                    mapped.add(page)
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(REGION, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(FILL, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=FILL, end=FILL)
        self.machine.hook_add(UC_HOOK_CODE, self.record_lookup, begin=LOOKUP, end=LOOKUP)
        self.put(PAIR, "2Q", REGION, BUILDER)
        self.put(OWNER + 0x68, "Q", MANAGER)
        self.put(MANAGER + 0x30, "Q", ANALYSIS)
        self.put(ANALYSIS + 8, "IB", STATE_TAG, 1)
        self.put(ANALYSIS + 0x10, "Q", CONTEXT)
        self.put(ANALYSIS + 0x30, "Q", SENTINEL)
        self.put(ANALYSIS + 0x40, "Q", BUCKETS)
        self.put(ANALYSIS + 0x58, "Q", BUCKET_COUNT - 1)
        for role in ("flags_register", "aliases"):
            slot, target = METHODS[role]
            self.put(VTABLE + slot, "Q", target)
        _, uses, _ = decode_aliases(image)
        self.aliases = frozenset(uses[EFLAGS])
        self.put(BUILDER + 0x1A8, "Q", ALIASES)
        self.write_mask(ALIASES + 72 * EFLAGS, ALIASES + 0x900, words(self.aliases))

    def fill(self, uc, address, size, data):
        dest, byte, length, _ = self.arguments()
        assert length < 0x1000
        self.machine.mem_write(dest, bytes([byte & 255]) * length)
        uc.reg_write(UC_X86_REG_RAX, dest)

    def record_lookup(self, uc, address, size, data):
        analysis, _, position, _ = self.arguments()
        tag, key = self.get(position, "B7xQ")
        assert analysis == ANALYSIS and tag in (0, 1)
        label = self.instruction_ids[key][0] if tag else self.block_ids[key]
        self.checks.append((label, tag))

    def write_mask(self, state, buffer, values):
        self.put(state, "QII", buffer, WORD_COUNT, WORD_COUNT)
        self.put(state + 0x40, "I", REGISTER_COUNT)
        self.put(buffer, f"{WORD_COUNT}Q", *values)

    def seed_states(self, live, empty):
        buckets = {}
        masks = []
        for label, registers in live.items():
            self.put(node(label) + 0x40, "Q", OWNER)
            first, = self.get(block(label), "Q")
            if label in empty:
                self.put(block(label) + 8, "Q", first)
                entry = self.reserve(0x60)
                key = block(label)
                digest = 0xCBF29CE484222325
                for byte in struct.pack("<Q", key):
                    digest = ((digest ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
                buckets.setdefault(digest & (BUCKET_COUNT - 1), []).append((entry, key))
                state = entry + 0x18
            else:
                owner = self.reserve(0x50)
                opcode, flags, location = self.get(first, "IIQ")
                operands = self.instruction(first)[3] + ((MARKER, 0), (IMMEDIATE, (STATE_TAG << 56) | owner))
                self.put_instruction(first, self.reserve(16 * len(operands)), opcode, flags, location, operands)
                state = owner + 8
            values = words(registers)
            buffer = self.reserve(8 * WORD_COUNT)
            self.write_mask(state, buffer, values)
            masks.append((buffer, values))
        for bucket in range(BUCKET_COUNT):
            entries = buckets.get(bucket, ())
            following = SENTINEL
            for entry, key in reversed(entries):
                self.put(entry + 8, "2Q", following, key)
                following = entry
            last = entries[-1][0] if entries else SENTINEL
            self.put(BUCKETS + 16 * bucket, "2Q", last, following)
        return masks

    def legality(self, head, exit_block, live, empty, include_endpoints):
        masks = self.seed_states(live, empty)
        self.put(REGION + 0x30, "2Q", node(head), node(exit_block))
        previous_allocations = self.allocations.copy()
        self.checks = []
        if include_endpoints:
            result = self.call(CHECK, ((UC_X86_REG_RCX, node(head)), (UC_X86_REG_RDX, node(exit_block)),
                                       (UC_X86_REG_R8, PAIR), (UC_X86_REG_R9, 1)), count=40_000)
        else:
            result = self.call(LEGALITY, ((UC_X86_REG_RDX, REGION),), count=40_000)
        assert result in (0, 1) and self.allocations == previous_allocations
        assert all(self.get(buffer, f"{WORD_COUNT}Q") == values for buffer, values in masks)
        return bool(result), tuple(self.checks)


def compare(image):
    probe = LegalityProbe(image)
    shapes = (
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (3,), (1,), ()), {0: 3}),
        (((1, 2), (3,), (3,), (4,), ()), {0: 4}),
        (((1, 3), (3,), (), (2,)), {0: 3}),
        (((1, 2), (6,), (3, 4), (5,), (5,), (6,), ()), {0: 6, 2: 5}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
        (((1, 2), (3, 4), (4, 5), (6,), (6,), (6,), ()), {0: 6, 1: 6, 2: 6}),
    )
    digest = hashlib.sha256()
    totals = dict(cases=0, admitted=0, rejected=0, instruction_lookups=0, empty_block_lookups=0,
                  skipped_endpoint_cases=0, checked_endpoint_cases=0, nested_cases=0, repeated_lookups=0)
    for (adjacency, postdom), reverse, endpoints in product(shapes, (False, True), (False, True)):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        conditions = {label: (label + 3) % 16 for label in postdom}
        exit_block = postdom[0]
        expected_regions = build_nested_regions(0, graph, postdom, conditions, frozenset())
        assert expected_regions.admitted
        flag_sets = ((), *[(label,) for label in graph], tuple(graph), (0, exit_block), (1, 2))
        empty_sets = ((), tuple(graph), tuple(label for label in graph if label % 2 == 0))
        for flags, empty in product(flag_sets, empty_sets):
            probe.prepare_nested(graph, postdom, conditions, frozenset())
            assert probe.nested() == expected_regions
            live = {label: frozenset((label + 1, 65, 129, REGISTER_COUNT - 1, *((EFLAGS,) if label in flags else ())))
                    for label in graph}
            expected, order = region_flags_are_legal(0, exit_block, expected_regions.links, live, probe.aliases,
                                                      include_endpoints=endpoints)
            actual, calls = probe.legality(0, exit_block, live, empty, endpoints)
            assert (actual, calls) == (expected, tuple((label, int(label not in empty)) for label in order)), (
                graph, flags, empty, endpoints, actual, calls, expected, order,
            )
            digest.update(json.dumps((actual, calls)).encode())
            totals["cases"] += 1
            totals["admitted" if actual else "rejected"] += 1
            totals["instruction_lookups"] += sum(tag for _, tag in calls)
            totals["empty_block_lookups"] += sum(not tag for _, tag in calls)
            totals["checked_endpoint_cases" if endpoints else "skipped_endpoint_cases"] += 1
            totals["nested_cases"] += len(postdom) > 1
            totals["repeated_lookups"] += len(calls) - len(set(calls))
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
