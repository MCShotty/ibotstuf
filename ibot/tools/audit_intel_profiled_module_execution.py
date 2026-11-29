"""Drive a synthetic module's native layout and writer from raw profile records."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn.x86_const import UC_X86_REG_R8

from ibot.reference.function_order import ProfiledFunction
from ibot.reference.profile_records import BRANCH, U64_MAX, attach_section
from .audit_intel_inline_multiblock import CloneProfile
from .audit_intel_module_layout import ModuleLayoutProbe
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_module_execution import write_inlined_module
from .audit_intel_optimized_static_execution import BASES, CALLEE, CALLEE_OFFSET, execute
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_package_block_counts import BlockCountProbe
from .audit_package_entry_profile_counts import NativeEntryCounts
from .audit_package_profile_queries import QUERY
from .audit_package_successor_profiles import SuccessorProfileProbe


TEXT_RVA = 0x1000
CALLER, COMPANION, LEAF = (TEXT_RVA + offset for offset in SOURCE_OFFSETS)
CALLEE_RVA = TEXT_RVA + CALLEE_OFFSET
MODULE_BASES = (BASES[0], 0x180000000)
TAKEN, FALLTHROUGH = CALLEE_RVA + 4, CALLEE_RVA + 3


class RawModuleProfileProbe(NativeEntryCounts, SuccessorProfileProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_entry_counts(image)

    def transfer_count(self, source, destination):
        head, = self.get(self.output + 0x20, "Q")
        self.machine.reg_write(UC_X86_REG_R8, destination)
        return self.call(QUERY, head, source)


def branch_records(prefix, pad, caller_samples, call_weight, shared_callee, favor_taken, unknown_miss):
    callee_samples = caller_samples + shared_callee
    taken = callee_samples * (3 if favor_taken else 1) // 4
    fallthrough = callee_samples - taken
    caller_taken = taken * caller_samples // callee_samples
    miss = U64_MAX if unknown_miss else 3
    # Branch and fall-through rows use decoded source and target RVAs.
    return (
        (1, 0, 0x10, COMPANION, 300, 0), (1, 0, 0x20, CALLER, caller_samples - call_weight, 0),
        (1, 0, 0x30, LEAF, 1, 0), (1, 0, 0x40, CALLEE_RVA, shared_callee, 0),
        (0, 0, COMPANION + pad, CALLER, call_weight, 0), (0, 0, CALLER + prefix, CALLEE_RVA, caller_samples, 0),
        (0, 0, CALLEE_RVA + 1, TAKEN, taken // 3, U64_MAX),
        (0, 0, CALLEE_RVA + 1, TAKEN, taken - taken // 3, miss),
        (0, 0, CALLEE_RVA + 1, FALLTHROUGH, fallthrough, 2),
        (0, 0, CALLEE_RVA + 7, CALLER + prefix + 5, caller_taken, 0),
        (0, 0, CALLEE_RVA + 3, CALLER + prefix + 5, caller_samples - caller_taken, 0),
    )


def attach_profile(raw, blocks, records, extents, prefix, pad):
    branch = b"".join(BRANCH.pack(*row) for row in records)
    base, start = MODULE_BASES[0], MODULE_BASES[0] + TEXT_RVA
    keys = (branch, b"", MODULE_BASES, 0, start, 0x200)
    outgoing, incoming, intervals = raw.attach(*keys)
    assert (outgoing, incoming, intervals) == attach_section(records, (), MODULE_BASES, 0, start, 0x200)
    assert blocks.attach(*keys) == (outgoing, incoming, intervals)
    bounds = tuple((TEXT_RVA + lo, hi - lo) for lo, hi in extents) + ((CALLEE_RVA, len(CALLEE)),)
    counts = []
    for rva, size in bounds:
        address = base + rva
        actual = raw.entry_counts(address, size, U64_MAX, 0)
        selected = incoming[address]
        expected = (sum(count for source, (count, _) in selected.items() if not address <= source < address + size),
                    sum(count for count, _ in selected.values()))
        assert actual == expected
        counts.append(actual)
    edge_rows = tuple(raw.edges(base + CALLEE_RVA, 1, 2, (TAKEN - CALLEE_RVA, FALLTHROUGH - CALLEE_RVA), ((0, 0), (0, 0))))
    assert edge_rows == tuple(outgoing[base + CALLEE_RVA + 1][base + rva] for rva in (TAKEN, FALLTHROUGH))
    call_weight = raw.transfer_count(base + COMPANION + pad, base + CALLER)
    call_count = raw.transfer_count(base + CALLER + prefix, base + CALLEE_RVA)
    assert call_weight == outgoing[base + COMPANION + pad][base + CALLER][0]
    assert call_count == outgoing[base + CALLER + prefix][base + CALLEE_RVA][0] == counts[0][1]
    continuation = CALLER + prefix + 5
    block_rvas = (TAKEN, FALLTHROUGH, continuation)
    block_counts = tuple(blocks.incoming_count(base + rva, 0, True) for rva in block_rvas)
    assert block_counts == tuple(sum(count for count, _ in incoming[base + rva].values()) for rva in block_rvas)
    successor, = raw.edges(base + CALLER, prefix, None, (prefix + 5,), ((0, 0),))
    assert successor == (0, 0)
    profile = CloneProfile(block_counts[:2], tuple(miss for _, miss in edge_rows), block_counts[2], successor)
    return tuple(counts), tuple(count for count, _ in edge_rows), call_weight, call_count, profile


def verify_profile_addresses(decoder, code, prefix, pad):
    for source, target, mnemonic in ((CALLER + prefix, CALLEE_RVA, "call"), (COMPANION + pad, CALLER, "call"),
                                      (CALLEE_RVA + 1, TAKEN, "jne")):
        instruction = next(decoder.disasm(code[source - TEXT_RVA:], source, count=1))
        assert instruction.mnemonic == mnemonic and int(instruction.op_str, 16) == target
        if mnemonic == "jne":
            assert source + instruction.size == FALLTHROUGH
    for source in (CALLEE_RVA + 3, CALLEE_RVA + 7, CALLER + prefix + 5):
        assert code[source - TEXT_RVA] == 0xC3


def compare(image):
    raw, block_counts = RawModuleProfileProbe(image), BlockCountProbe(image)
    optimizer, encoder = ModuleLayoutProbe(image), EmissionProbe(image)
    writer = ModuleRelocationWriter(image, optimizer.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    addresses = tuple(BASES[0] + TEXT_RVA + offset for offset in SOURCE_OFFSETS)
    optimizer.addresses = addresses
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    branch_orders, function_orders = set(), set()
    for count, weight, additional, direction, missing, prefix in product(
        (300, 1500), (0, 300), (False, True), (False, True), (False, True), (1, 9),
    ):
        pad = 7
        original, extents = original_module(prefix, pad)
        verify_profile_addresses(decoder, original, prefix, pad)
        records = branch_records(prefix, pad, count, weight, count // 2 if additional else 0, direction, missing)
        counts, edges, edge_weight, call_count, profile = attach_profile(raw, block_counts, records, extents, prefix, pad)
        rows = tuple(ProfiledFunction(address, None, counts[i][0], 1.0) for i, address in enumerate(addresses))
        caller_count, _ = counts[0]
        _, callee_entry = counts[-1]
        inlined = optimizer.inline_caller(call_count, prefix, edges, entry=callee_entry,
                                         clone_profile=profile, caller_count=caller_count)
        optimized = write_inlined_module(optimizer, writer, encoder, inlined, rows, edge_weight, pad)
        result = optimized.image
        output, original_rva, static_rva, image_hash = write_linked_image(
            pe_writer, decoder, result, original, extents, entry_offset=SOURCE_OFFSETS[1],
        )
        assert original_rva == TEXT_RVA + SOURCE_OFFSETS[1]
        for entry, zero, base in product(range(3), (False, True), BASES):
            inputs = dict(zero_flag=zero, accumulator=0x123456789ABCDEF, argument=19)
            old = execute(original, base + TEXT_RVA, entry_offset=SOURCE_OFFSETS[entry], **inputs)
            new = execute(output, base + static_rva, entry_offset=result.metadata[addresses[entry], 0][0], **inputs)
            assert new == old
            totals["execution_pairs"] += 1
        branch_orders.add(optimized.block_order)
        function_orders.add(optimized.function_order)
        totals.update(images=1, input_branch_records=len(records), function_counts=len(counts),
                      persisted_unknown_misses=profile.edge_misses.count(U64_MAX), scaled_callee_counts=callee_entry != call_count,
                      emitted_fixups=len(result.fixups), joined_functions=optimized.joins)
        digest.update(bytes.fromhex(image_hash) + repr((counts, edges, edge_weight, profile, result.metadata)).encode("ascii"))
        if count == 1500 and prefix == 9 and missing and additional:
            witnesses.append(dict(counts=counts, source_edges=edges, misses=profile.edge_misses,
                                  cloned_edges=inlined[0][2], function_order=[addr - BASES[0] for addr in optimized.function_order],
                                  block_order=optimized.block_order, call_weight=edge_weight, file_sha256=image_hash))
    assert len(branch_orders) > 1 and len(function_orders) > 1
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest,
                  components=["package-profile-records.json", "package-successor-profiles.json", "package-entry-profile-counts.json",
                              "package-block-counts.json", "optimized-module-execution.json"],
                  fixtures=["constructed branch records at synthetic PE instruction and block addresses",
                            "decoded graph and supplied direct inlining decision", "profile fields copied between emulators",
                            "in-memory PE emission and execution"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
