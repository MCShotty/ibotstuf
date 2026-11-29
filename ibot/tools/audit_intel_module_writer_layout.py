"""Follow Intel's writer order into the global block offsets of a synthetic PE."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.function_order import ProfiledFunction, function_emission_order
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_branch_layout import Block
from .audit_intel_function_data import CONTROLLER as FIXUP_CONTROLLER
from .audit_intel_function_data_emission import LAYOUT_BASE, WRITER
from .audit_intel_function_emission_order import (
    CONTROLLER, OPTION_RECORDS, ORIGINAL_BASE, RECORDS_READY, FunctionEmissionOrderProbe,
)
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_inline_late_cfg import emit
from .audit_intel_module_layout import ModuleLayoutProbe, prepare_caller_blocks
from .audit_intel_module_static_execution import BASES, SOURCE_OFFSETS, ModuleCallFixupProbe, encode_companions, original_module
from .audit_intel_optimized_static_execution import clear_branches, execute, write_and_read
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe


FLATTENED = 0x15090C
FRAGMENT_MODE = OPTION_RECORDS + 0x30
FRAGMENT_COUNT_OPTION = (0x65411, 0x65448)
RANGES = {
    "derive_fragment_count": (0x14F714, 0x14F730),
    "flatten_function_order_by_fragment": (RECORDS_READY, FLATTENED),
    "initialize_split_option": FRAGMENT_COUNT_OPTION,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x65430], 1)) == b"Settings::ColdHotSplit"
    assert instructions[0x65418].operands[1].imm == 1
    for site, mnemonic, operands in (
        (0x14F722, "cmp", "dword ptr [rax + 0x30], 1"), (0x1505D7, "cmp", "byte ptr [rcx + 0xf9], 0"),
        (0x15071F, "cmp", "dword ptr [rax + 0xbc], r15d"), (0x1507D2, "call", "0xa0cc0"),
        (0x1507F8, "mov", "qword ptr [rcx + r15*8], rax"), (0x150819, "mov", "byte ptr [rax + 0x38], 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return ranges


class ModuleBlockOrderProbe(FunctionEmissionOrderProbe):
    code_ranges = {**FunctionEmissionOrderProbe.code_ranges, "flatten_function_order_by_fragment": RANGES["flatten_function_order_by_fragment"]}

    def emit(self, records, excluded, reorder):
        self.function_records = records
        self.machine.ctl_flush_tb()
        self.emission = super().emit(records, excluded, reorder)
        return self.emission

    def flatten(self, layouts, capacity=0):
        assert layouts.keys() == self.function_records.keys()
        keyed, entries = {}, {}
        for address, function in self.function_records.items():
            tags = layouts[address]
            blocks = tuple(self.reserve(0xC0) for _ in tags)
            begin = self.reserve(8 * len(tags)) if tags else 0
            if tags:
                self.put(begin, f"{len(blocks)}Q", *blocks)
            self.put(function + 0x408, "I", 1 + max(tags, default=0))
            self.put(function + 0x410, "Q2I", begin, len(tags), len(tags))
            for index, (block, fragment) in enumerate(zip(blocks, tags, strict=True)):
                self.put(block + 0xBC, "I", fragment)
                keyed[block] = (address, index)
                entries.setdefault((address, fragment), block)

        storage = self.reserve(8 * capacity) if capacity else 0
        self.put(CONTROLLER + 0x228, "3Q", storage, storage, storage + 8 * capacity)
        for offset in (0x40, 0x50, 0x368):
            head = self.reserve(NODE_SIZE)
            put_address_tree(self, head, ())
            self.put(CONTROLLER + offset, "2Q", head, 0)
        count, = self.get(FRAME + 0x298, "B")
        assert count == (2 if self.get(FRAGMENT_MODE, "I")[0] else 1)
        initial_diagnostics = len(self.diagnostics)
        self.run_span(RECORDS_READY, FLATTENED, instruction_limit=900_000)
        excessive = sum(max(layouts[address], default=0) >= count for address in self.emission.emitted)
        assert len(self.diagnostics) - initial_diagnostics == excessive * count

        begin, end, _ = self.get(CONTROLLER + 0x228, "3Q")
        physical = self.get(begin, f"{(end - begin) // 8}Q") if begin else ()
        layout = tuple(keyed[block] for block in physical)
        expected = tuple((address, i) for fragment in range(count) for address in self.emission.emitted
                         for i, tag in enumerate(layouts[address]) if tag == fragment)
        assert layout == expected
        descriptors, size = self.get(CONTROLLER + 0x368, "2Q")
        actual = self.read_tree(descriptors)
        assert size == len(actual) == len(physical) and set(actual) == set(physical)
        for i, block in enumerate(physical):
            address, index = keyed[block]
            fragment = layouts[address][index]
            assert self.get(actual[block] + 0x30, "QB") == (i, block == entries[address, fragment])
        for fragment, index in enumerate((0x40, 0x50)):
            expected_entries = {entries[address, fragment]: ordinal for ordinal, address in enumerate(self.emission.emitted)
                                if fragment < count and (address, fragment) in entries}
            head, used = self.get(CONTROLLER + index, "2Q")
            assert self.read_tree(head) == expected_entries and used == len(expected_entries)
        for row, address in zip(self.rows(CONTROLLER + 0x28, 0x58), self.emission.emitted, strict=True):
            slots, = self.get(row + 8, "Q")
            assert self.get(slots, "2Q") == tuple(entries.get((address, i), 0) if i < count else 0 for i in range(2))
        return layout, excessive * count


def compare_fragments(writer):
    addresses = tuple(ORIGINAL_BASE + 0x1000 * (i + 1) for i in range(5))
    order = dict(zip(addresses, (4, 0, 2, None, 1), strict=True))
    rows = tuple(ProfiledFunction(address, order[address], 100, 1.0) for address in addresses)
    totals = Counter()
    digest = hashlib.sha256()
    for tags, mode, excluded, capacity, reorder in product(
        (((0, 0, 1), (0, 1), (0,), (1, 1), ()), ((0,), (0, 0), (), (0,), (0, 0))),
        (0, 1, 2), ((), (addresses[1],), addresses), (0, 24), (False, True),
    ):
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, "I", mode)
        observed = writer.emit(writer.seed_functions(rows), excluded, reorder)
        assert observed == function_emission_order(order, excluded, reorder=reorder)
        fragments = dict(zip(addresses, tags, strict=True))
        layout, diagnostics = writer.flatten(fragments, capacity)
        totals.update(runs=1, blocks=len(layout), secondary_blocks=sum(fragments[address][index] for address, index in layout),
                      diagnostics=diagnostics)
        digest.update(repr((observed, layout, diagnostics)).encode("ascii"))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest())


def compare_images(image, writer):
    optimizer, encoder = ModuleLayoutProbe(image), EmissionProbe(image)
    fixups, padding, call_fixups = BranchFixupProbe(image), BlockAlignmentProbe(image), ModuleCallFixupProbe(image)
    pe_writer = StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for profile, prefix, count, weight, pad, place_leaf_last in product(
        ((30, 4), (4, 30)), (1, 9, 16), (100, 1500), (0, 300), (1, 7), (False, True),
    ):
        section_alignment = 0x1000
        addresses = tuple(BASES[0] + section_alignment + offset for offset in SOURCE_OFFSETS)
        optimizer.addresses = addresses
        rows = tuple(ProfiledFunction(addr, None, hits, 1.0) for addr, hits in zip(addresses, (count, 300, 1), strict=True))
        inlined = optimizer.inline_caller(9000, prefix, profile)
        optimizer.reorder(inlined)
        writer.put(FRAGMENT_MODE, "I", 1)
        optimizer.order_module(inlined, encoder, writer, rows, weight, pad)
        encoded, blocks, _, _ = prepare_caller_blocks(optimizer, inlined, encoder, count)
        companions, call = encode_companions(optimizer, encoder)
        fragments = {addresses[0]: (0,) * len(blocks), addresses[1]: (0,), addresses[2]: (int(place_leaf_last),)}
        layout, diagnostics = writer.flatten(fragments)
        assert not diagnostics and len(layout) == len(blocks) + len(companions)
        indices = {key: i for i, key in enumerate(layout)}
        encoded_blocks = tuple(encoded[i] if addr == addresses[0] else bytes(companions[addr]) for addr, i in layout)
        ordered_blocks = tuple(
            blocks[i]._replace(branches=tuple(b._replace(target=indices[addr, b.target]) for b in blocks[i].branches))
            if addr == addresses[0] else Block(len(companions[addr])) for addr, i in layout
        )
        binary, branches, padding_bytes = emit(ordered_blocks, encoded_blocks, fixups, padding, decoder, image_base=LAYOUT_BASE)
        local_fixups = tuple(fixups.data_rows(WRITER + 0xF0))
        begin, end = fixups.get(FIXUP_CONTROLLER + 0x228, "2Q")
        assert end == begin + 8 * len(layout)
        flat_addresses = fixups.get(begin, f"{len(layout)}Q")
        descriptors = fixups.read_tree(fixups.get(FIXUP_CONTROLLER + 0x368, "Q")[0])
        offsets = {key: fixups.get(descriptors[block] + 0x18, "Q")[0] for key, block in zip(layout, flat_addresses, strict=True)}
        entries = tuple(offsets[address, 0] for address in addresses)
        source_fn, intra_offset, target_fn, opcode, instruction, operand = call
        source, target = offsets[source_fn, 0] + intra_offset, offsets[target_fn, 0]
        resolved, row = call_fixups.resolve_call(opcode, instruction, operand, source, target)
        expected = bytearray(binary)
        expected[source:source + len(resolved)] = resolved
        baseline, extents = original_module(prefix, pad)
        relocated, original_entry, static_rva, image_hash = write_and_read(
            pe_writer, clear_branches(binary, branches, local_fixups), (*local_fixups, row), baseline, extents,
            8, section_alignment, 0x200, entry_offset=SOURCE_OFFSETS[1],
        )
        assert relocated == expected and original_entry == section_alignment + SOURCE_OFFSETS[1]
        for entry, zero, base in product(range(3), (False, True), BASES):
            launch = dict(zero_flag=zero, accumulator=0x123456789ABCDEF, argument=19)
            assert execute(baseline, base + section_alignment, entry_offset=SOURCE_OFFSETS[entry], **launch) == execute(
                relocated, base + static_rva, entry_offset=entries[entry], **launch,
            )
            totals["paired_executions"] += 1
        totals.update(images=1, blocks=len(layout), internal_fixups=len(local_fixups), call_fixups=1,
                      padding_bytes=padding_bytes, entries_off_16_byte_boundaries=sum(offset % 16 != 0 for offset in entries),
                      secondary_fragments=place_leaf_last)
        digest.update(bytes.fromhex(image_hash))
        if prefix == 9 and pad == 7 and place_leaf_last:
            witnesses.append(dict(weight=weight, count=count, entries=entries, call_site=source, call_target=target,
                                  block_positions=tuple(offsets.values()), padding_bytes=padding_bytes, file_sha256=image_hash))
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
    writer = ModuleBlockOrderProbe(image)
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["module-static-execution.json", "function-emission-order.json", "aligned-branch-layout.json"],
                  fixtures=["synthetic function records, fragment assignments and decoded blocks",
                            "writer block order copied between emulator instances",
                            "native global branch placement and in-memory PE execution"],
                  fragment_order=compare_fragments(writer), images=compare_images(image, writer))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
