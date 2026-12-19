"""Verify the handoff from aligned block layout to padding and branch fixups."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.x86_relaxation import layout_uses_short_branch
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, DESCRIPTOR, BlockAlignmentProbe, expected_position
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_branch_layout import BRANCH_OPCODES, Block, Branch, code_size
from .audit_intel_function_data import CONTROLLER
from .audit_intel_pass_dispatch import REFERENCE_SHA256


EARLIER_PLACEMENT = (Block(5, (Branch(1, 0, False),)), Block(1, alignment=8, optional_alignment=True), Block(2))


def model(blocks):
    sizes = [block.preceding_bytes + sum(code_size(branch.kind, branch.short) for branch in block.branches)
             for block in blocks]
    alignments = [block.alignment for block in blocks]
    forms = [[branch.short for branch in block.branches] for block in blocks]
    offsets, padding = [], []
    current = 0
    for size, alignment in zip(sizes, alignments):
        gap = (-current) % alignment if alignment else 0
        current += gap
        offsets.append(current)
        padding.append(gap)
        current += size

    changes, moved_after_shortening = [], 0
    while True:
        old_changes = len(changes)
        current, shortened = 0, False
        for i, block in enumerate(blocks):
            old_offset = offsets[i]
            position, gap, alignment = expected_position(
                current, old_offset, sizes[i], block.alignment, block.optional_alignment, shortened, alignments[i],
            )
            if block.alignment:
                moved_after_shortening += position < old_offset and shortened
            offsets[i], padding[i], alignments[i] = position, gap, alignment
            delta = position - old_offset
            for j, branch in enumerate(block.branches):
                target = offsets[branch.target] + (delta if branch.target > i else 0)
                new_short = layout_uses_short_branch(position, sizes[i], target)
                old_short = forms[i][j]
                if new_short != old_short:
                    sizes[i] += code_size(branch.kind, new_short) - code_size(branch.kind, old_short)
                    changes.append((i, j, BRANCH_OPCODES[branch.kind][not new_short]))
                    forms[i][j] = new_short
                    shortened |= new_short
            current = position + sizes[i]
        if len(changes) == old_changes:
            break
        assert len(changes) < 40, "layout failed to stabilize"
    return ([(size, offset, tuple(form)) for size, offset, form in zip(sizes, offsets, forms)],
            list(zip(padding, alignments)), changes, moved_after_shortening)


def cases():
    for align, optional, short, gap in product((8, 16, 32, 64, 128), (False, True), (False, True), (1, 16, 60, 118)):
        yield (Block(0, (Branch(0, 2, short),)), Block(gap, alignment=align, optional_alignment=optional), Block(2))
        yield (Block(gap), Block(0, (Branch(1, 0, short),), align, optional), Block(3, alignment=8))
        yield (Block(3, (Branch(1, 0, short),)), Block(gap, (Branch(0, 0, True),), align, optional))
    yield EARLIER_PLACEMENT


def compare(image):
    probe, padding_writer = BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    counts = dict(cases=0, widened_or_shortened=0, verified_branches=0, padding_bytes=0,
                  padding_jumps=0, modeled_moves_after_shortening=0)
    for blocks in cases():
        expected_layout, expected_padding, expected_changes, earlier = model(blocks)
        fixed, changes, layout = probe.fix_branches(blocks, prefix=0, fragment_offset=0)
        assert layout == expected_layout and changes == expected_changes, (blocks, layout, expected_layout)
        first, end = probe.get(CONTROLLER + 0x228, "2Q")
        assert end - first == 8 * len(blocks)
        actual_blocks = probe.get(first, f"{len(blocks)}Q")
        descriptors = probe.read_tree(probe.get(CONTROLLER + 0x368, "Q")[0])
        current = 0
        for block, address, (size, offset, _), (pad_bytes, effective_alignment) in zip(
            blocks, actual_blocks, layout, expected_padding,
        ):
            assert probe.get(descriptors[address] + 8, "I") == (pad_bytes,)
            assert probe.get(address + 0x90, "I") == (effective_alignment,)
            assert offset - current == pad_bytes, (blocks, offset, current, pad_bytes)
            padding_writer.put(DESCRIPTOR + 4, "2I", block.alignment, pad_bytes)
            payload = padding_writer.pad(current, threshold=DEFAULT_THRESHOLD, reserved=0)
            assert len(payload) == pad_bytes
            if payload[:1] == b"\xeb":
                jump = next(decoder.disasm(payload, current))
                assert jump.mnemonic == "jmp" and int(jump.op_str, 16) == offset
                counts["padding_jumps"] += 1
            counts["padding_bytes"] += len(payload)
            current = offset + size
        for payload, address, target, _, kind in fixed:
            branch, = decoder.disasm(payload, address)
            assert branch.mnemonic == ("je" if kind == 0 else "jmp") and int(branch.op_str, 16) == target
            counts["verified_branches"] += 1
        counts["cases"] += 1
        counts["widened_or_shortened"] += len(changes)
        counts["modeled_moves_after_shortening"] += earlier
        if blocks == EARLIER_PLACEMENT:
            assert layout[1][1] == 8 and earlier == 1
            counts["earlier_placement_example"] = dict(initial_offset=16, final_offset=8)
    return counts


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
    result = dict(
        sha256=digest, comparison=compare(image),
        native_ranges=["branch-layout.json", "branch-fixup.json", "block-alignment.json"],
        synthetic_inputs=["block order, requested alignment, and estimated initial sizes",
                          "local object-writer resolution and allocation state"],
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
