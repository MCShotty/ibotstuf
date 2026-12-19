"""Replay iBOT's combined optimization and native writer on a synthetic module."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import capstone
import pefile

from ibot.reference.function_order import ProfiledFunction
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_late_cfg import encode_rows
from .audit_intel_module_layout import ModuleLayoutProbe
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import FunctionImage, ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_static_execution import BASES, execute
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe


class OptimizedModule(NamedTuple):
    image: FunctionImage
    function_order: tuple[int, ...]
    joins: int
    block_order: tuple[int, ...]
    changed: bool
    survivors: tuple[int, ...]
    optional_alignments: int


def decoded_bodies(optimizer, encoder, caller, aligns):
    primary, *companions = optimizer.addresses
    symbols = dict(zip(optimizer.function_symbols, optimizer.addresses, strict=True))
    optional = {(primary, i) for i, (_, maximum) in enumerate(aligns) if maximum}
    rows = {(primary, i): (align, instructions)
            for i, ((_, instructions, _, _), (align, _)) in enumerate(zip(caller, aligns, strict=True))}
    for address, function in zip(companions, optimizer.functions[1:], strict=True):
        block, = optimizer.pointer_vector(function + 0x410)
        rows[address, 0] = 1, optimizer.read_block_code(block)
    bodies, transfers = {}, {}
    for key, (alignment, instructions) in rows.items():
        body = []
        for row, opcode, code, fixup in encode_rows(instructions, encoder, optimizer.opcodes):
            assert code
            if fixup is not None:
                symbol, = (value for kind, value in row.operands if kind == SYMBOL)
                condition = None
                if row.opcode == "CALL64pcrel32":
                    mapped, = optimizer.get(symbol + 0x10, "Q")
                    target = symbols[mapped], 0
                else:
                    assert key[0] == primary
                    target = primary, symbol
                    if row.opcode.startswith("JCC_"):
                        condition = next(value for kind, value in row.operands if kind == IMMEDIATE)
                    else:
                        assert row.opcode.startswith("JMP_")
                transfers[key, len(body)] = target, opcode, code, fixup, condition
            body.append((opcode, code))
        bodies[key] = alignment, tuple(body)
    return bodies, transfers, optional


def optimize_and_write(optimizer, writer, encoder, rows, profile, count, prefix, weight, pad):
    inlined = optimizer.inline_caller(count, prefix, profile)
    return write_inlined_module(optimizer, writer, encoder, inlined, rows, weight, pad)


def write_inlined_module(optimizer, writer, encoder, inlined, rows, weight, pad):
    addresses = optimizer.addresses
    block_order, changed = optimizer.reorder(inlined)
    writer.put(FRAGMENT_MODE, "I", 1)
    _, clusters, _, emission = optimizer.order_module(inlined, encoder, writer, rows, weight, pad)
    caller, survivors, alignments, _ = optimizer.repair_and_align(inlined)
    bodies, transfers, optional = decoded_bodies(optimizer, encoder, caller, alignments)
    fragments = {addresses[0]: (0,) * len(caller), addresses[1]: (0,), addresses[2]: (0,)}
    layout, diagnostics = writer.flatten(fragments)
    assert not diagnostics and len(transfers) == 3
    translated = writer.write_with_fixups(layout, fragments, bodies, transfers, optional_alignments=optional)
    joins = sum(len(group.functions) > 1 for group in clusters)
    return OptimizedModule(translated, emission.emitted, joins, block_order, changed, survivors, len(optional))


def compare(image):
    optimizer, encoder = ModuleLayoutProbe(image), EmissionProbe(image)
    writer = ModuleRelocationWriter(image, optimizer.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    addresses = tuple(BASES[0] + 0x1000 + offset for offset in SOURCE_OFFSETS)
    optimizer.addresses = addresses
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for profile, count, prefix, samples, weight, pad in product(
        ((30, 4), (4, 30)), (100, 9000), (1, 9, 16), (100, 1500), (0, 300), (1, 7),
    ):
        rows = tuple(ProfiledFunction(address, None, hits, 1.0)
                     for address, hits in zip(addresses, (samples, 300, 1), strict=True))
        optimized = optimize_and_write(optimizer, writer, encoder, rows, profile, count, prefix, weight, pad)
        translated = optimized.image
        baseline, extents = original_module(prefix, pad)
        output, original_entry, static_rva, image_hash = write_linked_image(
            pe_writer, decoder, translated, baseline, extents, sections=8, entry_offset=SOURCE_OFFSETS[1],
        )
        assert original_entry == 0x1000 + SOURCE_OFFSETS[1]
        for index, zero, base, (acc, arg) in product(range(3), (False, True), BASES, ((0x123456789ABCDEF, 19), (0, 1 << 63))):
            inputs = dict(zero_flag=zero, accumulator=acc, argument=arg)
            original = execute(baseline, base + 0x1000, entry_offset=SOURCE_OFFSETS[index], **inputs)
            start, end = translated.metadata[addresses[index], 0]
            assert 0 <= start < end <= len(output)
            actual = execute(output, base + static_rva, entry_offset=start, **inputs)
            assert actual == original == (acc, arg if zero or index == 2 else acc)
            totals["execution_pairs"] += 1
        totals.update(images=1, changed_block_orders=optimized.changed, function_joins=optimized.joins,
                      relocations=len(translated.fixups), extents=len(translated.metadata),
                      optional_block_alignments=optimized.optional_alignments, padding_jumps=translated.padding_jumps)
        digest.update(bytes.fromhex(image_hash) + repr(tuple(translated.metadata.items())).encode("ascii"))
        if count == 9000 and prefix == 9 and pad == 7:
            witnesses.append(dict(callee_edge_counts=profile, function_samples=samples, call_weight=weight,
                                  block_order=optimized.block_order, late_block_order=optimized.survivors,
                                  function_rvas=[addr - BASES[0] for addr in optimized.function_order],
                                  function_extents=list(translated.metadata.values()), relocations=translated.fixups,
                                  file_sha256=image_hash))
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
                  components=["module-layout.json", "module-writer-layout.json", "module-writer-relocations.json"],
                  fixtures=["synthetic caller, callee, and companion functions with supplied branch and function profiles",
                            "native function order copied as indices and native decoded blocks copied as instructions",
                            "symbolic labels reconstructed in the writer context", "PE bytes executed at two emulated bases"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
