"""Run the native decoder's output through Intel profiling, inlining, and PE writing."""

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
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_module_layout import ModuleLayoutProbe
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, write_linked_image
from .audit_intel_optimized_module_execution import write_inlined_module
from .audit_intel_optimized_static_execution import BASES, CALLEE, CALLEE_OFFSET, execute, source_image
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_inliner_execution import ProfiledInlinerProbe
from .audit_intel_profiled_module_execution import (
    CALLEE_RVA, CALLER, COMPANION, FALLTHROUGH, TAKEN, TEXT_RVA, RawModuleProfileProbe, attach_profile, branch_records,
)
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder, REG32, REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_package_block_counts import BlockCountProbe


class DecodedBlock(NamedTuple):
    address: int
    rows: tuple[Row, ...]
    successors: tuple[int, ...]


JCC_CONDITIONS = {
    397: 0, 393: 1, 380: 2, 389: 3,    # JO, JNO, JB, JAE
    401: 4, 396: 5, 381: 6, 390: 7,    # JE, JNE, JBE, JA
    400: 8, 395: 9, 398: 10, 394: 11,  # JS, JNS, JP, JNP
    384: 12, 391: 13, 385: 14, 392: 15,  # JL, JGE, JLE, JG
}


def lift_instruction(decoded, registers):
    address, size, kind, opcode, target, operands = decoded
    if opcode == 554:
        assert kind == 0 and size == 1 and target is None and not operands
        return Row("NOOP", address)
    if opcode == 591:
        assert kind == 0 and target is None and not operands
        return Row("PAUSE", address)
    if opcode == 940:
        (tag, index, width), = operands
        assert kind == 0 and target is None and (tag, width) == (2, 32) and 0 <= index < len(REG32)
        return Row("TPAUSE", address, ((REGISTER, registers[REG32[index].upper()]),))
    if opcode == 822:
        assert kind == 8 and size == 1 and target is None and not operands
        return Row("RET64", address)
    if opcode in (145, 499):
        assert kind == 0 and size == 3 and target is None and len(operands) == 2
        assert all(tag == 2 and width == 64 for tag, _, width in operands)
        name = "CMP64rr" if opcode == 145 else "MOV64rr"
        return Row(name, address, tuple((REGISTER, registers[REG64[index].upper()]) for _, index, _ in operands))
    if opcode in (10, 908):
        assert kind == 0 and size == 4 and target is None
        (tag, reg, width), (immediate, value, bits) = operands
        assert (tag, width, immediate, bits) == (2, 64, 1, 8)
        register = (REGISTER, registers[REG64[reg].upper()])
        name = "ADD64ri8" if opcode == 10 else "SUB64ri8"
        return Row(name, address, (register, register, (IMMEDIATE, value)))
    if opcode in (1058, 1363):
        assert kind == 0 and target is None and size in (4, 5)
        is_convert = opcode == 1058
        expected = ((4, 128), (4, 128), (2 if is_convert else 4, 32))
        assert tuple((tag, bits) for tag, _, bits in operands) == expected
        assert all(0 <= reg < 16 for _, reg, _ in operands)
        names = (f"XMM{reg}" if tag == 4 else REG32[reg].upper() for tag, reg, _ in operands)
        return Row("VCVTSI2SSrr" if is_convert else "VMULSSrr", address, tuple((REGISTER, registers[n]) for n in names))
    if opcode == 1081:
        assert kind == 0 and size in (4, 5) and target is None
        (dest_tag, dest, width), (source_tag, source, source_width) = operands
        assert (dest_tag, source_tag, source_width) == (2, 4, 32) and width in (32, 64)
        assert 0 <= dest < 16 and 0 <= source < 16
        name, registers_by_number = ("VCVTTSS2SIrr", REG32) if width == 32 else ("VCVTTSS2SI64rr", REG64)
        return Row(name, address, ((REGISTER, registers[registers_by_number[dest].upper()]), (REGISTER, registers[f"XMM{source}"])))
    assert target is not None and len(operands) == 1
    (tag, displacement, _), = operands
    assert tag == 1 and target == address + size + displacement
    if opcode == 79:
        assert kind == 6 and size == 5
        return Row("CALL64pcrel32", address, ((SYMBOL, target),))
    if opcode == 386:
        assert kind == 2 and size in (2, 5)
        return Row("JMP_1" if size == 2 else "JMP_4", address, ((SYMBOL, target),))
    assert opcode in JCC_CONDITIONS and kind == 3 and size in (2, 6)
    return Row("JCC_1" if size == 2 else "JCC_4", address, ((SYMBOL, target), (IMMEDIATE, JCC_CONDITIONS[opcode])))


def decode_function(decoder, begin, end, registers):
    instructions, cursor = [], begin
    while cursor < end:
        status, decoded = decoder.decode(cursor, end - cursor, TEXT_RVA)
        assert status == 0 and decoded is not None
        row = lift_instruction(decoded, registers)
        instructions.append((decoded, row))
        cursor += decoded.size
    assert cursor == end
    stop = TEXT_RVA + end
    heads = {TEXT_RVA + begin}
    for decoded, _ in instructions:
        after = decoded.address + decoded.size
        if decoded.kind in (2, 3):
            assert TEXT_RVA + begin <= decoded.target < stop
            heads.add(decoded.target)
        if decoded.kind in (2, 3, 6, 8) and after < stop:
            heads.add(after)
    addresses = {decoded.address for decoded, _ in instructions}
    assert heads <= addresses
    blocks, members = [], []
    for decoded, row in instructions:
        members.append(row)
        following = decoded.address + decoded.size
        if following not in heads and following != stop:
            continue
        if decoded.kind == 3:
            assert following < stop
            successors = (decoded.target, following)
        elif decoded.kind == 2:
            successors = (decoded.target,)
        elif decoded.kind == 8:
            successors = ()
        else:
            assert following < stop
            successors = (following,)
        blocks.append(DecodedBlock(members[0].location, tuple(members), successors))
        members.clear()
    assert tuple(block.address for block in blocks) == tuple(sorted(heads))
    return tuple(blocks)


def decode_source(decoder, registers, pe_bytes, extents):
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    assert pe.sections[0].VirtualAddress == TEXT_RVA
    decoder.load(bytes(pe.sections[0].get_data()))
    caller, companion, leaf, callee = tuple(decode_function(decoder, begin, end, registers) for begin, end in extents)
    assert len(caller) == len(companion) == 2 and len(leaf) == 1 and len(callee) == 3
    source, continuation = caller
    outer, outer_return = companion
    first = callee[0]
    label = {block.address: block for block in callee}
    taken, fallthrough = tuple(label[address] for address in first.successors)
    assert source.successors == (continuation.address,) and outer.successors == (outer_return.address,)
    assert source.rows[-1].operands == ((SYMBOL, CALLEE_RVA),) and outer.rows[-1].operands == ((SYMBOL, CALLER),)
    assert first.successors == (TAKEN, FALLTHROUGH) and first.rows[-1].operands == ((SYMBOL, TAKEN), (IMMEDIATE, 5))
    assert leaf[0].rows[0].opcode == "RET64" and not leaf[0].successors
    # The inliner fixture stores the taken arm before the fall-through arm.
    inputs = tuple(block.rows for block in (source, continuation, first, taken, fallthrough))
    logical = (*caller, *companion, *leaf, *callee)
    return inputs, logical, source.rows[-1].location - CALLER, outer.rows[-1].location - COMPANION


def compare(image, *, prepare_source=None):
    decoder, raw, blocks = NativeX86Decoder(image), RawModuleProfileProbe(image), BlockCountProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    inliner, optimizer, encoder = ProfiledInlinerProbe(image), ModuleLayoutProbe(image), EmissionProbe(image)
    writer = ModuleRelocationWriter(image, optimizer.opcodes["CALL64pcrel32"])
    pe_writer = StaticEmissionProbe(image)
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    addresses = tuple(BASES[0] + TEXT_RVA + offset for offset in SOURCE_OFFSETS)
    optimizer.addresses = addresses
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for prefix, pad, count, weight, top_down, direction in product((1, 9), (1, 7), (300, 1500), (0, 300), (False, True), (False, True)):
        baseline, extents = original_module(prefix, pad)
        decode_extents = (*extents, (CALLEE_OFFSET, CALLEE_OFFSET + len(CALLEE)))
        source_layout = None
        if prepare_source is None:
            pe_bytes, _, _, _ = source_image(baseline, 1, TEXT_RVA, 0x200, entry_offset=SOURCE_OFFSETS[1])
        else:
            source_layout, decode_extents = prepare_source(baseline, decode_extents)
            pe_bytes = source_layout[0]
            extents = decode_extents[:3]
        decoded, graph, actual_prefix, actual_pad = decode_source(decoder, registers, pe_bytes, decode_extents)
        assert (actual_prefix, actual_pad) == (prefix, pad)
        totals.update(decoded_blocks=len(graph), decoded_instructions=sum(len(block.rows) for block in graph))
        branch_rows = branch_records(actual_prefix, actual_pad, count, weight, count // 2, direction, top_down)
        counts, edges, call_weight, call_count, profile = attach_profile(raw, blocks, branch_rows, extents, actual_prefix, actual_pad)
        inlined, remaining = inliner.run_profiled(actual_prefix, top_down, counts[0][0], call_count, counts[-1][1],
                                                  edges, profile, decoded=decoded)
        optimizer.restore_inlined_caller(inlined, counts[0][0])
        rows = tuple(ProfiledFunction(addr, None, counts[i][0], 1.0) for i, addr in enumerate(addresses))
        optimized = write_inlined_module(optimizer, writer, encoder, inlined, rows, call_weight, actual_pad)
        output, _, static_rva, image_hash = write_linked_image(
            pe_writer, disassembly, optimized.image, baseline, extents, sections=2 if source_layout else 1,
            entry_offset=SOURCE_OFFSETS[1], source_layout=source_layout,
        )
        for entry, zero, base in product(range(3), (False, True), BASES):
            inputs = dict(zero_flag=zero, accumulator=0x123456789ABCDEF, argument=19)
            start = optimized.image.metadata[addresses[entry], 0][0]
            before = execute(baseline, base + TEXT_RVA, entry_offset=SOURCE_OFFSETS[entry], **inputs)
            assert execute(output, base + static_rva, entry_offset=start, **inputs) == before
            totals["execution_pairs"] += 1
        totals.update(images=1, native_inlining_operations=len(inliner.clones), fixups=len(optimized.image.fixups),
                      extents=len(optimized.image.metadata))
        digest.update(repr((graph, inlined, remaining)).encode("ascii") + bytes.fromhex(image_hash))
        if prefix == 9 and pad == 7 and count == 1500 and top_down:
            witnesses.append(dict(edges=[(block.address, block.successors) for block in graph],
                                  inliner_order=inliner.function_order, inlined_misses=[miss for _, _, miss in inlined[0][2]],
                                  function_extents=list(optimized.image.metadata.values()), file_sha256=image_hash))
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
    result = dict(sha256=digest, components=["x86-native-decode.json", "profiled-inliner-execution.json", "optimized-module-execution.json"],
                  fixtures=["synthetic PE bytes and function extents", "native decoded instructions adapted to the fixture's LLVM graph",
                            "constructed profiles at decoded transfer sites", "native layout, writer and isolated x86 execution"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
