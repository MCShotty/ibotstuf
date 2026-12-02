"""Carry direct branches and calls through native byte and metadata writing."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import capstone
import pefile
from unicorn.x86_const import UC_X86_REG_RBX, UC_X86_REG_RDX

from ibot.reference.function_order import ProfiledFunction, function_emission_order
from .audit_intel_aligned_branch_layout import model as predict_layout
from .audit_intel_branch_fixup import ASSEMBLER, CHECK_QUEUE, FRAGMENT, BranchFixupProbe, NativeBranchResolver
from .audit_intel_branch_layout import BRANCH_OPCODES, Block, Branch, NativeBranchLayout, branch_encoding
from .audit_intel_function_data import BINARY_CONTEXT, EXPRESSIONS, MC_CONTEXT
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, LAYOUT_BASE, RESOLVED
from .audit_intel_function_emission_order import CONTROLLER, ORIGINAL_BASE, WRITER
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_handoff import HASH_NAME
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_module_writer_extents import ModuleByteWriterProbe, instructions, padding_limit_map
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_optimized_static_execution import BASES, execute, write_and_read
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import OPCODE_COUNT


class FunctionImage(NamedTuple):
    code: bytes
    metadata: dict
    fixups: tuple
    positions: dict
    branch_changes: int
    padding_jumps: int
    original_fixups: tuple = ()


class ModuleRelocationWriter(NativeBranchResolver, NativeBranchLayout, ModuleByteWriterProbe):
    code_ranges = {**BranchFixupProbe.code_ranges, **ModuleByteWriterProbe.code_ranges}

    def __init__(self, image, call_opcode, *, extra_opcodes=()):
        super().__init__(image)
        self.install_branch_layout(image, CONTROLLER, BINARY_CONTEXT, extra_opcodes=(call_opcode, *extra_opcodes))
        self.install_branch_resolver(image, CONTROLLER)

    def stage_fixups(self, layout, records, transfers, original_targets, original_base, relative_operands):
        blocks, descriptors, labels = records
        by_label = dict(zip(layout, labels, strict=True))
        targets = by_label.copy()
        for key in original_targets:
            assert key not in targets
            targets[key] = self.reserve(0x30) + 8
        index = self.get(CONTROLLER + 0x358, "Q")[0]
        codes = self.read_tree(index)
        ordered = []
        self.coordinates, self.changes, self.iterations = {}, [], 0
        self.put(CONTROLLER + 0x220, "Q", BINARY_CONTEXT)
        self.put(BINARY_CONTEXT + 0x2C0, "Q4I", 0, 0, 0, 0, 0x10)
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.machine.mem_write(WRITER + 0xD8, bytes(0x30))
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        labels_head = self.reserve(NODE_SIZE * (1 + len(labels)))
        put_address_tree(self, labels_head, zip(labels, blocks, strict=True))
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, labels_head, len(labels))
        for i, (key, block) in enumerate(zip(layout, blocks, strict=True)):
            group = []
            branch_index = 0
            vector, = self.get(block, "Q")
            for (source, ordinal), (target, opcode, data, fixup, condition) in sorted(transfers.items()):
                if source != key:
                    continue
                instruction = vector + 32 * ordinal
                raw, descriptor = self.prepare_relative_instruction(opcode, targets[target], data, fixup.offset,
                                                                     fixup.kind, fixup.addend, condition=condition,
                                                                     instruction_operands=relative_operands.get((source, ordinal)))
                self.machine.mem_write(instruction, bytes(self.machine.mem_read(raw, 32)))
                assert instruction in codes
                codes[instruction] = descriptor
                ordered.append(instruction)
                if fixup.kind != 4:
                    group.append(instruction)
                    if opcode in BRANCH_OPCODES[0] or opcode in BRANCH_OPCODES[1]:
                        self.coordinates[instruction] = i, branch_index
                        branch_index += 1
            if group:
                head = self.reserve(NODE_SIZE * (1 + len(group)))
                put_address_tree(self, head, ((instruction, 0) for instruction in group))
                self.put(descriptors[block] + 0x20, "2Q", head, len(group))
        for label in labels:
            self.put(label, "Q", FRAGMENT)
        if original_targets:
            self.seed_original_symbols(targets, original_targets, original_base)
        put_address_tree(self, index, codes.items())
        assert len(ordered) == len(transfers)
        queue = self.reserve(8 * len(ordered)) if ordered else 0
        if ordered:
            self.put(queue, f"{len(ordered)}Q", *ordered)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8 * len(ordered), queue + 8 * len(ordered))
        return queue

    def seed_original_symbols(self, targets, original_rvas, original_base):
        capacity = 1 << (2 * len(original_rvas)).bit_length()
        table = self.reserve(8 * (capacity + 1) + 4 * capacity)
        hashes = table + 8 * (capacity + 1)
        query = self.reserve(16)
        self.put(BINARY_CONTEXT + 0x2C0, "Q4I", table, capacity, len(original_rvas), 0, 0x10)
        self.put(table + 8 * capacity, "Q", 2)
        for key, rva in original_rvas.items():
            symbol, address = targets[key], original_base + rva
            name = f"source_{rva:x}".encode("ascii")
            label, entry, data = (self.reserve(size) for size in (0x19 + len(name), 0x11 + len(name), 0x40))
            self.put(symbol - 8, "2QI12xQ", label, FRAGMENT, 0x1001, address)
            self.put(label, "Q", len(name))
            self.machine.mem_write(label + 0x18, name + b"\0")
            self.put(entry, "2Q", len(name), data)
            self.machine.mem_write(entry + 0x10, name + b"\0")
            self.put(data + 0x30, "Q", address)
            self.put(query, "2Q", label + 0x18, len(name))
            digest = self.invoke(HASH_NAME, query) & 0xFFFFFFFF
            slot, step = digest & (capacity - 1), 1
            while self.get(table + 8 * slot, "Q")[0]:
                slot = (slot + step) & (capacity - 1)
                step += 1
            self.put(table + 8 * slot, "Q", entry)
            self.put(hashes + 4 * slot, "I", digest)

    def resolve_written_fixups(self, queue, expected, expected_original, original_base):
        self.local_resolutions = 0
        previous = len(self.diagnostics)
        saved_base, = self.get(CONTROLLER + 0x90, "Q")
        self.put(CONTROLLER + 0x90, "Q", original_base)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        try:
            assert self.get(CONTROLLER + 0x300, "Q") == (queue,)
            self.run_span(CHECK_QUEUE, RESOLVED, ((UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        finally:
            self.put(CONTROLLER + 0x90, "Q", saved_base)
        relative = len(expected) + sum(row[0] == 1 for row in expected_original)
        assert len(self.diagnostics) == previous and self.local_resolutions == relative
        actual = tuple(self.data_rows(WRITER + 0xF0))
        original = tuple(self.data_rows(WRITER + 0xD8))
        assert (actual, original) == (expected, expected_original), (actual, original, expected, expected_original)
        return actual, original

    def write_with_fixups(self, layout, fragments, bodies, transfers, *, optional_alignments=(), original_targets=None,
                         translated_rva=0, relative_operands=None):
        original_targets = original_targets or {}
        original_base = LAYOUT_BASE - translated_rva
        limits = padding_limit_map(optional_alignments)
        records = self.prepare_output(layout, bodies, rebase=0, capacity=0x400, optional_alignments=limits)
        queue = self.stage_fixups(layout, records, transfers, original_targets, original_base, relative_operands or {})
        self.append_output()
        updated, positions, changes, expected, expected_original = relocation_model(
            layout, bodies, transfers, {key for key, limit in limits.items() if limit}, original_targets,
        )
        assert self.changes == changes
        fixups, original_fixups = self.resolve_written_fixups(queue, expected, expected_original, original_base)
        code, metadata, jumps = self.verify_output(layout, fragments, updated, 0, records, positions=positions)
        return FunctionImage(code, metadata, fixups, positions, len(changes), jumps, original_fixups)


def relocation_model(layout, bodies, transfers, optional_alignments, original_targets):
    indices = {key: index for index, key in enumerate(layout)}
    branch_kind = {opcode: (kind, short == 0) for kind, family in enumerate(BRANCH_OPCODES)
                   for short, opcode in enumerate(family)}
    blocks = []
    for key in layout:
        alignment, body = bodies[key]
        branches, size = [], 0
        for ordinal, (opcode, code) in enumerate(body):
            if opcode in branch_kind:
                target, _, _, _, condition = transfers[key, ordinal]
                kind, short = branch_kind[opcode]
                branches.append(Branch(kind, indices[target], short, condition if condition is not None else 4))
            else:
                assert not branches
                size += len(code)
        blocks.append(Block(size, tuple(branches), alignment, key in optional_alignments))
    placements, _, changes, _ = predict_layout(blocks)
    positions = {key: offset for key, (_, offset, _) in zip(layout, placements, strict=True)}
    updated, rows, original_rows = {}, [], []
    for key, block, (_, start, forms) in zip(layout, blocks, placements, strict=True):
        alignment, body = bodies[key]
        replacement = []
        branches = iter(zip(block.branches, forms, strict=True))
        for ordinal, (opcode, data) in enumerate(body):
            transfer = transfers.get((key, ordinal))
            if transfer is not None:
                target, _, _, fixup, _ = transfer
                if opcode in branch_kind:
                    branch, short = next(branches)
                    data, field, _, addend = branch_encoding(branch.kind, short, branch.condition)
                    opcode = BRANCH_OPCODES[branch.kind][not short]
                    kind = 3 if short else 1
                else:
                    field, addend, kind = fixup.offset, fixup.addend, 1
                if target in original_targets:
                    assert kind == 1 and opcode not in branch_kind
                    original_rows.append((int(fixup.kind != 4), 0, 1, original_targets[target], start, start + field, -addend))
                else:
                    rows.append((kind, 1, 1, positions[target], start, start + field, -addend))
            replacement.append((opcode, data))
            start += len(data)
        assert next(branches, None) is None
        updated[key] = alignment, tuple(replacement)
    return updated, positions, changes, tuple(rows), tuple(original_rows)


def check_linked_bytes(decoder, translated, output, static_rva):
    expected = bytearray(translated.code)
    for kind, _, _, dst, start, field, width in translated.fixups:
        struct.pack_into("<b" if kind == 3 else "<i", expected, field, dst - field - width)
        instruction, = decoder.disasm(output[start:field + width], static_rva + start)
        assert instruction.size == field + width - start
        assert instruction.mnemonic.startswith("j") or instruction.mnemonic == "call"
        assert int(instruction.op_str, 16) == static_rva + dst
    for kind, _, _, dst, start, field, width in translated.original_fixups:
        assert kind == 1 and width == 4
        struct.pack_into("<i", expected, field, dst - static_rva - field - width)
        instruction, = decoder.disasm(output[start:field + width], static_rva + start)
        assert instruction.size == field + width - start and instruction.mnemonic in ("call", "lea")
        if instruction.mnemonic == "lea":
            mem = instruction.operands[1].mem
            assert mem.base == capstone.x86.X86_REG_RIP and mem.index == 0
            assert instruction.address + instruction.size + mem.disp == dst
        else:
            assert int(instruction.op_str, 16) == dst
    assert output == expected


def write_linked_image(writer, decoder, translated, baseline, extents, *, sections=1, entry_offset=0, source_layout=None,
                       section_alignment=0x1000):
    output, original_rva, static_rva, image_hash = write_and_read(
        writer, translated.code, translated.fixups, baseline, extents, sections, section_alignment, 0x200,
        entry_offset=entry_offset, source_layout=source_layout, original_fixups=translated.original_fixups,
    )
    check_linked_bytes(decoder, translated, output, static_rva)
    return output, original_rva, static_rva, image_hash


def relative_encodings(encoder):
    names = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    call, jcc = names["CALL64pcrel32"], names["JCC_1"]
    operands = ((SYMBOL, EXPRESSION),)
    encoder.set_instruction(call, operands)
    call_bytes, call_fixup = encoder.encode()
    encoder.set_instruction(jcc, (*operands, (IMMEDIATE, 5)))
    jcc_bytes, jcc_fixup = encoder.encode()
    assert call_bytes == bytes.fromhex("e800000000") and (call_fixup.offset, call_fixup.addend) == (1, -4)
    assert jcc_bytes == bytes.fromhex("7500") and (jcc_fixup.offset, jcc_fixup.addend) == (1, -1)
    return (call, call_bytes, call_fixup), (jcc, jcc_bytes, jcc_fixup)


def compare(image):
    encoder, pe_writer = EmissionProbe(image), StaticEmissionProbe(image)
    nop, ret, mov = instructions(encoder)
    call, branch = relative_encodings(encoder)
    writer = ModuleRelocationWriter(image, call[0])
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    addresses = tuple(ORIGINAL_BASE + 0x1000 + 0x20 * i for i in range(3))
    source_fn, target_fn, leaf_fn = addresses
    indices = dict(zip(addresses, (1, 0, 2), strict=True))
    rows = tuple(ProfiledFunction(address, indices[address], 100, 1.0) for address in addresses)
    entry, call_block, exit_block, target, leaf = ((source_fn, 0), (source_fn, 1), (source_fn, 2), (target_fn, 0), (leaf_fn, 0))
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for reorder, split, gap, boundary, prefix in product((False, True), (False, True), (1, 159), (1, 16), (1, 7)):
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, "I", 1)
        emission = writer.emit(writer.seed_functions(rows), (), reorder)
        assert emission == function_emission_order(indices, (), reorder=reorder)
        fragments = {source_fn: (0, 0, int(split)), target_fn: (0,), leaf_fn: (0,)}
        layout, diagnostics = writer.flatten(fragments)
        assert not diagnostics
        bodies = {entry: (boundary, (nop,) * prefix + (branch[:2],)), call_block: (1, (nop,) * gap + (call[:2], ret)),
                  exit_block: (1, (ret,)), target: (boundary, (mov, ret)), leaf: (1, (ret,))}
        transfers = {(entry, prefix): (exit_block, *branch, 5), (call_block, gap): (target, *call, None)}
        translated = writer.write_with_fixups(layout, fragments, bodies, transfers)
        positions, fixups, metadata = translated.positions, translated.fixups, translated.metadata
        relocated, _, static_rva, image_hash = write_linked_image(pe_writer, decoder, translated, b"\xc3", ((0, 1),))
        short = fixups[0][0] == 3
        callsite = fixups[1][4]
        for zero, base in product((False, True), BASES):
            acc, arg = 0x123456789ABCDEF, 19
            actual = execute(relocated, base + static_rva, zero_flag=zero, accumulator=acc, argument=arg,
                             entry_offset=metadata[(source_fn, 0)][0])
            assert actual == (acc, acc if zero else arg)
            totals["executed_entries"] += 1
        for address, offset in ((source_fn, positions[entry]), (target_fn, positions[target]), (leaf_fn, positions[leaf])):
            assert metadata[(address, 0)][0] == offset
        if split:
            assert metadata[(source_fn, 1)][0] == positions[exit_block]
        totals.update(images=1, short_branches=short, near_branches=not short, forward_calls=positions[target] > callsite,
                      backward_calls=positions[target] < callsite, extents=len(metadata),
                      increasing_branch_lengths=translated.branch_changes, jump_pads=translated.padding_jumps)
        digest.update(bytes.fromhex(image_hash) + repr(tuple(metadata.items())).encode("ascii"))
        if boundary == 16 and prefix == 7 and split:
            witnesses.append(dict(function_order=[addr - ORIGINAL_BASE for addr in emission.emitted],
                                  fragment_offsets=[(addr - ORIGINAL_BASE, frag, pair) for (addr, frag), pair in metadata.items()],
                                  fixups=fixups, file_sha256=image_hash))
    assert totals["short_branches"] and totals["near_branches"] and totals["forward_calls"] and totals["backward_calls"]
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
    result = dict(sha256=digest, components=["module-writer-extents.json", "branch-fixup.json", "module-static-execution.json"],
                  fixtures=["synthetic x86 blocks, function order and fragment choices", "mapped local labels and object-writer callback",
                            "native byte output, relocation and metadata writer context", "in-memory execution at two image bases"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
