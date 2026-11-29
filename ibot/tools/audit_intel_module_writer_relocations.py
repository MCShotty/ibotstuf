"""Carry direct branches and calls through native byte and metadata writing."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RDX

from ibot.reference.function_order import ProfiledFunction, function_emission_order
from .audit_intel_aligned_branch_layout import model as predict_layout
from .audit_intel_branch_fixup import ASSEMBLER, FRAGMENT, BranchFixupProbe, NativeBranchResolver
from .audit_intel_branch_layout import BRANCH_OPCODES, Block, Branch, NativeBranchLayout, branch_encoding
from .audit_intel_function_data import BINARY_CONTEXT, EXPRESSIONS, MC_CONTEXT
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, LAYOUT_BASE, RESOLVE, RESOLVED
from .audit_intel_function_emission_order import CONTROLLER, ORIGINAL_BASE, WRITER
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_module_writer_extents import ModuleByteWriterProbe, instructions
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_optimized_static_execution import BASES, execute, write_and_read
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import OPCODE_COUNT


class ModuleRelocationWriter(NativeBranchResolver, NativeBranchLayout, ModuleByteWriterProbe):
    code_ranges = {**BranchFixupProbe.code_ranges, **ModuleByteWriterProbe.code_ranges}

    def __init__(self, image, call_opcode):
        super().__init__(image)
        self.install_branch_layout(image, CONTROLLER, BINARY_CONTEXT, extra_opcodes=(call_opcode,))
        self.install_branch_resolver(image, CONTROLLER)

    def stage_fixups(self, layout, records, transfers):
        blocks, descriptors, labels = records
        by_label = dict(zip(layout, labels, strict=True))
        index = self.get(CONTROLLER + 0x358, "Q")[0]
        codes = self.read_tree(index)
        ordered = []
        self.coordinates, self.changes, self.iterations = {}, [], 0
        self.put(CONTROLLER + 0x220, "Q", BINARY_CONTEXT)
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.machine.mem_write(WRITER + 0xD8, bytes(0x30))
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        labels_head = self.reserve(NODE_SIZE * (1 + len(labels)))
        put_address_tree(self, labels_head, zip(labels, blocks, strict=True))
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, labels_head, len(labels))
        for i, (key, block) in enumerate(zip(layout, blocks, strict=True)):
            group = []
            vector, = self.get(block, "Q")
            for (source, ordinal), (target, opcode, data, fixup, condition) in transfers.items():
                if source != key:
                    continue
                instruction = vector + 32 * ordinal
                raw, descriptor = self.prepare_relative_instruction(opcode, by_label[target], data, fixup.offset,
                                                                     fixup.kind, fixup.addend, condition=condition)
                self.machine.mem_write(instruction, bytes(self.machine.mem_read(raw, 32)))
                assert instruction in codes
                codes[instruction] = descriptor
                group.append(instruction)
                ordered.append(instruction)
                self.coordinates[instruction] = i, len(group) - 1
            if group:
                head = self.reserve(NODE_SIZE * (1 + len(group)))
                put_address_tree(self, head, ((instruction, 0) for instruction in group))
                self.put(descriptors[block] + 0x20, "2Q", head, len(group))
        for label in labels:
            self.put(label, "Q", FRAGMENT)
        put_address_tree(self, index, codes.items())
        assert len(ordered) == len(transfers)
        queue = self.reserve(8 * len(ordered))
        self.put(queue, f"{len(ordered)}Q", *ordered)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8 * len(ordered), queue + 8 * len(ordered))
        return queue

    def resolve_written_fixups(self, queue, expected):
        self.local_resolutions = 0
        previous = len(self.diagnostics)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        self.run_span(RESOLVE, RESOLVED,
                      ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert len(self.diagnostics) == previous and self.local_resolutions == len(expected)
        actual = tuple(self.data_rows(WRITER + 0xF0))
        assert actual == expected and not self.data_rows(WRITER + 0xD8), (actual, expected)
        return actual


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
        records = writer.prepare_output(layout, bodies, rebase=0, capacity=0x400)
        queue = writer.stage_fixups(layout, records, transfers)
        writer.append_output()

        model = []
        for key in layout:
            alignment, content = bodies[key]
            size = sum(len(code) for _, code in content)
            if key == entry:
                model.append(Block(size - len(branch[1]), (Branch(0, layout.index(exit_block), True, 5),), alignment))
            else:
                model.append(Block(size, alignment=alignment))
        placements, _, changes, _ = predict_layout(model)
        assert writer.changes == changes
        positions = {key: offset for key, (_, offset, _) in zip(layout, placements, strict=True)}
        short, = placements[layout.index(entry)][2]
        data, jcc_field, _, jcc_addend = branch_encoding(0, short, 5)
        bodies[entry] = (boundary, (nop,) * prefix + ((BRANCH_OPCODES[0][not short], data),))
        source = positions[entry] + prefix
        callsite = positions[call_block] + gap
        expected_rows = ((3 if short else 1, 1, 1, positions[exit_block], source, source + jcc_field, -jcc_addend),
                         (1, 1, 1, positions[target], callsite, callsite + 1, 4))
        fixups = writer.resolve_written_fixups(queue, expected_rows)
        binary, metadata, jump_pads = writer.verify_output(layout, fragments, bodies, 0, records)
        relocated, _, static_rva, image_hash = write_and_read(pe_writer, binary, fixups, b"\xc3", ((0, 1),), 1, 0x1000, 0x200)
        expected = bytearray(binary)
        for kind, _, _, dst, _, field, width in expected_rows:
            struct.pack_into("<b" if kind == 3 else "<i", expected, field, dst - field - width)
        assert relocated == expected
        for start, destination, mnemonic, extent in ((source, positions[exit_block], "jne", len(data)),
                                                      (callsite, positions[target], "call", len(call[1]))):
            instruction, = decoder.disasm(relocated[start:start + extent], static_rva + start)
            assert instruction.mnemonic == mnemonic and int(instruction.op_str, 16) == static_rva + destination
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
                      backward_calls=positions[target] < callsite, extents=len(metadata), increasing_branch_lengths=len(changes),
                      jump_pads=jump_pads)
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
