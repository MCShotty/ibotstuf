"""Follow queued native entries into the original x64 basic-block partition."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.decoded_module import X86_NOPS
from .audit_intel_function_data import FunctionDataProbe
from .audit_intel_icp_block_materialization import RANGES as BLOCK_RANGES
from .audit_intel_icp_index_vector import ASM_INFO, CONTEXT, EXPRESSION_HELPER, EXPRESSIONS, IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, RAW, RETURN, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_source_rewrite import RANGES as ANNOTATION_RANGES
from .audit_intel_interprocedural_references import EMPTY, FRAGMENT, NORMAL, ReferenceQueueProbe
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_preserved_block_alignment import (
    ALIGN_SECONDARY, METHODS as ALIGN_METHODS, RANGES as ALIGN_RANGES, TERMINAL_TRAP,
)
from .audit_intel_profile_branch_cleanup import RANGES as BRANCH_RANGES
from .audit_intel_profile_offset_cleanup import NATIVE_RANGES as OFFSET_RANGES
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


PARTITION, PARTITIONED, INSERT_LABEL = 0x2A4950, 0x2A4F0E, 0x290A00
RANGES = {
    "reference_and_cfg_driver": (0x16610D, 0x1664D3),
    "partition_decoded_instructions": (PARTITION, PARTITIONED),
    "insert_local_label_offset": (INSERT_LABEL, 0x290AE7),
    "append_cfi_at_instruction_boundary": (0x2AB300, 0x2AB56D),
    "update_last_original_offset": (0x2AB570, 0x2AB662),
    "find_last_non_pseudo_instruction": OFFSET_RANGES["find_last_non_pseudo_instruction"],
    "read_optional_offset": ANNOTATION_RANGES["read_optional_offset"],
    "is_int3": BRANCH_RANGES["is_int3"],
    **{name: ALIGN_RANGES[name] for name in (
        "append_original_offset_block", "construct_block_and_register_its_label", "is_nop", "classify_x86_nop",
        "is_control_flow_terminator", "test_terminator_descriptor",
    )},
    **{name: BLOCK_RANGES[name] for name in (
        "find_or_insert_block_symbol", "lookup_block_symbol", "account_for_pseudo_instruction", "is_pseudo_instruction",
    )},
}
METHODS = (*ALIGN_METHODS, (VTABLE, 0x68, 0x39A110), (VTABLE, 0x478, 0x39E120))
ARENA = 0x5720000
PRIMARY, NEW_SYMBOLS, KEY, RESULT = (
    ARENA + offset for offset in (0, 0x100, 0x300, 0xF40)
)
BODIES = (bytes.fromhex("48 89 c8 48 89 d0 48 89 c1 c3"), bytes.fromhex("48 89 c8 90 48 89 d0 48 89 c1 c3"))


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in (
        (0x16611B, 0x2FB6E0), (0x166183, 0x2A3DA0), (0x16618B, 0x2A41A0), (0x166401, 0x2FF1E0),
        (0x1664CE, PARTITION), (0x290AC0, 0x283AD0), (0x2A4A81, 0x2985B0), (0x2A4D1E, 0x2985B0),
    ):
        assert (code[site].mnemonic, code[site].op_str) == ("call", hex(target)), hex(site)
    assert code[0x2A4EFF].op_str == "r15d, byte ptr [rsp + 0x30]"
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return ranges


class SecondaryBlockProbe(ReferenceQueueProbe):
    read_tree = FunctionDataProbe.read_tree

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x308C74, 0x308C90),), UC_PROT_READ, reuse_pages=True)
        for page in {ALIGN_SECONDARY & -0x1000, TERMINAL_TRAP & -0x1000}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}

    def create_temp_label(self, vm, _address, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == CONTEXT
        symbol = NEW_SYMBOLS + 0x40 * len(self.created)
        assert symbol < KEY
        self.created.append(symbol)
        vm.reg_write(x86.UC_X86_REG_RAX, symbol)

    def entries(self, start, body, offsets, preexisting, requested):
        self.seed_functions(False, False, True, label_offsets=offsets)
        self.machine.mem_write(ARENA, bytes(0x1000))
        self.put(BC + 0x360, "Q", CONTEXT)
        owner = self.functions[start]
        self.machine.mem_write(RAW + start - TABLE, body)
        self.put(owner + 0x68, "Q", len(body))
        tree, = self.get(owner + 0x2E0, "Q")
        put_address_tree(self, tree, ())
        self.put(owner + 0x2E8, "Q", 0)
        existing = {0: PRIMARY, **{offset: self.labels[owner, offset][0] for offset in preexisting}}
        for offset, symbol in existing.items():
            self.put(KEY, "I", offset)
            field = self.invoke(INSERT_LABEL, owner + 0x2E0, KEY)
            self.put(field, "Q", symbol)
        assert self.read_tree(tree) == existing
        self.created = []
        for offset in requested:
            self.resolve_cross_reference(start + offset)
        self.verify_queue(tuple(start + offset for offset in requested))
        self.drain()
        assert self.visits == [(owner, offset) for offset in requested] and not self.warnings
        missing = tuple(offset for offset in dict.fromkeys(requested) if offset not in existing)
        labels = {**existing, **dict(zip(missing, self.created, strict=True))}
        assert self.read_tree(tree) == labels and self.get(owner + 0x2E8, "Q") == (len(labels),)
        for offset, symbol in labels.items():
            expected = self.labels[owner, offset][1] if offset in requested else 0
            assert self.invoke(0x29C6B0, owner, symbol) == expected
        assert self.get(owner + 0xE8, "I") == (len(set(requested)),)
        return owner, labels

    def prepare_rows(self, decoder, registers, owner, start, body, *, branch_labels=None, call_symbols=None,
                     expression_arena=EXPRESSIONS):
        decoder.load(bytes(self.machine.mem_read(RAW + start - TABLE, len(body))))
        if branch_labels is not None:
            self.put(CONTEXT + 0xB8, "Q", ASM_INFO)
            self.put(CONTEXT + 0xE8, "2Q", expression_arena, expression_arena + 0x800)
            self.put(CONTEXT + 0x138, "Q", 0)
        rows, offset = {}, 0
        while offset < len(body):
            status, decoded = decoder.decode(offset, len(body) - offset, start)
            assert status == 0 and decoded.address == start + offset
            row = lift_instruction(decoded, registers)
            operands = row.operands
            if (branch_labels is not None and decoded.kind in (2, 3)) or (call_symbols is not None and decoded.kind == 6):
                symbol = call_symbols[decoded.target] if decoded.kind == 6 else branch_labels[decoded.target - start]
                expression = self.invoke(EXPRESSION_HELPER, symbol, 0, CONTEXT)
                assert self.get(expression + 0x10, "Q") == (symbol,) and operands[0] == (SYMBOL, decoded.target)
                operands = ((SYMBOL, expression), *operands[1:])
            operands = (*operands, (MARKER, 0), (IMMEDIATE, (6 << 56) | offset))
            rows[offset] = (row.opcode, 0, row.location, operands)
            offset += decoded.size
        assert offset == len(body)
        self.install_instruction_tree(owner, rows)
        return rows

    def install_instruction_tree(self, owner, rows):
        head, *nodes = (self.reserve(0x48) for _ in range(len(rows) + 1))
        fields = put_address_tree(self, head, ((key, 0) for key in rows), stride=0x50)
        assert nodes == [field - 0x28 for field in fields.values()]
        for key, (name, flags, location, operands) in rows.items():
            self.put_instruction(fields[key], self.reserve(16 * len(operands)), self.opcodes[name], flags, location, operands)
        self.put(owner + 0x2F0, "2Q", head, len(rows))

    def partition(self, owner, labels, rows, preserve, *, generated_offsets=()):
        heads = sorted((*labels, *generated_offsets))
        assert len(heads) == len(set(heads))
        first_generated = len(self.created)
        self.put(owner + 0x2B, "B", 1)
        self.put(owner + 0xF8, "B", 1)
        self.put(BC + 0x3E8, "Q", BUILDER)
        cfi = self.reserve(0x28)
        self.put(owner + 0x388, "2Q", cfi, 0)
        put_address_tree(self, cfi, ())
        self.put(owner + 0x3E0, "Q2I", owner + 0x3F0, 0, 0)
        index = self.reserve(16 * len(heads))
        buckets = max(16, 1 << (2 * len(heads) - 1).bit_length())
        symbols = self.reserve(16 * buckets)
        self.put(owner + 0x420, "Q2I", index, 0, len(heads))
        self.put(owner + 0x2A8, "Q3I", symbols, 0, 0, buckets)
        self.put(symbols, f"{2 * buckets}Q", *((EMPTY, 0) * buckets))
        self.put(ALIGN_SECONDARY, "B", preserve)
        self.put(TERMINAL_TRAP, "B", 0)
        self.put(ENTRY_SP, "Q", RETURN)
        for reg, value in ((x86.UC_X86_REG_RSP, ENTRY_SP), (x86.UC_X86_REG_RCX, owner),
                           (x86.UC_X86_REG_RDX, RESULT), (x86.UC_X86_REG_R8, 0)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(PARTITION, PARTITIONED, count=max(60_000, 2_000 * len(rows)))
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == PARTITIONED
        labels = {**labels, **dict(zip(generated_offsets, self.created[first_generated:], strict=True))}
        assert self.get(owner + 0x3E8, "I") == self.get(owner + 0x428, "I") == self.get(owner + 0x2B0, "I") == (len(heads),)
        storage, = self.get(owner + 0x3E0, "Q")
        blocks = self.get(storage, f"{len(heads)}Q")
        slots = dict(self.get(symbols + 16 * slot, "2Q") for slot in range(buckets))
        output = []
        for i, (head, block) in enumerate(zip(heads, blocks, strict=True)):
            assert self.get(index + 16 * i, "2Q") == (head, block)
            assert self.get(block + 0x68, "2Q") == (owner, labels[head]) and slots[labels[head]] == block
            assert self.get(block + 0x80, "I") == (head,) and self.get(block + 0xA0, "I") == (i,)
            stop = heads[i + 1] if i + 1 < len(heads) else max(rows) + 1
            members = tuple(key for key in rows if head <= key < stop)
            first, last, capacity = self.get(block, "3Q")
            assert first and first + 32 * len(members) == last <= capacity
            actual = tuple(self.instruction(at) for at in range(first, last, 32))
            assert actual == tuple(rows[key] for key in members)
            preceding = next((key for key in reversed(rows) if key < head), None)
            after_nop = preceding is not None and rows[preceding][0] in X86_NOPS
            alignment = min(head & -head, 32) if preserve and after_nop else 1
            assert self.get(block + 0x90, "2I") == (alignment, 0)
            output.append(dict(start=head, ordinal=i, offsets=members, alignment=alignment))
        return output


def compare(image):
    probe, decoder = SecondaryBlockProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for body, start in product(BODIES, (NORMAL, FRAGMENT)):
        first, second = (3, 6) if body == BODIES[0] else (4, 7)
        for preexisting, requested, preserve in product(
            ((), (first,), (first, second)), ((), (first,), (second,), (first, second), (second, first, second)), (False, True),
        ):
            owner, labels = probe.entries(start, body, (first, second), preexisting, requested)
            rows = probe.prepare_rows(decoder, registers, owner, start, body)
            blocks = probe.partition(owner, labels, rows, preserve)
            totals.update(replays=1, native_blocks=len(blocks), decoded_instructions=len(rows),
                          queued_references=len(requested), new_local_labels=len(probe.created),
                          secondary_entries=len(set(requested)), unreferenced_interior_labels=len(set(preexisting) - set(requested)),
                          preserved_alignments=sum(block["alignment"] > 1 for block in blocks))
            record = dict(function=start, source=body.hex(), preexisting=preexisting, requested=requested,
                          preserve_alignment=preserve, blocks=blocks)
            digest.update(repr(record).encode("ascii"))
            if start == NORMAL and preserve and ((not preexisting and len(requested) in (0, 3)) or (len(preexisting) == 2 and not requested)):
                witnesses.append(record)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["interprocedural-references.json", "native-decoded-module.json", "preserved-block-alignment.json"],
                  fixtures=["owned x64 bytes and function extents, native decoded rows adapted to MC instructions with source offsets",
                            "preexisting data aliases, temporary symbol identities and allocator storage supplied",
                            "original local-label insertion, queue processing and first CFG partition loop, empty CFI map"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
