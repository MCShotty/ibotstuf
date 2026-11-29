"""Replay Intel's MAPAdder and ReorderData passes on the same native context."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_fetch import STRING_HASH
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_pic_classification import RIP
from .audit_intel_map_adder_annotations import POINTER_MASK
from .audit_intel_map_adder_pass import MapAdderPassProbe
from .audit_intel_map_adder_records import ANNOTATION_TAG, MOVES, SKIP_LEA
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reorder_data_driver import POSITIONS, ReorderDataDriverProbe
from .audit_intel_reorder_data_functions import VALID_QUALITY
from .audit_intel_reorder_data_handoff import NAMES, SIZES
from .audit_intel_reorder_data_placement import ALLOW_NAMES, MAX_BYTES, MAX_SYMBOLS, SKIP_NAMES, UINT32_MAX
from .audit_intel_reorder_data_rank import SECTION_BASE
from .audit_intel_reorder_data_writer import SOURCE_BYTES
from .audit_intel_x86_shortening import RETURN, map_ranges


RANGES = {
    "collect_memory_profile_from_driver": (0x38C286, 0x38C293),
    "report_collected_section_accesses": (0x38A165, 0x38A4B2),
    "append_string_ref_to_log": (0x28F580, 0x28F5DB),
    "append_c_string_to_log": (0x2C2BE0, 0x2C2C5D),
    "end_of_jump_table_section_counts": (0x38D330, 0x38D349),
    "end_of_section_counts": (0x38D4C0, 0x38D4D0),
}
STRINGS = (0x1FAAE70, 0x1FAA210, 0x1EE3278, 0x1FA84F0, 0x1EE34F8, 0x1FAB8C0)
LEA64R = 0x82F
PARAMETERS = ((37, 73), (0, 0), (UNKNOWN_COUNT, 7), (0x100000001, 0xFFFFFFFF))
SYMBOL_ADDRESSES = {**{name: SECTION_BASE + POSITIONS[name] for name in NAMES},
                    "foreign": 0x900000, "missing": 0x910000}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x38A177], 1) == STRINGS[0]
    assert rip_target(instructions[0x38A1E6], 1) == STRINGS[-1]
    for site, target in ((0x38C28E, 0x389A90), (0x38A213, 0x28F580),
                         (0x38A2D9, 0x2C06A0), (0x38A337, 0x38D330)):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == ("call", hex(target)), hex(site)
    return dict(ranges=ranges, fixtures=[
        "two decoded functions with profiled, unknown-count and cold blocks",
        "three .rdata data objects, a .data object, an unresolved name and a skipped LEA",
        "COFF .rdata contents and three input relocation records",
        "runtime allocation, timing and diagnostic formatting",
    ])


class ReorderDataPipelineProbe(MapAdderPassProbe, ReorderDataDriverProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        strings = tuple((address, address + len(image.get_string_at_rva(address)) + 1) for address in STRINGS)
        map_ranges(self.machine, image, strings, UC_PROT_READ, reuse_pages=True)

    def strlen(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, uc.mem_read(pointer, 48).index(0))

    def format_percentage(self, uc, address, size, data):
        formatter, destination, capacity = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        template, value = self.get(formatter + 8, "Qd")
        if template != STRINGS[-1]:
            return super().format_percentage(uc, address, size, data)
        assert bytes(uc.mem_read(template, 11)) == b" (%.1f%%)\n\0"
        output = f" ({value:.1f}%)\n".encode("ascii")
        assert len(output) < capacity
        uc.mem_write(destination, output + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(output))

    def prepare_symbols(self, context, objects):
        foreign, data_section = self.reserve(0x60), self.reserve(0x150)
        self.inline_string(data_section + 8, ".data")
        self.put(foreign + 0x28, "Q", data_section)
        objects = {**objects, "foreign": foreign}
        bucket_count = 8
        table, key = self.reserve((bucket_count + 1) * 8 + bucket_count * 4), self.reserve(16)
        self.put(context + 0x2C0, "Q4I", table, bucket_count, len(objects), 0, 0x10)
        hashes = table + 8 * (bucket_count + 1)
        self.put(table + 8 * bucket_count, "Q", 2)
        expressions = {}
        for name, address in SYMBOL_ADDRESSES.items():
            symbol_name = f"DATAat0x{address:X}"
            data = objects.get(name)
            fixture = data if data is not None else self.reserve(0x60)
            self.set_names(fixture, (symbol_name,))
            symbols, = self.get(fixture + 0x10, "Q")
            symbol, = self.get(symbols, "Q")
            expression = self.reserve(0x18)
            self.put(expression, "B3xI2Q", 2, 0, 0, symbol)
            expressions[name] = expression
            if data is None:
                continue
            storage, = self.get(symbol - 8, "Q")
            self.put(key, "2Q", storage + 0x18, len(symbol_name))
            digest = self.call(STRING_HASH, ((UC_X86_REG_RCX, key),), count=5000)
            bucket, step = digest & (bucket_count - 1), 1
            while self.get(table + 8 * bucket, "Q")[0]:
                bucket = (bucket + step) & (bucket_count - 1)
                step += 1
            entry = self.reserve(0x10 + len(symbol_name) + 1)
            self.put(entry, "2Q", len(symbol_name), data)
            self.machine.mem_write(entry + 0x10, symbol_name.encode("ascii") + b"\0")
            self.put(table + 8 * bucket, "Q", entry)
            self.put(hashes + 4 * bucket, "I", digest)
        return expressions

    def prepare_profiled_functions(self, context, expressions, first_count, second_count, third_cold):
        groups = (
            (0x700000, 41, (
                (first_count, 0, (("first", 4), ("first", 8), ("second", 4), ("foreign", 8), ("missing", 4), ("third", 0))),
                (UNKNOWN_COUNT, third_cold, (("third", 4),)),
                (0x100000006, 1, (("second", 8),)),
            )),
            (0x300000, 111, (
                (second_count, 0, (("second", 8), ("first", 4))),
                (9, third_cold, (("third", 4), ("third", 8))),
            )),
        )
        stride = 0x500
        tree = self.reserve((len(groups) + 1) * stride)
        nodes = put_address_tree(self, tree, ((address, 0) for address, _, _ in groups), stride=stride)
        self.put(context + 0xB0, "2Q", tree, len(nodes))
        instructions = []
        for address, execution, blocks in groups:
            function = nodes[address]
            owned = self.reserve(8 * len(blocks))
            self.put(function + 0xA0, "Q", context)
            self.put(function + 0x1A8, "QI", execution, VALID_QUALITY)
            self.put(function + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
            for i, (count, fragment, references) in enumerate(blocks):
                block, code = self.reserve(0xC0), self.reserve(32 * len(references))
                self.put(owned + 8 * i, "Q", block)
                self.put(block, "3Q", code, code + 32 * len(references), code + 32 * len(references))
                self.put(block + 0x98, "Q", count)
                self.put(block + 0xBC, "I", fragment)
                for j, (name, width) in enumerate(references):
                    opcode, register = MOVES[width or 8]
                    operands = ((REGISTER, register), (REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0),
                                (SYMBOL, expressions[name]), (REGISTER, 0))
                    instruction = code + 32 * j
                    self.put_instruction(instruction, self.reserve(16 * len(operands)), opcode if width else LEA64R,
                                         0, address + 0x40 * i + 8 * j, operands)
                    instructions.append((instruction, name, width, count))
        return nodes, instructions

    def verify_annotations(self, instructions, objects, cleanup, sentinel):
        owners, records = set(), 0
        for instruction, name, width, count in instructions:
            operands = self.instruction(instruction)[3]
            if width == 0:
                assert len(operands) == 6
                continue
            marker, (kind, tag) = operands[6:]
            assert marker == (MARKER, 0) and kind == IMMEDIATE and tag >> 56 == ANNOTATION_TAG
            owner = tag & POINTER_MASK
            assert owner not in owners
            owners.add(owner)
            rows, capacity = self.records(owner, objects.get(name, 0))
            weight = 0 if count == UNKNOWN_COUNT else count & UINT32_MAX
            assert capacity == 4 and rows == (((SYMBOL_ADDRESSES[name], weight),) if name in objects else ())
            records += len(rows)
        assert set(self.registered(cleanup, sentinel)) == owners
        return records

    def run_pipeline(self, first_count, second_count, third_cold, fixed, mode, inplace, preset_alignment):
        context, state, error, source, streams = self.prepare_handoff((None,) * len(NAMES), fixed, valid=None)
        objects = {name: obj for obj, name in self.keys.items()}
        for obj in objects.values():
            self.put(obj + 0x40, "H", preset_alignment)
        expressions = self.prepare_symbols(context, objects)
        functions, instructions = self.prepare_profiled_functions(
            context, expressions, first_count, second_count, third_cold,
        )
        _, cleanup, sentinel, _ = self.prepare_owner_arena(instructions)
        self.put(SKIP_LEA, "B", 1)
        map_state, map_error = self.reserve(0x20), self.reserve(8)
        self.put(map_error, "Q", 0xC01D)
        self.run_pass(map_state, map_error, context)
        assert self.visit_order == sorted(functions) and self.scope_count == 1
        assert self.get(map_state + 0x10, "I") == (2,)
        assert all(self.get(function + 0x102, "B") == (1,) for function in functions.values())
        records = self.verify_annotations(instructions, objects, cleanup, sentinel)
        alignments = dict.fromkeys(NAMES, preset_alignment) if preset_alignment else dict(first=4, second=8, third=4)
        assert all(self.get(obj + 0x40, "H") == (alignments[name],) for name, obj in objects.items())

        source_bytes = self.reserve(0x800)
        self.machine.mem_write(source_bytes, SOURCE_BYTES[:0x800])
        self.put(source + 0x38, "2Q", source_bytes, 0x800)
        original, _ = self.prepare_relocations(source, POSITIONS, True, tuple((name, name, 1) for name in NAMES))
        self.put(ALLOW_NAMES, "2Q", 0, 0)
        self.put(SKIP_NAMES, "2Q", 0, 0)
        self.put(MAX_SYMBOLS, "I", UINT32_MAX)
        self.put(MAX_BYTES, "I", UINT32_MAX)
        self.outputs = []
        self.run_driver(context, state, error, mode, inplace, RETURN)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) == error
        assert self.get(error, "Q") == (0,) and self.queued and not self.locked

        a, b = (0 if count == UNKNOWN_COUNT else count & UINT32_MAX for count in (first_count, second_count))
        counts = dict(first=2 * a + b, second=a + b + 6, third=18)
        head, size = self.get(state + 0x18, "2Q")
        actual_counts, node = {}, self.get(head, "Q")[0]
        assert size == len(counts)
        for _ in range(size):
            assert node != head
            node, _, key, weight = self.get(node, "4Q")
            actual_counts[self.keys[key]] = weight
        assert node == head and actual_counts == counts
        scores = dict(first=152, second=152)
        if not third_cold:
            scores["third"] = 152
        sizes = {name: size if counts[name] else 8 for name, size in zip(NAMES, SIZES, strict=True)}
        density = {name: float(counts[name]) / sizes[name] for name in NAMES}
        if mode:
            ranked = sorted(NAMES, key=lambda name: (-scores.get(name, 0), -density[name], POSITIONS[name]))
            assert self.scores == scores
        else:
            ranked = sorted(NAMES, key=lambda name: (-density[name], sizes[name], POSITIONS[name]))
            assert self.scores is None
        ((destination, moved, writer_inplace),) = self.outputs
        split = not inplace or fixed is not None
        weights = scores if mode else counts
        assert (destination != source) == split and writer_inplace == inplace
        assert moved == [name for name in ranked if name != fixed and (not split or weights.get(name, 0))]
        packed, offsets = bytearray(), {}
        for name in moved:
            alignment = alignments[name]
            offset = (len(packed) + alignment - 1) & -alignment
            packed.extend(bytes(offset - len(packed)))
            packed.extend(SOURCE_BYTES[POSITIONS[name]:POSITIONS[name] + sizes[name]])
            offsets[name] = offset
            assert self.get(objects[name] + 0x48, "2Q") == (destination, offset)
        pointer, length = self.get(destination + 0x38, "2Q")
        assert self.get(destination + 0x108, "2Q") == (pointer, length)
        assert bytes(self.machine.mem_read(pointer, length)) == packed
        expected_relocs = sorted((address + offsets.get(owner, POSITIONS[owner]) - POSITIONS[owner], *fields)
                                 for address, owner, fields in original if owner in offsets or inplace)
        assert self.read_relocations(destination) == expected_relocs
        if split:
            assert self.get(source + 0x38, "2Q") == (source_bytes, 0x800)
            assert self.read_relocations(source) == [(address, *fields) for address, _, fields in original]
        (stream, buffer), (errors, error_buffer) = streams
        end, = self.get(stream + 0x20, "Q")
        log = self.machine.mem_read(buffer, end - buffer).decode("ascii")
        total = sum(counts.values())
        assert log.startswith("IBOT-INFO: AngelFireMAPAdder modified 2 Functions.\n"
                              "BOLT-INFO: Memory stats breakdown:\n"
                              f"BOLT-INFO:   .rdata = {total} (100.0%)\n"
                              f"BOLT-INFO: Total memory events: {total}\n")
        assert self.get(errors + 0x20, "Q") == (error_buffer,)
        return dict(counts=counts, scores=self.scores, records=records, alignments=alignments,
                    output_offsets=offsets, output_size=length, relocation_offsets=[row[0] for row in expected_relocs],
                    split=split)


def compare(image):
    probe = ReorderDataPipelineProbe(image)
    cases, records, section_bytes, relocations, witnesses = 0, 0, 0, 0, []
    for (a, b), cold, fixed, mode, inplace, alignment in product(
        PARAMETERS, (0, 1), (None, "first"), (0, 1), (0, 1), (0, 1),
    ):
        row = probe.run_pipeline(a, b, cold, fixed, mode, inplace, alignment)
        cases += 1
        records += row["records"]
        section_bytes += row["output_size"]
        relocations += len(row["relocation_offsets"])
        if (a, b) in (PARAMETERS[0], PARAMETERS[-1]) and fixed is None and not inplace:
            witnesses.append(dict(block_counts=[a, b], cold_third=bool(cold), data_order=["count", "funcs"][mode],
                                  preset_alignment=alignment, **row))
    return dict(cases=cases, records=records, section_bytes=section_bytes, relocations=relocations, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    payload = args.dll.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=payload, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
