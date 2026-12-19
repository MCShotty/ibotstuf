"""Replay Intel's single-instruction NOP annotation edge-count repair."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX

from ..reference.profile_records import U64_MAX
from .audit_intel_application_presets import HEAP
from .audit_intel_icp_call_candidates import HASH_NAME, HASH_SECRET, RANGES as NAME_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_count_initialization import CountInitializationProbe, NEXT_STAGE
from .audit_intel_x86_shortening import DESCRIPTORS, map_ranges


AFTER_NOP, NOP_NAME = 0x578480, 0x1EE1E70
LOCK, UNLOCK = 0x3B5EB8, 0x3B5EC8
PSEUDO_CHECK, MOV, NOP, CFI = 0x39A110, 0x9F1, 0xB04, 3
TAG = 0x57
RANGES = {
    "repair_missing_count_on_annotated_single_instruction_edge": (NEXT_STAGE, AFTER_NOP),
    "find_first_non_pseudo_instruction": (0x2C44C0, 0x2C4547),
    "find_single_successor": (0x2C42C0, 0x2C42FF),
    "read_x86_pseudo_descriptor": (PSEUDO_CHECK, 0x39A12B),
    **{key: NAME_RANGES[key] for key in ("annotation_name_hash", "hash_string_bytes", "lookup_string_by_hash", "check_annotation_tag")},
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x578368], 1)) == b"NOP"
    assert rip_target(code[0x578387], 1) == NOP_NAME
    for site, operands in (
        (0x5782FF, "rax, 0x20"), (0x578309, "dword ptr [rdi + 0x30], 1"), (0x578339, hex(0x2C44C0)),
        (0x5783E8, hex(0x310A10)), (0x578411, "qword ptr [rax], r12"), (0x57842B, "qword ptr [rax], rdx"),
        (0x578440, "qword ptr [rbx + 0x98], rcx"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class NopFlowProbe(CountInitializationProbe):
    builder_table_size = 0x70

    def __init__(self, image, stop_site=AFTER_NOP):
        super().__init__(image, stop_site=stop_site)
        services = ((LOCK, LOCK + 1), (UNLOCK, UNLOCK + 1))
        map_ranges(self.machine, image, (*RANGES.values(), *services), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        data = ((NOP_NAME, NOP_NAME + 4), (HASH_SECRET, HASH_SECRET + 0xC0), (DESCRIPTORS - 32 * NOP, DESCRIPTORS + 32))
        map_ranges(self.machine, image, data, UC_PROT_READ, reuse_pages=True)
        for address in (LOCK, UNLOCK):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, self.update_lock, begin=address, end=address)

    def update_lock(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.builder + 0x198
        assert self.locked == (address == UNLOCK)
        self.locked = address == LOCK

    def seed_builder(self, context, registered):
        self.builder = self.reserve(0x1A0)
        table, info = self.reserve(self.builder_table_size), self.reserve(8)
        self.put(context + 0x3E8, "Q", self.builder)
        self.put(self.builder, "Q", table)
        self.put(self.builder + 0x58, "Q", info)
        self.put(table + 0x68, "Q", PSEUDO_CHECK)
        self.put(info, "Q", DESCRIPTORS)
        if registered:
            self.seed_annotation_name(NOP_NAME, b"NOP", TAG)

    def seed_annotation_name(self, address, name, tag):
        self.seed_annotation_names(((address, name, tag),))

    def seed_annotation_names(self, names):
        capacity = 8
        assert len(names) < capacity
        table, key = self.reserve(12 * capacity + 8), self.reserve(16)
        for address, name, tag in names:
            entry = self.reserve(17 + len(name))
            self.put(entry, f"QI4x{len(name) + 1}s", len(name), tag, name)
            self.put(key, "2Q", address, len(name))
            hash_value = self.call(HASH_NAME, key) & 0xFFFFFFFF
            slot, step = hash_value & (capacity - 1), 1
            while self.get(table + 8 * slot, "Q")[0]:
                slot = (slot + step) & (capacity - 1)
                step += 1
            self.put(table + 8 * slot, "Q", entry)
            self.put(table + 8 * (capacity + 1) + 4 * slot, "I", hash_value)
        self.put(self.builder + 0x70, "Q4I", table, capacity, len(names), 0, 16)

    def repair(self, opcodes, registered, tagged, source_count, dest_count, nsuccessors, edge_count):
        self.heap, self.allocations, self.locked = HEAP, {}, False
        function, context, source, target, other = (self.reserve(x) for x in (0x3F0, 0x3F0, 0xC0, 0xC0, 0xC0))
        self.seed_builder(context, registered)
        self.put(function + 0xA0, "Q", context)
        self.put(function + 0x1A8, "Qf12xB", 101, 1.0, 1)
        layout = self.reserve(24)
        self.put(layout, "3Q", source, target, other)
        self.put(function + 0x3E0, "QI", layout, 3)
        for block, count in ((source, source_count), (target, dest_count), (other, 0)):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x98, "Q", count)
        self.put(target + 0xB0, "B", 1)
        if opcodes:
            instructions = self.reserve(32 * len(opcodes))
            self.put(source, "2Q", instructions, instructions + 32 * len(opcodes))
            for index, opcode in enumerate(opcodes):
                operands = [(REGISTER, 0x33), (REGISTER, 0x36)] if opcode == MOV else []
                if tagged:
                    operands += [(MARKER, 0), (IMMEDIATE, (TAG << 56) | 9)]
                storage = self.reserve(16 * len(operands)) if operands else 0
                for i, operand in enumerate(operands):
                    self.put(storage + 16 * i, "B7xQ", *operand)
                self.put(instructions + 32 * index, "IIQQII", opcode, 0, 0, storage, len(operands), len(operands))
        profiles = self.seed_edges(source, (target, other)[:nsuccessors], ((edge_count, 71), (2, 53))[:nsuccessors])
        assert self.run(function) and not self.locked
        return (self.get(source + 0x98, "Q")[0], self.get(target + 0x98, "Q")[0], self.get(other + 0x98, "Q")[0],
                [self.get(profiles + 16 * index, "2Q") for index in range(nsuccessors)])


def compare(image):
    probe = NopFlowProbe(image)
    shapes = (("empty", ()), ("nop_opcode", (NOP,)), ("move_opcode", (MOV,)), ("trailing_pseudo", (MOV, CFI)),
              ("two_moves", (MOV, MOV)))
    totals = dict(cases=0, repaired_edges=0, edge_slots=0)
    digest, witnesses = hashlib.sha256(), []
    for (shape, opcodes), (registered, tagged), source, target, slots, count in product(
        shapes, ((False, True), (True, False), (True, True)), (0, 15, (1 << 63) + 1, U64_MAX),
        (0, 11, U64_MAX - 4, U64_MAX), (0, 1, 2), (0, 13, U64_MAX),
    ):
        result = probe.repair(opcodes, registered, tagged, source, target, slots, count)
        known_source = 0 if source == U64_MAX else source
        destination = 0 if target == U64_MAX else target
        edges = [(count, 71), (2, 53)][:slots]
        if slots and count != U64_MAX:
            destination = (destination + count) & U64_MAX
        if len(opcodes) == slots == 1 and registered and tagged and known_source and count == 0:
            edges[0] = (known_source, 71)
            destination = ((0 if destination == U64_MAX else destination) + known_source) & U64_MAX
            totals["repaired_edges"] += 1
        expected = (known_source, destination, 2 if slots == 2 else 0, edges)
        assert result == expected, (shape, registered, tagged, source, target, slots, count, result, expected)
        totals["cases"] += 1
        totals["edge_slots"] += slots
        digest.update(json.dumps(result).encode("ascii"))
        if source == 15 and target == 11 and slots == 1 and count == 0:
            witnesses.append(dict(shape=shape, registered=registered, tagged=tagged, result=result))
    return dict(**totals, output_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded blocks and successor profiles", "annotation registration", "lock services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
