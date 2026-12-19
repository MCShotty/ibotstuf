"""Replay allocation, registration, attachment and reuse of native memory profiles."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_map_adder_records import ANNOTATION_TAG, BUILDER, MapAdderRecordProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


OWNER_VTABLE, OWNER_SIZE = 0x1B6ED18, 0x80
POINTER_MASK = (1 << 56) - 1
RANGES = {
    "allocate_and_register_typed_memory_profile": (0x388D50, 0x388F29),
    "append_typed_instruction_annotation": (0x172C00, 0x172EE6),
    "allocate_from_aligned_arena": (0x281FF0, 0x28206F),
    "register_owner_in_cleanup_set": (0x305610, 0x3058B4),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x388E0A], 1) == OWNER_VTABLE
    for site, operands in (
        (0x388DF4, "0x281ff0"), (0x388EFC, "0x305610"), (0x388F0D, "0x172c00"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == ("call", operands), hex(site)
    return dict(ranges=ranges, owner_size=OWNER_SIZE, owner_vtable_rva=OWNER_VTABLE,
                fixtures=["reserved allocator arena and empty cleanup set",
                          "symbol index and decoded instructions without annotations",
                          "annotation-name lookup and C runtime allocation and byte movement"])


class MapAdderAnnotationProbe(MapAdderRecordProbe):
    def __init__(self, image):
        super().__init__(image)
        allocator, _ = RANGES["allocate_from_aligned_arena"]
        self.machine.hook_del(self.service_hooks.pop(allocator))
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def prepare_owner_arena(self, instructions):
        thread_table, thread_buckets = self.reserve(0xC0), self.reserve(16)
        arena_size = OWNER_SIZE * max(1, len(instructions)) + 8
        arena = self.reserve(arena_size)
        allocator = thread_table + 0x18
        cleanup = allocator + 0x68
        self.put(BUILDER + 0x10, "Q", thread_table)
        self.put(BUILDER + 0x20, "Q", thread_buckets)
        self.put(BUILDER + 0x38, "Q", 0)
        self.put(thread_buckets, "2Q", thread_table, thread_table)
        self.put(allocator + 8, "2Q", arena + 1, arena + arena_size)
        cleanup_sentinel = self.seed_pointer_table(cleanup)
        return allocator, cleanup, cleanup_sentinel, arena

    def seed_pointer_table(self, table, bucket_count=16):
        bucket_bytes = 16 * bucket_count
        sentinel, buckets = self.reserve(24), self.reserve(bucket_bytes)
        end = buckets + bucket_bytes
        self.put(table, "f4x7Q", 1.0, sentinel, 0, buckets, end, end, bucket_count - 1, bucket_count)
        self.put(sentinel, "2Q", sentinel, sentinel)
        self.put(buckets, f"{2 * bucket_count}Q", *([sentinel] * (2 * bucket_count)))
        return sentinel

    def registered(self, cleanup, sentinel):
        count, = self.get(cleanup + 0x10, "Q")
        node, = self.get(sentinel, "Q")
        previous, owners = sentinel, []
        for _ in range(count):
            assert node != sentinel
            next_node, back, owner = self.get(node, "3Q")
            assert back == previous
            owners.append(owner)
            previous, node = node, next_node
        assert node == sentinel and self.get(sentinel + 8, "Q") == (previous,)
        return tuple(owners)

    def attach(self, name, section, lookup, blocks, width, repeats, address):
        function, state, _, data, instructions = self.prepare_inputs(
            name, section, lookup, blocks, width, 0, with_profile=False,
        )
        originals = [self.instruction(instruction) for instruction in instructions]
        counts = [0 if count == UNKNOWN_COUNT else count & 0xFFFFFFFF
                  for count, length in blocks for _ in range(length)]
        allocator, cleanup, sentinel, arena = self.prepare_owner_arena(instructions)
        expected_owners = tuple(arena + 8 + i * OWNER_SIZE for i in range(len(instructions))
                                if name.startswith(b"DATAat"))
        previous_owners = None
        for visit in range(1, repeats + 1):
            self.visit(state, function)
            owners, capacities = [], []
            for instruction, original, count in zip(instructions, originals, counts, strict=True):
                current = self.instruction(instruction)
                assert current[:3] == original[:3] and current[3][:6] == original[3]
                if not expected_owners:
                    assert current == original
                    continue
                marker, annotation = current[3][6:]
                kind, tagged = annotation
                owner = tagged & POINTER_MASK
                assert marker == (MARKER, 0) and kind == IMMEDIATE and tagged >> 56 == ANNOTATION_TAG
                assert self.get(owner, "2Q") == (OWNER_VTABLE, 0)
                records, capacity = self.records(owner, data)
                assert records == (((address, count),) * visit if address is not None else ())
                owners.append(owner)
                capacities.append(capacity)

            assert tuple(owners) == expected_owners
            registered = self.registered(cleanup, sentinel)
            assert sorted(registered) == sorted(expected_owners)
            assert previous_owners is None or registered == previous_owners
            previous_owners = registered
            size = len(owners) * OWNER_SIZE
            assert self.get(allocator + 8, "Q") == (arena + (8 + size if size else 1),)
            assert self.get(allocator + 0x58, "Q") == (size,)
            flagged = bool(owners) and address is not None
            assert self.get(function + 0x102, "B") == (int(flagged),)
            assert self.get(state + 0x10, "I") == (visit if flagged else 0,)
            assert self.get(data + 0x38, "QH") == ((width, width) if flagged else (0, 0))
        return len(owners), capacities, len(owners) * repeats if flagged else 0


def compare(image):
    probe = MapAdderAnnotationProbe(image)
    names = (
        (b"DATAat0xF00D", b".rdata", True, 0xF00D),
        (b"DATAat0xF00D", b".data", True, None),
        (b"DATAat0xF00D", b".rdata", False, None),
        (b"DATAat0xF00Z", b".rdata", True, None),
        (b"DATABt0xF00D", b".rdata", True, None),
    )
    layouts = ((), ((0x100000001, 1),), ((0x100000012, 2), (UNKNOWN_COUNT, 2)))
    cases, allocated, appended, grown, witnesses = 0, 0, 0, 0, []
    for fixture, blocks, width, repeats in product(names, layouts, (4, 8), (1, 2, 6)):
        name, section, lookup, address = fixture
        owners, capacities, records = probe.attach(name, section, lookup, blocks, width, repeats, address)
        cases += 1
        allocated += owners
        appended += records
        grown += sum(capacity > 4 for capacity in capacities)
        if blocks == layouts[-1] and repeats == 6 and width == 8:
            witnesses.append(dict(name=name.decode("ascii"), section=section.decode("ascii"), symbol_found=lookup,
                                  owners=owners, rows=records, capacities=capacities))
    return dict(cases=cases, allocated_owners=allocated, records=appended, grown_vectors=grown, witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
