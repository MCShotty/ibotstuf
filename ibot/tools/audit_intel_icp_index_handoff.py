"""Replay Intel's native jump-table index annotation from registration to guard assembly."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.promotion import plan_index_promotion
from .audit_intel_icp_aggressive_index import ADD64rr, RAX, RCX, RDX
from .audit_intel_icp_index_vector import (
    ANNOTATION_LOOKUP, CONTEXT, DESTINATIONS, FETCH_CCMP, FETCH_LOAD, IMMEDIATE, INPUT, LOCATION, OPERANDS,
    REGISTER, SOURCE, SOURCE_COPY,
)
from .audit_intel_icp_jump_annotations import CALLBACKS, JMP64m, MOV32rm, MOVSX64rm32, TAGS, JumpAnnotationProbe
from .audit_intel_icp_pic_classification import JMP64r
from .audit_intel_icp_target_vector import R11
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, SUBTARGET, map_ranges


HASH_NAME = 0x32ED20
NAMES = {
    b"JTIndexReg": 0x1F3EC08,
    b"JumpTableAddress": 0x1EFFF30,
    b"Mov32PICJumpTable": 0x1F4D130,
    b"Mov32PICJumpTableMov": 0x1EF0830,
}
SHARED_LOCKS = {
    0x3B5EB8: b"AcquireSRWLockShared",
    0x3B5EC8: b"ReleaseSRWLockShared",
}
RANGES = {
    "read_register_annotation": (ANNOTATION_LOOKUP, 0x3B2EFA),
    "intern_existing_annotation_name": (CALLBACKS["intern_name"], 0x16DC39),
    "find_annotation_name": (0x1424F0, 0x142594),
    "find_string_bucket": (0x32EAE0, 0x32EB95),
    "hash_string": (HASH_NAME, 0x32ED44),
    "hash_bytes": (0x56F4D0, 0x56FAE6),
    "compare_string_bytes": (0x172C660, 0x172C727),
    "acquire_shared_lock": (0x3B5EB8, 0x3B5EBF),
    "release_shared_lock": (0x3B5EC8, 0x3B5ECF),
}
HASH_DATA = (0x1BF79B0, 0x1BF7A30)
BUCKET_COUNT = 16
BUCKETS, NODES = INPUT + 0x1900, INPUT + 0x1A00


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3B2E14, "call", "0x32ed20"), (0x3B2E2D, "call", "0x32eae0"),
        (0x3B2E55, "mov", "ebx, dword ptr [rcx + 8]"),
        (0x3B2EC4, "cmp", "ecx, ebx"), (0x3B2EE8, "add", "rax, 8"),
        (0x16D9D9, "call", "0x1424f0"), (0x16D9E4, "mov", "eax, dword ptr [rbp - 0x10]"),
        (0x32EB36, "cmp", "dword ptr [rbp + rax*4 + 8], esi"),
        (0x32EB54, "call", "0x172c660"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    base = image.OPTIONAL_HEADER.ImageBase
    imports = {
        item.address - base: item.name for table in image.DIRECTORY_ENTRY_IMPORT for item in table.imports
    }
    for site, name in SHARED_LOCKS.items():
        assert imports[rip_target(instructions[site], 0)] == name
    for name, rva in NAMES.items():
        assert image.get_string_at_rva(rva) == name
    start, end = HASH_DATA
    return dict(ranges=ranges, names={name.decode(): rva for name, rva in NAMES.items()},
                hash_data=dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest()),
                synthetic_locks={hex(site): name.decode() for site, name in SHARED_LOCKS.items()})


class IndexHandoffProbe(JumpAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        overwritten = ("read_register_annotation", "intern_existing_annotation_name", "compare_string_bytes")
        for address in (ANNOTATION_LOOKUP, CALLBACKS["intern_name"]):
            self.machine.hook_del(self.service_hooks.pop(address))
        map_ranges(self.machine, image, tuple(span for role, span in RANGES.items() if role not in overwritten),
                   UC_PROT_READ | UC_PROT_EXEC)
        for role in overwritten:
            start, end = RANGES[role]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, (HASH_DATA, *((rva, rva + len(name) + 1) for name, rva in NAMES.items())),
                   UC_PROT_READ)
        for entry, callback in ((0x3B5EB8, self.lock), (0x3B5EC8, self.unlock)):
            self.machine.mem_write(entry, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)
        self.locked = False
        self.name_reads = 0
        self.seed_names()

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198 and not self.locked
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198 and self.locked
        self.locked = False
        self.name_reads += 1

    def seed_names(self):
        self.put(BUILDER + 0x70, "QIIII", BUCKETS, BUCKET_COUNT, len(NAMES), 0, 0x10)
        for pos, (name, rva) in enumerate(NAMES.items()):
            item = NODES + 0x40 * pos
            self.put(item, "QQ", rva, len(name))
            digest = self.invoke(HASH_NAME, item, 0) & 0xFFFFFFFF
            self.put(item, "QQ", len(name), TAGS[name])
            self.machine.mem_write(item + 0x10, name + b"\0")
            slot = digest & (BUCKET_COUNT - 1)
            step = 1
            while self.get(BUCKETS + 8 * slot, "Q")[0]:
                slot = (slot + step) & (BUCKET_COUNT - 1)
                step += 1
            self.put(BUCKETS + 8 * slot, "Q", item)
            self.put(BUCKETS + 8 * (BUCKET_COUNT + 1) + 4 * slot, "I", digest)

    def build_index_guards(self, register, targets, fetch):
        self.labels = []
        self.shortening_inputs = []
        self.put(CONTEXT + 0xD0, "Q", SUBTARGET)
        self.prepare_target_vectors(targets, fetch)
        reads_before = self.name_reads
        blocks = self.run_prepared_builder(fetch)
        assert not self.locked and self.name_reads == reads_before + 1
        expected = plan_index_promotion(register, targets, fetch, SOURCE)
        if expected is None:
            assert not blocks
            return blocks
        assert len(blocks) == len(expected.guards) + 1
        assert tuple(label for label, _ in blocks) == (0, *self.labels)
        assert self.shortening_inputs == [0x4FC] * len(expected.guards)
        for guard, (_, instructions) in zip(expected.guards, blocks):
            comparison, branch = instructions
            assert comparison == (guard.compare_opcode, 0, LOCATION, ((REGISTER, register), (IMMEDIATE, guard.index)))
            assert branch[:3] == ("JCC_1", 0, LOCATION) and branch[3][1:] == ((IMMEDIATE, 4),)
            assert self.symbol(branch[3][0]) == guard.destination
        assert blocks[-1][1] == tuple(self.instruction(address) for address in expected.fallback_instructions)
        return blocks


def compare(probe):
    counts = dict(registered_index=0, signed_immediate_overflow=0, zero_register=0)
    example = {}
    modes = ((JMP64m, 0), (MOV32rm, -32), (MOVSX64rm32, 0), (MOVSX64rm32, 48))
    boundaries = (-(1 << 31), -129, -128, 0, 127, 128, (1 << 31) - 1)
    rejected = (-(1 << 31) - 1, 1 << 31)
    for (opcode, bias), register, existing, indices in product(
        modes, (RDX, R11), (False, True), ((), (5,), boundaries, (5, -1, 5, 5), *[(5, n) for n in rejected]),
    ):
        reads = probe.name_reads
        probe.table_edits(opcode, bias, -9 if bias else 0, existing, False, index=register)
        assert probe.name_reads - reads == (4 if bias else 2)
        fetch = () if opcode == JMP64m else (SOURCE_COPY, FETCH_LOAD, FETCH_CCMP, SOURCE)
        probe.prepare_instruction(FETCH_CCMP, OPERANDS + 0x300, ADD64rr,
                                  ((REGISTER, RAX), (REGISTER, RAX), (REGISTER, RCX)))
        targets = tuple((DESTINATIONS + 0x40 * (i // 2), index) for i, index in enumerate(indices))
        blocks = probe.build_index_guards(register, targets, fetch)
        if not blocks:
            assert indices in ((5, rejected[0]), (5, rejected[1]))
            assert len(probe.labels) == len(probe.shortening_inputs) == 1
            counts["signed_immediate_overflow"] += 1
            continue
        counts["registered_index"] += 1
        if opcode == MOV32rm and register == R11 and indices == boundaries and existing:
            example = dict(index_register="R11", indices=indices,
                           guard_opcodes=[instructions[0][0] for _, instructions in blocks[:-1]],
                           fallback=[inst[0] for inst in blocks[-1][1]])

    for targets in ((), ((DESTINATIONS, 9),)):
        probe.set_index(JMP64r, 0, True)
        assert probe.build_index_guards(0, targets, ()) == ()
        assert not probe.labels and not probe.shortening_inputs
        counts["zero_register"] += 1
    assert example
    return dict(cases=counts, example=example)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(IndexHandoffProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
