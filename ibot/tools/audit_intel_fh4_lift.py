"""Replay native FH4 lifting of unwind, try, catch, and IP-to-state records."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_fh4_header import (
    CONTEXT, EXPAND, EXPANDED, FH4HeaderProbe, FUNCTION, IMAGE, IP_MAP, LANG_DATA, OTHER_IP, OUT, SEP_MAP, SOURCE, SP,
    STACK, TRY_MAP, UNWIND, VALIDATE, VALIDATED, Header, compress,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


RETURN = STACK + 0x3800
HEAP, HEAP_SIZE = 0x5300000, 0x30000
ALLOCATE, RELEASE, COPY = 0x3BA2AC, 0x3BA304, 0x172C760
OBJECT_TABLE, SHARED_TABLE = 0x1EC54A8, 0x1EC5418
RANGES = {
    "expand_records_into_fh4_shared_object": (EXPANDED, 0xE9EFF),
    "decode_one_raw_catch": (0xEAC20, 0xEAE05),
    "release_temporary_try_storage": (0xEAEF0, 0xEAFEC),
}
HANDLERS = 0x4400
GS_DATA = (0x38, 0x210, 0x10)
U32 = (1 << 32) - 1


class Catch(NamedTuple):
    flags: int
    handler: int
    adjective: int = 0
    type_rva: int = 0
    stack_slot: int = 0
    continuations: tuple[int, ...] = ()


def encode_catch(catch):
    output = bytearray([catch.flags])
    if catch.flags & 1:
        output.extend(compress(catch.adjective))
    if catch.flags & 2:
        output.extend(struct.pack("<I", catch.type_rva))
    if catch.flags & 4:
        output.extend(compress(catch.stack_slot))
    output.extend(struct.pack("<I", catch.handler))
    assert (catch.flags >> 4) & 3 == len(catch.continuations)
    for dest in catch.continuations:
        output.extend(struct.pack("<i", dest) if catch.flags & 8 else compress(dest))
    return bytes(output)


def encode_unwind(rows):
    data = bytearray(compress(len(rows)))
    for next_offset, kind, action, stack_slot in rows:
        data.extend(compress((next_offset << 2) | kind))
        if kind:
            data.extend(struct.pack("<I", action))
        if kind in (1, 2):
            data.extend(compress(stack_slot))
    return bytes(data)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for address, name in ((OBJECT_TABLE, b".?AUFH4LSD@EH@@"), (SHARED_TABLE, b".?AV?$_Ref_count_obj2@UFH4LSD@EH@@@std@@")):
        locator, = struct.unpack("<Q", read_rva(image, address - 8, 8))
        descriptor, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
        assert image.get_string_at_rva(descriptor + 16) == name
    assert rip_target(code[0xE8E41], 1) == SHARED_TABLE and rip_target(code[0xE8E60], 1) == OBJECT_TABLE
    for site, operands in (
        (0xE8E20, hex(ALLOCATE)), (0xE90CD, "ebx, 2"), (0xE94A4, "esi, dword ptr [rbp - 0x50]"),
        (0xE949E, "0xeac20"), (0xE9CFC, "ebx, r9d"), (0xE9CFF, "r15d"),
        (0xE9E9C, "dword ptr [rbp + 0x130], 7"), (0xE9ECB, "qword ptr [rcx], rax"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FH4LiftProbe(FH4HeaderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(HEAP, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((ALLOCATE, self.allocate), (RELEASE, self.release), (COPY, self.copy)):
            page = address & -0x1000
            if not any(first <= page <= last for first, last, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def allocate(self, vm, _address, _size, _data):
        size = vm.reg_read(x86.UC_X86_REG_RCX)
        pointer = self.cursor
        assert 0 < size and pointer + size <= HEAP + HEAP_SIZE
        self.cursor = (pointer + size + 15) & -16
        self.allocations[pointer] = size
        vm.mem_write(pointer, bytes([0xA5]) * size)
        vm.reg_write(x86.UC_X86_REG_RAX, pointer)

    def release(self, vm, _address, _size, _data):
        pointer = vm.reg_read(x86.UC_X86_REG_RCX)
        assert self.allocations.pop(pointer) == vm.reg_read(x86.UC_X86_REG_RDX)
        self.released += 1

    def copy(self, vm, _address, _size, _data):
        dest, src, size = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        if size:
            vm.mem_write(dest, bytes(vm.mem_read(src, size)))
        vm.reg_write(x86.UC_X86_REG_RAX, dest)

    def read(self, address, form):
        layout = struct.Struct("<" + form)
        return layout.unpack(self.machine.mem_read(address, layout.size))

    def vector(self, address, stride, owned):
        begin, end, limit = self.read(address, "3Q")
        assert begin <= end <= limit and (end - begin) % stride == (limit - begin) % stride == 0
        if begin:
            allocation = self.read(begin - 8, "Q")[0] if limit - begin >= 0x1000 else begin
            assert allocation in self.allocations and allocation not in owned
            owned.add(allocation)
        else:
            assert end == limit == 0
        return range(begin, end, stride)

    def replay(self, unwind, tries, ips, *, split, gs, function):
        flags = (8 if unwind is not None else 0) | (16 if tries is not None else 0) | (2 if split else 0) | 5
        unwind, tries = unwind or (), tries or ()
        ip_rva = OTHER_IP if split else IP_MAP
        parts = ((FUNCTION, IP_MAP), (function, ip_rva)) if split else ()
        assert not split or function != FUNCTION
        header = Header(flags, 0x4009, 0x210000, ip=SEP_MAP if split else ip_rva, parts=parts, function=function)
        self.prepare(header)
        self.machine.mem_write(IMAGE + UNWIND, encode_unwind(unwind))
        self.machine.mem_write(IMAGE + ip_rva, compress(len(ips)) + b"".join(compress(d) + compress(s + 1) for d, s in ips))
        packed_tries = bytearray(compress(len(tries)))
        for index, (low, high, catch_high, catches) in enumerate(tries):
            rva = HANDLERS + index * 0x100 if catches is not None else 0
            packed_tries.extend(compress(low) + compress(high) + compress(catch_high) + struct.pack("<I", rva))
            if rva:
                raw = compress(len(catches)) + b"".join(map(encode_catch, catches))
                assert len(raw) <= 0x100
                self.machine.mem_write(IMAGE + rva, raw)
        self.machine.mem_write(IMAGE + TRY_MAP, bytes(packed_tries))
        assert self.run(VALIDATE, VALIDATED, OUT, CONTEXT, SOURCE, function) == 0

        self.cursor, self.allocations, self.released = HEAP, {}, 0
        self.put(LANG_DATA + 4, "3I", *GS_DATA)
        self.put(SP, "Q", RETURN)
        personality = 7 if gs else 3
        assert self.run(EXPAND, RETURN, 0, OUT, personality, IMAGE, instruction_limit=180_000) == 0
        assert self.machine.reg_read(x86.UC_X86_REG_RAX) == OUT
        obj, control = self.read(OUT, "2Q")
        assert control == HEAP and obj == control + 0x10
        assert self.read(control, "3QI") == (SHARED_TABLE, 0x100000001, OBJECT_TABLE, personality)
        assert self.read(control + 0x34, "B") == (int(gs),)
        if gs:
            assert self.read(control + 0x28, "3I") == GS_DATA
        assert self.read(control + 0x38, "B3x5I") == (
            flags, header.bbt, UNWIND if flags & 8 else 0, TRY_MAP if flags & 16 else 0, ip_rva, header.frame,
        )
        owned = {control}
        decoded_unwind = tuple(self.read(row, "4IQ") for row in self.vector(control + 0x50, 24, owned))
        decoded_ips = tuple(self.read(row, "IiQ") for row in self.vector(control + 0x80, 16, owned))
        decoded_tries = []
        for row in self.vector(control + 0x68, 40, owned):
            entries = self.vector(row + 0x10, 80, owned)
            catches = tuple(self.read(at, "B3x4I4x2q") for at in entries)
            for at in entries:
                assert self.read(at + 0x28, "5Q") == (0, 0, 0, 0, 0)
            decoded_tries.append((*self.read(row, "4I"), catches))
        assert owned == self.allocations.keys()
        return decoded_unwind, tuple(decoded_tries), decoded_ips


def expected(function, unwind, tries, ips):
    unwind = unwind or ()
    action = next((row[2] for row in reversed(unwind) if row[1]), 0)
    stack_slot = next((row[3] for row in reversed(unwind) if row[1] in (1, 2)), 0)
    expanded_unwind, expanded_tries = [], []
    for offset, kind, new_action, new_stack_slot in unwind:
        if kind:
            action = new_action
        if kind in (1, 2):
            stack_slot = new_stack_slot
        expanded_unwind.append((offset, kind, action, stack_slot, 0))
    for index, (low, high, catch_high, catches) in enumerate(tries or ()):
        decoded = []
        for catch in catches or ():
            targets = catch.continuations if catch.flags & 8 else tuple((function + dest) & U32 for dest in catch.continuations)
            decoded.append((catch.flags, catch.adjective, catch.type_rva, catch.stack_slot, catch.handler,
                            *(targets + (0,) * (2 - len(targets)))))
        expanded_tries.append((low, high, catch_high, HANDLERS + index * 0x100 if catches is not None else 0, tuple(decoded)))
    expanded_ips = tuple((delta, state, 0) for delta, state in ips)
    return tuple(expanded_unwind), tuple(expanded_tries), expanded_ips


def compare(image):
    probe, totals, witnesses, digest = FH4LiftProbe(image), Counter(), {}, hashlib.sha256()
    unwind_rows = ((1, 0, 0, 0), (5, 1, 0x810, 0x3900), (7, 2, 0x910, 0x20123456), (0x4001, 3, 0xA10, 0))
    catch_rows = (
        Catch(0x22, 0x850, type_rva=0x4800, continuations=(7, 32)),
        Catch(0x17, 0xA80, 0x4101, 0x4820, 0x10000010, (0x350,)),
        Catch(0x28, 0xA90, continuations=(-8, 0x300)), Catch(0, 0xAA0),
    )
    tries = ((0, 3, 9, catch_rows), (7, 10, 0x123, None), (11, 13, 0x476, ()))
    ips = ((0, -1), (7, 0), (0x4500, 2), (0, 3), (0xFFFE0000, 0x300000), (0x310001, -1))
    cases = ((None, None, ()), ((), (), ()), (unwind_rows, tries, ips),
             (unwind_rows * 50, tries, ((1, -1),) * 262),
             *((rows, tries[:1], ips[:3]) for rows in permutations(unwind_rows)))
    for (unwind, tries, ips), split, gs in product(cases, (False, True), (False, True)):
        function = 0x310 if split else FUNCTION
        actual = probe.replay(unwind, tries, ips, split=split, gs=gs, function=function)
        assert actual == expected(function, unwind, tries, ips), (unwind, tries, ips, actual)
        counts = dict(unwind=len(actual[0]), tries=len(actual[1]), catches=sum(len(row[-1]) for row in actual[1]), ip_states=len(actual[2]))
        totals.update(lifted=1, gs=gs, split=split, released_vectors=probe.released, **counts)
        digest.update(repr((split, gs, actual)).encode("ascii"))
        if max(counts.values()) <= 8:
            witnesses.setdefault(f"{split}_{gs}_{counts['unwind']}_{counts['tries']}", dict(result=actual, **counts))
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-header.json"],
                  fixtures=["native FH4 header validation followed by original allocation and record lifting",
                            "supplied raw unwind, try, catch, and IP streams with allocator and memory-copy services"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
