"""Verify typed catch data cloning and cache reuse in Intel's FH4 writer."""

import argparse
from collections import Counter
import hashlib
from itertools import accumulate, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_fh4_header import FUNCTION, IMAGE, OUT, SP
from .audit_intel_fh4_lift import Catch, RETURN
from .audit_intel_fh4_writer_binding import BIND, FUNCTION_TREE, HANDLER, OWNER, VTABLE, WORK, WRITER, FH4BindingProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


PREPARE, CACHE = 0x123D50, 0x22542A0
LENGTH, ZERO, COPY, CREATE_SYMBOL = 0x172D390, 0x203A30, 0x203AD0, 0x287AB0
RANGES = {
    "prepare_fh4_language_data": (PREPARE, 0x124231),
    "allocate_zeroed_type_data": (0x1244E0, 0x12458E),
    "form_type_data_record": (0x1245D0, 0x124693),
    "append_type_data_record": (0x11C580, 0x11C999),
    "release_temporary_type_vector": (0x11D680, 0x11D7AF),
    "find_or_insert_type_identity": (0x11D0F0, 0x11D427),
}
RESULT, CACHE_TREE, TYPE_SYMBOLS = (WORK + offset for offset in (0x8800, 0x9000, 0xA000))
PERSONALITY, RAW_UNWIND = 0x900, 0x4680
TYPES = (0x4800, 0x4900)
STATE = (0, 3, 7)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    address, = struct.unpack("<Q", read_rva(image, VTABLE + 24, 8))
    assert address - image.OPTIONAL_HEADER.ImageBase == PREPARE
    assert image.get_string_at_rva(rip_target(code[0x123FBF], 1)) == b"TYPEDATA"
    assert rip_target(code[0x123F78], 1) == rip_target(code[0x11D10A], 1) == CACHE
    for site, operands in (
        (0x123EC2, "byte ptr [r15], 2"), (0x123F48, hex(LENGTH)), (0x123F73, hex(COPY)),
        (0x124003, "0x1245d0"), (0x124011, "0x11c580"), (0x12405D, "qword ptr [r15 + 0x28], r12"),
        (0x12410F, "r12, qword ptr [rcx + 0x28]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FH4TypeProbe(FH4BindingProbe):
    def __init__(self, image):
        super().__init__(image)
        self.image = image
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(CACHE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((LENGTH, self.length), (ZERO, self.zero), (COPY, self.copy), (CREATE_SYMBOL, self.create_symbol)):
            page = address & -0x1000
            if not any(first <= page <= end for first, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def length(self, vm, _address, _size, _data):
        pointer = vm.reg_read(x86.UC_X86_REG_RCX)
        rva = pointer - IMAGE - 16
        assert rva in self.type_data
        raw = bytes(vm.mem_read(pointer, 0x100))
        length = raw.index(0)
        assert raw[:length] == self.type_data[rva][16:-1]
        self.length_reads.append(rva)
        vm.reg_write(x86.UC_X86_REG_RAX, length)

    def zero(self, vm, _address, _size, _data):
        dest, fill, size = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        assert fill == 0 and self.allocations[dest] == size
        vm.mem_write(dest, bytes(size))
        vm.reg_write(x86.UC_X86_REG_RAX, dest)

    def create_symbol(self, vm, _address, _size, _data):
        name, = self.read(vm.reg_read(x86.UC_X86_REG_RDX), "Q")
        assert self.image.get_string_at_rva(name) == b"TYPEDATA"
        symbol = TYPE_SYMBOLS + len(self.symbols) * 0x40
        self.symbols.append(symbol)
        vm.reg_write(x86.UC_X86_REG_RAX, symbol)

    def prepare_types(self, data, catches, *, gs, mode, covered, slots, unwind=None, ips=(), block_offsets=()):
        sources = tuple(catch.type_rva for catch in catches)
        targets = {target - (FUNCTION if catch.flags & 8 else 0) for catch in catches for target in catch.continuations}
        offsets = targets | set(block_offsets) | set(accumulate(delta for delta, _ in ips))
        self.replay(unwind, ((*STATE, catches),), ips, split=False, gs=gs, function=FUNCTION)
        obj, control = self.read(OUT, "2Q")
        self.seed_associations(offsets, FUNCTION, targets)
        self.put(SP, "Q", RETURN)
        assert not self.run(BIND, RETURN, WRITER, OWNER, OUT, 0)
        self.put(WRITER + 0x40, "B", mode)
        function_rvas = (PERSONALITY, HANDLER, *covered)
        put_address_tree(self, FUNCTION_TREE, ((IMAGE + rva, 0) for rva in function_rvas))
        header = bytes((9, slots * 2, slots, 0)) + bytes(2 * ((slots + 1) & -2))
        self.machine.mem_write(IMAGE + RAW_UNWIND, header + struct.pack("<I", PERSONALITY))
        self.put(obj + 0x10, "Q", IMAGE + RAW_UNWIND)
        put_address_tree(self, CACHE_TREE, ())
        self.put(CACHE, "2Q", CACHE_TREE, 0)
        for rva, raw in data.items():
            self.machine.mem_write(IMAGE + rva, raw)
        self.type_data, self.length_reads, self.symbols = data, [], []
        prior_allocations = set(self.allocations)
        self.put(SP, "Q", RETURN)
        assert not self.run(PREPARE, RETURN, WRITER, RESULT, OWNER, OUT)
        assert self.machine.reg_read(x86.UC_X86_REG_RAX) == RESULT and self.read(RESULT, "3Q") == (0, 0, 0)
        assert self.read(control + 8, "2I") == (1, 1)

        expected_reads = [rva for rva in sources if rva and not mode and rva not in covered]
        assert self.length_reads == expected_reads
        ordered = tuple(dict.fromkeys(expected_reads))
        expected_symbols = dict(zip(ordered, self.symbols, strict=True))
        cached, retained = {}, set()
        pending = [self.read(CACHE_TREE + 8, "Q")[0]]
        while pending:
            node = pending.pop()
            if node == CACHE_TREE:
                continue
            left, _, right, _, source, symbol = self.read(node, "3QH6x2Q")
            assert len(cached) < len(ordered) and source - IMAGE not in cached
            cached[source - IMAGE] = symbol
            retained.add(node)
            pending.extend((left, right))
        assert cached == expected_symbols and self.read(CACHE + 8, "Q") == (len(ordered),)

        record, = self.vector(obj + 0x58, 40, set())
        catch_records = self.vector(record + 0x10, 80, set())
        assert tuple(self.read(row + 0x28, "Q")[0] for row in catch_records) == tuple(expected_symbols.get(rva, 0) for rva in sources)
        records = []
        for row, rva in zip(self.vector(OWNER + 0x10, 48, retained), ordered, strict=True):
            kind, target, first, end, limit, symbol = self.read(row, "B7x5Q")
            assert (kind, target, symbol) == (2, 0, expected_symbols[rva])
            raw = data[rva]
            rounded = (len(raw) + 7) & -8
            assert end == limit == first + rounded and self.allocations[first] == rounded
            actual = bytes(self.machine.mem_read(first, rounded))
            assert actual == raw.ljust(rounded, b"\0")
            retained.add(first)
            records.append((rva, actual.hex()))
        assert self.allocations.keys() == prior_allocations | retained
        return tuple(records), len(expected_reads) - len(ordered)


def compare(image):
    probe, totals, witnesses, digest = FH4TypeProbe(image), Counter(), {}, hashlib.sha256()
    for lengths, gs, mode, covered, order, slots in product(
        ((0, 8), (12, 12), (16, 31)), (False, True), (False, True), ((), TYPES[:1], TYPES), (TYPES, TYPES[::-1]), (0, 3),
    ):
        data = {rva: struct.pack("<2Q", IMAGE + 0x1500, 0x1234) + b"x" * length + b"\0"
                for rva, length in zip(TYPES, lengths, strict=True)}
        sources = (*order, 0, *order[::-1])
        catches = tuple(Catch(0x22, HANDLER, type_rva=rva, continuations=(7, 32)) if rva else Catch(0, HANDLER) for rva in sources)
        records, reused = probe.prepare_types(data, catches, gs=gs, mode=mode, covered=covered, slots=slots)
        totals.update(cases=1, typed_catches=4, cloned_records=len(records), cache_hits=reused,
                      cloned_bytes=sum(len(record) // 2 for _, record in records))
        witness = dict(name_lengths=lengths, gs=gs, writer_mode=mode, covered=covered, order=order, unwind_slots=slots,
                       records=records, reused=reused)
        digest.update(repr(witness).encode("ascii"))
        witnesses.setdefault(f"{lengths}_{gs}_{mode}_{len(covered)}", witness)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-lift.json", "fh4-writer-binding.json"],
                  fixtures=["lifted typed and untyped catches and supplied exact handler-function entries",
                            "supplied source type descriptors and assembler symbol service, native ownership and caching"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
