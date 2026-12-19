"""Look up real PE records in Wine and unwind machine states observed during ordinary nested calls."""

import argparse
import base64
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple
import zlib

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as reg

from .check_prefetch_unwind import API_STACK, APP_STACK, BASES, MEMORY, PACKAGE, STOP, WINE_NTDLL, UnwindProbe


REGISTERS = (reg.UC_X86_REG_RBX, reg.UC_X86_REG_RBP, reg.UC_X86_REG_RSI, reg.UC_X86_REG_RDI,
             reg.UC_X86_REG_R12, reg.UC_X86_REG_R13, reg.UC_X86_REG_R14, reg.UC_X86_REG_R15)
INITIAL = tuple(0xCAFE123456789000 + i for i in range(len(REGISTERS)))
POINTERS, LOADER_ENTRY, RESULT_BASE = MEMORY + 0x8000, MEMORY + 0x4000, MEMORY + 0x5000
STACK_FLOOR = APP_STACK - 0x200
STACK_BYTES = 0x248
MASK = (1 << 64) - 1


class WineLookup(UnwindProbe):
    def __init__(self, dll):
        super().__init__(dll)
        wine = pefile.PE(str(dll))
        base = wine.OPTIONAL_HEADER.ImageBase
        exports = {s.name: s.address for s in wine.DIRECTORY_ENTRY_EXPORT.symbols}
        self.lookup = base + exports[b"RtlLookupFunctionEntry"]
        find = exports[b"LdrFindEntryForAddress"]
        load = wine.get_data(find, 7)
        assert load[:3] == bytes.fromhex("488b05")
        self.module_tree = base + find + 7 + struct.unpack_from("<i", load, 3)[0]
        tib = MEMORY + 0x6000
        self.vm.reg_write(reg.UC_X86_REG_GS_BASE, tib)
        self.put(tib, MASK)
        self.put(tib + 0x30, tib)

    def load_image(self, base, pe, mapped):
        self.vm.mem_write(base, mapped)
        # LdrFindEntryForAddress walks this one-module address tree. Wine reads the PE directory itself.
        self.vm.mem_write(LOADER_ENTRY, bytes(0x100))
        self.put(LOADER_ENTRY + 0x30, base)
        self.vm.mem_write(LOADER_ENTRY + 0x40, struct.pack("<I", pe.OPTIONAL_HEADER.SizeOfImage))
        self.put(self.module_tree, LOADER_ENTRY + 0xc8)

    def find_row(self, pc, base):
        self.put(API_STACK, STOP)
        self.put(RESULT_BASE, 0)
        for rn, val in ((reg.UC_X86_REG_RSP, API_STACK), (reg.UC_X86_REG_RCX, pc), (reg.UC_X86_REG_RDX, RESULT_BASE),
                        (reg.UC_X86_REG_R8, 0)):
            self.vm.reg_write(rn, val)
        self.vm.emu_start(self.lookup, STOP, count=2000)
        assert self.vm.reg_read(reg.UC_X86_REG_RIP) == STOP and self.word(RESULT_BASE) == base
        return self.vm.reg_read(reg.UC_X86_REG_RAX)


class Caller(NamedTuple):
    entry_rsp: int
    return_pc: int
    registers: tuple


class Execution:
    def __init__(self, wine, base, pe, mapped, totals):
        self.wine, self.base, self.totals = wine, base, totals
        self.app = app = Uc(UC_ARCH_X86, UC_MODE_64)
        app.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
        app.mem_write(base, mapped)
        app.mem_map(MEMORY, 0x20000)
        wine.load_image(base, pe, mapped)
        self.decoded, self.rows, self.seen, self.states = {}, {}, set(), set()
        self.digest = hashlib.sha256()
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        boundaries = set()
        entries = []
        for index, entry in enumerate(pe.DIRECTORY_ENTRY_EXCEPTION):
            row = entry.struct
            start, end = row.BeginAddress, row.EndAddress
            ptr = base + directory.VirtualAddress + 12 * index
            assert wine.vm.mem_read(ptr, 12) == struct.pack("<3I", start, end, row.UnwindData)
            entries.append((start, end, ptr))
            boundaries.update((start - 1, start, end - 1, end))
            body = tuple(cs.disasm(pe.get_data(start, end - start), base + start))
            assert sum(i.size for i in body) == end - start
            for ins in body:
                pc = ins.address
                assert pc not in self.decoded
                self.decoded[pc] = ins.mnemonic
                self.rows[pc] = ptr
        for offset in sorted(boundaries):
            found = wine.find_row(base + offset, base)
            assert found == next((ptr for lo, hi, ptr in entries if lo <= offset < hi), 0)
            totals["range_boundary_lookups"] += 1
            totals["range_boundary_misses"] += found == 0
        app.hook_add(UC_HOOK_CODE, self.step)

    def registers(self):
        return tuple(self.app.reg_read(r) for r in REGISTERS)

    def step(self, app, pc, size, data):
        mnemonic = self.decoded[pc]
        sp = app.reg_read(reg.UC_X86_REG_RSP)
        if self.returned:
            assert (sp, pc) == self.returned
            self.returned = None
        if self.pending:
            assert sp == self.pending.entry_rsp and bytes(app.mem_read(sp, 8)) == struct.pack("<Q", self.pending.return_pc)
            self.frames.append(self.pending)
            self.pending = None
        current = self.frames[-1]
        if pc not in self.seen:
            assert self.wine.find_row(pc, self.base) == self.rows[pc]
            self.seen.add(pc)
        registers = self.registers()
        assert STACK_FLOOR <= sp <= current.entry_rsp <= APP_STACK
        active_stack = bytes(app.mem_read(sp, current.entry_rsp + 8 - sp))
        key = pc, sp, registers, current, active_stack
        if key not in self.states:
            self.wine.vm.mem_write(STACK_FLOOR, bytes(app.mem_read(STACK_FLOOR, STACK_BYTES)))
            actual = self.wine.unwind_context(self.base, self.rows[pc], pc, sp, registers)
            want = (current.entry_rsp + 8, current.return_pc, current.registers)
            assert actual == want, (hex(pc - self.base), mnemonic, actual, want)
            self.states.add(key)
            self.totals["unwound_states"] += 1
            self.totals["inside_allocated_frame"] += sp < current.entry_rsp
            self.totals["restored_changed_rbx"] += registers[0] != current.registers[0]
            self.totals["nested_states"] += len(self.frames) > 1
            self.totals["third_frame_states"] += len(self.frames) == 3
            self.totals["epilogue_pop_states"] += mnemonic == "pop"
            self.digest.update(struct.pack("<12Q", pc, sp, *actual[:2], *actual[2]))
        if mnemonic == "call":
            assert sp % 16 == 0 and current.entry_rsp - sp >= 32
            self.pending = Caller(sp - 8, pc + size, registers)
        elif mnemonic == "ret":
            assert (sp, registers) == (current.entry_rsp, current.registers)
            self.returned = (sp + 8, current.return_pc)
            self.frames.pop()

    def run(self, entry, pointers, seed):
        app = self.app
        pattern = bytes((19 * i + 7) & 0xff for i in range(STACK_BYTES))
        app.mem_write(STACK_FLOOR, pattern)
        app.mem_write(APP_STACK, struct.pack("<Q", STOP))
        app.mem_write(POINTERS, struct.pack("<4Q", *pointers))
        for rn, value in zip(REGISTERS, INITIAL, strict=True):
            app.reg_write(rn, value)
        app.reg_write(reg.UC_X86_REG_RSP, APP_STACK)
        app.reg_write(reg.UC_X86_REG_RCX, POINTERS)
        app.reg_write(reg.UC_X86_REG_RAX, seed)
        self.frames = [Caller(APP_STACK, STOP, INITIAL)]
        self.returned, self.pending = None, None
        app.emu_start(self.base + entry, STOP, count=1024)
        assert app.reg_read(reg.UC_X86_REG_RIP) == STOP and app.reg_read(reg.UC_X86_REG_RSP) == APP_STACK + 8
        assert self.returned == (APP_STACK + 8, STOP) and not self.frames and self.pending is None
        self.totals["ordinary_executions"] += 1
        return app.reg_read(reg.UC_X86_REG_RAX)


def compare(dll, receipt):
    wine = WineLookup(dll)
    totals, examples = Counter(), []
    verified = set()
    states_digest = hashlib.sha256()
    for case in json.loads(receipt.read_bytes())["images"]:
        raw = zlib.decompress(base64.b64decode(case["pe_zlib_base64"], validate=True))
        assert hashlib.sha256(raw).hexdigest() == case["file_sha256"]
        if case["file_sha256"] in verified:
            continue
        verified.add(case["file_sha256"])
        pe = pefile.PE(data=raw)
        mapped = pe.get_memory_mapped_image()
        root = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        entries = dict(case["translated_entries"])
        assert entries[root] == case["caller_rva"]
        original = [e.struct.BeginAddress for e in pe.DIRECTORY_ENTRY_EXCEPTION if e.struct.BeginAddress < min(entries.values())]
        before = totals.copy()
        for base in BASES:
            app = Execution(wine, base, pe, mapped, totals)
            targets = [base + target for target in original[1:]]
            for choices in product(targets[:4], repeat=3):
                pointers = (*choices, targets[4])
                for seed in (0, MASK):
                    assert app.run(root, pointers, seed) == app.run(entries[root], pointers, seed)
            for entry in original[1:]:
                for seed in (0, MASK):
                    result = app.run(entry, targets[:4], seed)
                    if entry in entries:
                        assert app.run(entries[entry], targets[:4], seed) == result
            assert app.seen == set(app.decoded), sorted(set(app.decoded) - app.seen)
            totals.update(instruction_positions=len(app.seen), pe_loads=1)
            states_digest.update(app.digest.digest())
        counts = totals - before
        assert counts["third_frame_states"] and bool(counts["restored_changed_rbx"]) == case["saved_rbx"]
        examples.append(dict(pe_sha256=case["file_sha256"], caller_rva=case["caller_rva"], saved_rbx=case["saved_rbx"],
                             counts=dict(counts)))
    return dict(wine_version="10.0~repack-6 (Debian amd64)", ntdll_sha256=WINE_NTDLL, package_url=PACKAGE,
                intel_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), load_bases=BASES,
                totals=dict(totals), recovered_states_sha256=states_digest.hexdigest(), cases=examples,
                scope=["Wine's original loader address lookup, PE directory reader, runtime function search and virtual unwinder",
                       "a single loaded-module entry provided in the emulated Wine loader",
                       "caller RSP, RIP and eight nonvolatile integer registers checked against real x64 CALL and RET instructions"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ntdll", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(compare(args.ntdll, args.receipt), indent=2) + "\n")
