"""Compare recorded PE prologues with Wine's exported AMD64 RtlVirtualUnwind."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x86


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/prefetch-prologue-image.json"
WINE_NTDLL = "5e3846b0c3cdcb4009a5837719cbc02f2635892ed788bc2e592e344cced6b0c2"
PACKAGE = "https://deb.debian.org/debian/pool/main/w/wine/libwine_10.0~repack-6_amd64.deb"
BASES = (0x140000000, 0x7FF700000000)
MEMORY, CONTEXT, API_STACK, APP_STACK, STOP = (0x30000000 + d for d in (0, 0x1000, 0xD008, 0x15008, 0x18000))
FRAME, HANDLER = MEMORY + 0x2810, MEMORY + 0x2800
PRESERVED = (0x90, 0xA0, 0xA8, 0xB0, 0xD8, 0xE0, 0xE8, 0xF0)  # RBX, RBP, RSI, RDI, R12 through R15.


class UnwindProbe:
    def __init__(self, dll):
        data = dll.read_bytes()
        if hashlib.sha256(data).hexdigest() != WINE_NTDLL:
            raise ValueError("Unexpected Wine ntdll.dll SHA-256")
        pe = pefile.PE(data=data)
        base = pe.OPTIONAL_HEADER.ImageBase
        self.api = base + next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name == b"RtlVirtualUnwind")
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        vm = self.vm
        vm.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
        for s in pe.sections:
            if s.SizeOfRawData:
                vm.mem_write(base + s.VirtualAddress, s.get_data())
        # Set the Wine "unwind" diagnostic channel to disabled, as with WINEDEBUG=-all.
        assert bytes(vm.mem_read(base + 0x71D00, 8)) == b"\xffunwind\x00"
        vm.mem_write(base + 0x71D00, b"\x00")
        for image_base in BASES:
            vm.mem_map(image_base, 0x200000)
        vm.mem_map(MEMORY, 0x20000)
        vm.mem_map(0x1FFF000, 0x5000)
        sentinel_words = [MEMORY + 0x19200 + i * 8 for i in range(64)]
        vm.mem_write(APP_STACK - 0x100, struct.pack("<64Q", *sentinel_words))
        self.put(APP_STACK, STOP)

    def put(self, address, value):
        self.vm.mem_write(address, struct.pack("<Q", value))

    def word(self, address):
        return struct.unpack("<Q", self.vm.mem_read(address, 8))[0]

    def load(self, base, row, code, header):
        begin, end, unwind = row
        assert end - begin == len(code) and len(header) == 8
        self.vm.mem_write(base + begin, code)
        self.vm.mem_write(base + unwind, header)
        table = base + 0x1FF000
        self.vm.mem_write(table, struct.pack("<3I", *row))
        return table

    def ordinary_execution(self, begin, code, cs, result):
        vm = self.vm
        depths = {}
        def record(vm, pc, _size, _data):
            depths[pc - begin] = APP_STACK - vm.reg_read(x86.UC_X86_REG_RSP)
        hook = vm.hook_add(UC_HOOK_CODE, record, begin=begin, end=begin + len(code) - 1)
        try:
            for reg, value in ((x86.UC_X86_REG_RSP, APP_STACK), (x86.UC_X86_REG_RAX, 0x1800), (x86.UC_X86_REG_RCX, 0x1000000)):
                vm.reg_write(reg, value)
            vm.ctl_flush_tb()
            vm.emu_start(begin, STOP, count=64)
            assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == APP_STACK + 8
            assert vm.reg_read(x86.UC_X86_REG_RAX) == result
        finally:
            vm.hook_del(hook)
        ins = list(cs.disasm(code, 0))
        assert sum(i.size for i in ins) == len(code) and set(depths) == {i.address for i in ins}
        return [(i.address, i.mnemonic, depths[i.address]) for i in ins]

    def virtual_unwind(self, base, table, pc, depth):
        registers = tuple(0xC001CAFE00000000 + off for off in PRESERVED)
        rsp, rip, restored = self.unwind_context(base, table, pc, APP_STACK - depth, registers)
        assert restored == registers
        return rsp, rip

    def unwind_context(self, base, table, pc, rsp, saved_registers):
        state, personality, _ = self.unwind_with_handler(base, table, pc, rsp, saved_registers, 0)
        assert personality == 0
        return state

    def unwind_with_handler(self, base, table, pc, rsp, saved_registers, handler_type):
        vm = self.vm
        vm.mem_write(API_STACK, struct.pack("<Q32x4Q", STOP, CONTEXT, HANDLER, FRAME, 0))
        vm.mem_write(CONTEXT, bytes(0x500))
        self.put(HANDLER, 0)
        self.put(CONTEXT + 0x98, rsp)
        self.put(CONTEXT + 0xF8, pc)
        for offset, value in zip(PRESERVED, saved_registers, strict=True):
            self.put(CONTEXT + offset, value)
        for reg, value in ((x86.UC_X86_REG_RSP, API_STACK), (x86.UC_X86_REG_RCX, handler_type), (x86.UC_X86_REG_RDX, base),
                           (x86.UC_X86_REG_R8, pc), (x86.UC_X86_REG_R9, table)):
            vm.reg_write(reg, value)
        vm.emu_start(self.api, STOP, count=10000)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP
        state = self.word(CONTEXT + 0x98), self.word(CONTEXT + 0xF8), tuple(self.word(CONTEXT + off) for off in PRESERVED)
        return state, vm.reg_read(x86.UC_X86_REG_RAX), self.word(HANDLER)


def compare(dll, receipt):
    probe = UnwindProbe(dll)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals = Counter()
    mismatches = []
    for case in json.loads(receipt.read_bytes())["cases"]:
        allocation = case["allocation"]
        for i, fn in enumerate(case["functions"]):
            for base in BASES:
                for variant in ("source", "emitted", "remapped"):
                    version = "source" if variant == "source" else "emitted"
                    row, code = fn[version + "_row"], bytes.fromhex(fn[version + "_text"])
                    header = bytes.fromhex(fn["remapped_header"] if variant == "remapped" else case["source_header"])
                    assert header[0] == header[2] == 1 and header[5] & 15 == 2
                    assert 8 * ((header[5] >> 4) + 1) == allocation
                    table = probe.load(base, row, code, header)
                    trace = probe.ordinary_execution(base + row[0], code, cs, (17, 29)[i])
                    totals["ordinary_executions"] += 1
                    for offset, op, depth in trace:
                        # For this single ALLOC_SMALL frame, Win64 applies completed prologue operations.
                        # Outside the prologue the ADD/RET epilogue determines whether the stack is already restored.
                        applied = offset >= header[4] if offset < header[1] else op != "ret"
                        slot = APP_STACK - depth + (allocation if applied else 0)
                        predicted = (slot + 8, probe.word(slot))
                        actual = probe.virtual_unwind(base, table, base + row[0] + offset, depth)
                        assert actual == predicted
                        matches_frame = actual == (APP_STACK + 8, STOP)
                        totals[variant + "_boundaries"] += 1
                        if not matches_frame:
                            assert variant == "emitted"
                            totals["copied_record_mismatches"] += 1
                            if base == BASES[0]:
                                mismatches.append(dict(shape=case["shape"], policy=case["policy"], allocation=allocation,
                                                       function=i, offset=offset, mnemonic=op, stack_error=actual[0] - APP_STACK - 8))
                        else:
                            totals[variant + "_correct"] += 1
    assert totals["emitted_correct"] + totals["copied_record_mismatches"] == totals["emitted_boundaries"]
    assert totals["remapped_correct"] == totals["remapped_boundaries"] and totals["source_correct"] == totals["source_boundaries"]
    return dict(wine_version="10.0~repack-6 (Debian amd64)", ntdll_sha256=WINE_NTDLL, package_url=PACKAGE,
                package_sha256="702c99d2fbaef2a4966667e0cdabd477ed1754c1b3b5d4476606eaf5fd6e1444",
                input_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), totals=dict(totals), load_bases=BASES,
                copied_record_mismatches_at_first_base=mismatches,
                fixtures=["Wine's unmodified RtlVirtualUnwind code in x64 emulation with its unwind diagnostic channel disabled",
                          "PE function and unwind bytes, suspended stack pointers from ordinary execution at each instruction",
                          "separate remapped records for the same emitted instruction stream"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ntdll", type=Path)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(compare(args.ntdll, args.receipt), indent=2) + "\n")
