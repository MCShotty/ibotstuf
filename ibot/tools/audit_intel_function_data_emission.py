"""Replay Intel's function-data sizing, byte output, and symbolic fixup rows."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
    UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_R8,
)

from .audit_intel_function_data import (
    CONTROLLER, DATA_BLOCKS, FUNCTION, LABELS, META_HEAD, METADATA, TARGETS, FunctionData, FunctionDataProbe,
)
from .audit_intel_icp_call_candidates import TLS
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME, SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target


PREPARE, PREPARED = 0x1542F4, 0x15557D
APPEND, APPENDED = 0x157038, 0x156B80
RESOLVE, RESOLVED = 0x157A9E, 0x158DCB
FIXUP_VTABLE, FIXUP_DESTROY = 0x1EC4448, 0xAA9A0
RELOCATION_FLAG, INIT_EPOCH, TLS_SLOT_INDEX = 0x22542E0, 0x2254340, 0x22191F0
INIT_RELOCATION_STATE = 0x17EB10
CPU_LEVEL = 0x215BE80
RANGES = {
    "prepare_data_and_label_offsets": (PREPARE, PREPARED),
    "append_data_and_set_fixup_locations": (0x157030, 0x1571FA),
    "load_pending_symbolic_fixup": (0x157A28, 0x157B1D),
    "resolve_normal_item_and_eh_trampoline": (0x157E40, 0x15840C),
    "test_first_symbol_map_key": (0x15867F, 0x158697),
    "test_second_symbol_map_and_append_fixup": (0x15887F, 0x1588C5),
    "append_pending_item": (0x7D2D0, 0x7D46D),
    "validate_block_owner": (0x2C5C40, 0x2C5C5B),
    "append_output_bytes": (0xD9C30, 0xDA140),
    "offset_from_base": (0x11F020, 0x11F0D6),
    "build_fixup_row": (0xDACC0, 0xDAD3E),
    "append_fixup_row": (0xD4630, 0xD4DAA),
    "destroy_fixup_row": (FIXUP_DESTROY, 0xAA9DB),
    "initialize_relocation_state": (INIT_RELOCATION_STATE, 0x17EB72),
}
SHIMS = {"zero": 0x203A30, "begin_diagnostic": 0x94010, "end_diagnostic": 0x5A290}
SCRATCH = 0x4F00000
WRITER, BY_INSTRUCTION, EXTRA_LABELS, FIRST_SYMBOL_MAP, SECOND_SYMBOL_MAP, TLS_ARRAY, TLS_EPOCH = (
    SCRATCH + offset for offset in (0, 0x200, 0x300, 0x400, 0x600, 0x800, 0x900)
)
LAYOUT_BASE = SCRATCH + 0x3000
IMAGE_BASE = LAYOUT_BASE - 0x2000
TRAMPOLINE_BASE = IMAGE_BASE - 0x230
POINTER_FIXUP, TRAMPOLINE_FIXUP = 0x527, 0x525
FIXUP_SIZE = 40


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x154374, "mov", "qword ptr [rax + 0x2f0], rcx"),
        (0x15437B, "mov", "dword ptr [rax + 0x2f8], 0x525"),
        (0x15459D, "je", "0x154600"), (0x1545A4, "je", "0x154805"), (0x1545AF, "jne", "0x1548c4"),
        (0x154B3A, "mov", "qword ptr [rcx], rax"), (0x1554DD, "mov", "qword ptr [rax + 0x18], rdx"),
        (0x1570A9, "call", "0xd9c30"), (0x1571ED, "mov", "qword ptr [rax + 8], rcx"),
        (0x157E51, "je", "0x158040"), (0x15801D, "mov", "qword ptr [rax], rcx"),
        (0x1581F1, "mov", "qword ptr [rcx + rdx], rax"), (0x158222, "jne", "0x157a6f"),
        (0x157A6A, "call", "0xdacc0"), (0xDAD1F, "call", "0xd4630"), (0xDAD32, "call", "0xd4630"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    assert instructions[0x15436A].operands[1].imm >> 32 == POINTER_FIXUP
    assert rip_target(instructions[0x15821B], 0) == RELOCATION_FLAG
    assert rip_target(instructions[0x17EB23], 0) == RELOCATION_FLAG
    assert instructions[0x17EB23].operands[1].imm == 0
    assert image.get_string_at_rva(rip_target(instructions[0x158294], 1)) == (
        b'false && "Unknown type of relocation!"'
    )
    assert rip_target(instructions[0x1581F5], 1) == INIT_EPOCH
    assert rip_target(instructions[0x1581FB], 1) == TLS_SLOT_INDEX
    assert rip_target(instructions[0xD465D], 1) == FIXUP_VTABLE
    vtable_entry, = struct.unpack("<Q", read_rva(image, FIXUP_VTABLE, 8))
    assert vtable_entry - image.OPTIONAL_HEADER.ImageBase == FIXUP_DESTROY
    return dict(ranges=ranges, runtime_shims=SHIMS,
                synthetic_inputs=["function data and original writer state", "laid-out target symbol addresses",
                                  "symbol membership maps and relocation flag", "ready TLS and allocation state"])


class FunctionDataEmissionProbe(FunctionDataProbe):
    code_ranges = {**FunctionDataProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(SCRATCH, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        for address in (FIXUP_VTABLE, RELOCATION_FLAG, TLS_SLOT_INDEX):
            self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for name, address in SHIMS.items():
            if not any(start <= address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=address, end=address)
        self.put(FIXUP_VTABLE, "Q", FIXUP_DESTROY)
        self.machine.mem_write(CPU_LEVEL, read_rva(image, CPU_LEVEL, 4))
        self.put(TLS + 0x58, "Q", TLS_ARRAY)
        self.put(TLS_ARRAY, "Q", TLS_EPOCH)
        self.put(CONTROLLER + 0x90, "Q", TRAMPOLINE_BASE)
        self.put(CONTROLLER + 0x20, "Q", WRITER)
        self.put(RELOCATION_FLAG, "B", 0xFF)
        self.invoke(INIT_RELOCATION_STATE)
        assert self.get(RELOCATION_FLAG, "B") == (0,)

    def zero(self, uc, address, size, data):
        dest, fill, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert fill == 0 and count <= 32
        uc.mem_write(dest, bytes(count))
        uc.reg_write(UC_X86_REG_RAX, dest)

    def begin_diagnostic(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FRAME + 0x2A0
        self.diagnostics.append(self.get(uc.reg_read(UC_X86_REG_RSP), "Q")[0])
        self.put(FRAME + 0x2C9, "B", 0)

    def end_diagnostic(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FRAME + 0x2A0

    def run_span(self, entry, exit_address, registers=(), *, instruction_limit=400_000):
        self.machine.reg_write(UC_X86_REG_RSP, SP)
        self.machine.reg_write(UC_X86_REG_RBP, FRAME)
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(entry, exit_address, count=instruction_limit)
        assert self.machine.reg_read(UC_X86_REG_RIP) == exit_address, hex(entry)

    def data_rows(self, vector):
        begin, end, limit = self.get(vector, "3Q")
        assert begin <= end <= limit and (end - begin) % FIXUP_SIZE == 0
        rows = []
        for row in range(begin, end, FIXUP_SIZE):
            table, *fields = self.get(row, "Q6IQ")
            assert table == FIXUP_VTABLE
            rows.append(tuple(fields))
        return rows

    def emit(self, records, *, flag, first_map, prefix, initial_capacity, asm_flag):
        self.put(FRAME + 0x3B8, "Q", FUNCTION - 0x28)
        self.lower(records, capacity=0, first_block=0, asm_flag=asm_flag)
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.machine.mem_write(LAYOUT_BASE, b"\xa5" * 0x400)
        self.put(FUNCTION + 0x2B, "B", 1)
        self.put(CONTROLLER + 0x2B0, "2Q", LAYOUT_BASE, IMAGE_BASE)
        self.put(CONTROLLER + 0x300, "3Q", 0, 0, 0)
        self.put(CONTROLLER + 0x328, "3Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP)
        self.put(CONTROLLER + 0x248, "2Q", EXTRA_LABELS, 0)
        self.put(CONTROLLER + 0x358, "2Q", BY_INSTRUCTION, 0)
        put_address_tree(self, BY_INSTRUCTION, ())
        put_address_tree(self, EXTRA_LABELS, ())
        symbols = {record.target for record in records if record.target}
        put_address_tree(self, FIRST_SYMBOL_MAP, ((symbol, 0) for symbol in symbols if first_map))
        put_address_tree(self, SECOND_SYMBOL_MAP, ((symbol, 0) for symbol in symbols if not first_map))
        for symbol in symbols:
            self.put(symbol + 0x18, "Q", IMAGE_BASE + (symbol - TARGETS) * 2 + 0x891)
        begin, end, _ = self.get(DATA_BLOCKS, "3Q")
        self.put(CONTROLLER + 0x228, "2Q", begin, end)
        self.put(FRAME + 0x290, "2Q", end, METADATA)
        self.run_span(PREPARE, PREPARED, ((UC_X86_REG_RDI, begin), (UC_X86_REG_R13, FRAME + 0x2A0)))
        metadata = self.read_tree(META_HEAD)
        staged = self.read_tree(BY_INSTRUCTION)
        stage_bytes, sizes, labels, pending, offset = [], [], {}, [], 0
        for block in self.pointers(DATA_BLOCKS):
            start, stop = self.get(block, "2Q")
            size, = self.get(metadata[block] + 0x10, "Q")
            assert size == (stop - start) // 4
            sizes.append(size)
            label, = self.get(block + 0x70, "Q")
            labels[label] = self.get(label + 0x18, "Q")[0]
            for instruction in range(start, stop, 32):
                descriptor = staged[instruction]
                fixup, count, capacity, data, length = self.get(descriptor, "QII2Q")
                assert count <= capacity and length == 8
                stage_bytes.append(bytes(self.machine.mem_read(data, length)))
                if count:
                    _, _, kind = self.get(fixup, "2QI")
                    pending.append((instruction, data, kind, offset))
                offset += length
        assert self.pointers(CONTROLLER + 0x300) == tuple(item[0] for item in pending)

        storage = self.reserve(initial_capacity + prefix) if initial_capacity + prefix else 0
        self.put(WRITER + 0x20, "3Q", storage, storage + prefix, storage + prefix + initial_capacity)
        if prefix:
            self.machine.mem_write(storage, b"\x90" * prefix)
        size = prefix
        for block, block_size in zip(self.pointers(DATA_BLOCKS), sizes):
            self.put(FRAME + 0x230, "Q", block)
            self.run_span(APPEND, APPENDED, ((UC_X86_REG_R13, size), (UC_X86_REG_R15, 0)))
            size += block_size
            assert self.machine.reg_read(UC_X86_REG_R13) == size
        storage, end, _ = self.get(WRITER + 0x20, "3Q")
        assert end - storage == size
        appended = bytes(self.machine.mem_read(storage, size)) if size else b""
        assert appended == b"\x90" * prefix + b"".join(stage_bytes)
        for instruction, _, _, offset in pending:
            fixup, = self.get(staged[instruction], "Q")
            assert self.get(fixup + 8, "Q") == (LAYOUT_BASE + prefix + offset,)

        self.put(RELOCATION_FLAG, "B", flag)
        self.diagnostics = []
        queue, = self.get(CONTROLLER + 0x300, "Q")
        if pending:
            self.run_span(RESOLVE, RESOLVED, ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0),
                                             (UC_X86_REG_RBX, FRAME + 0x2A0), (UC_X86_REG_R12, 0)))
        pointer_words = [self.get(data, "Q")[0] for _, data, kind, _ in pending if kind == POINTER_FIXUP]
        trampoline_words = [self.get(LAYOUT_BASE + prefix + offset, "Q")[0]
                            for _, _, kind, offset in pending if kind == TRAMPOLINE_FIXUP]
        if size:
            assert bytes(self.machine.mem_read(storage, size)) == appended
        return (appended, sizes, labels, pending, pointer_words, trampoline_words,
                self.data_rows(WRITER + 0xF0), self.data_rows(WRITER + 0xD8), self.diagnostics)


def compare(image):
    probe = FunctionDataEmissionProbe(image)
    a, b, c, d = (TARGETS + 0x100 * i for i in range(4))
    u, v, w, x = (LABELS + 0x40 * i for i in range(4))
    cases = (
        (FunctionData(2, 0, u),),
        (FunctionData(2, 0, u, (0, 1, 0x0123456789ABCDEF, (1 << 64) - 1)),),
        (FunctionData(1, a, u),),
        (FunctionData(3, b, v),),
        (FunctionData(2, 0, v, (0x8000000000000000, 9)), FunctionData(1, b, w),
         FunctionData(3, b, x), FunctionData(1, c, u), FunctionData(3, d, v), FunctionData(1, a, w)),
    )
    counts = dict(cases=0, byte_words=0, pointer_writes=0, trampoline_writes=0,
                  normal_item_rows=0, trampoline_rows=0, relocation_diagnostics=0)
    for records, flag, first_map, prefix, capacity, asm_flag in product(
        cases, (0, 1), (False, True), (0, 5), (0, 0x100), (0, 1),
    ):
        emitted, sizes, labels, pending, words, trampolines, normal_rows, trampoline_rows, diagnostics = probe.emit(
            records, flag=flag, first_map=first_map, prefix=prefix, initial_capacity=capacity, asm_flag=asm_flag,
        )
        expected_sizes, expected_labels, expected_pending = [], {}, []
        expected_words, expected_trampolines, expected_normal, expected_trampoline = [], [], [], []
        expected_bytes = bytearray(b"\x90" * prefix)
        offset = 0
        for record in records:
            size = 8 * (len(record.payload) if record.kind == 2 else 1)
            expected_sizes.append(size)
            expected_labels[record.label] = LAYOUT_BASE + offset
            if record.kind == 2:
                for value in record.payload:
                    expected_bytes.extend(value.to_bytes(8, "little"))
            else:
                expected_bytes.extend(bytes(8))
                target = IMAGE_BASE + (record.target - TARGETS) * 2 + 0x891
                site_offset = LAYOUT_BASE - IMAGE_BASE + prefix + offset
                if record.kind == 1:
                    expected_pending.append((POINTER_FIXUP, offset))
                    expected_words.append(target)
                    if not flag:
                        expected_normal.append((0, 1, 1, target - IMAGE_BASE, site_offset, site_offset, 0))
                else:
                    expected_pending.append((TRAMPOLINE_FIXUP, offset))
                    expected_trampolines.append(target)
                    expected_trampoline.append((0, 0, 1, target - TRAMPOLINE_BASE, site_offset, site_offset, 0))
            offset += size
        assert emitted == expected_bytes and sizes == expected_sizes and labels == expected_labels
        assert [(kind, offset) for _, _, kind, offset in pending] == expected_pending
        assert words == expected_words and trampolines == expected_trampolines
        assert normal_rows == expected_normal and trampoline_rows == expected_trampoline
        assert diagnostics == [0x15823B] * len(expected_normal)
        counts["cases"] += 1
        counts["byte_words"] += (len(emitted) - prefix) // 8
        counts["pointer_writes"] += len(words)
        counts["trampoline_writes"] += len(trampolines)
        counts["normal_item_rows"] += len(normal_rows)
        counts["trampoline_rows"] += len(trampoline_rows)
        counts["relocation_diagnostics"] += len(diagnostics)
    return counts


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
