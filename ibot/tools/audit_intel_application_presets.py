"""Verify Intel's compiled application preset records and their name comparison."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RAX, X86_REG_RBP, X86_REG_RDX, X86_REG_RIP
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import RETURN, map_ranges


INITIALIZE, TABLE_READY = 0x1FC530, 0x1FCF92
NAME_HASH, NAME_EQUAL, STRING_FROM_C, STRING_COPY = 0x8E990, 0x5BFD0, 0x35FB0, 0x360F0
ALLOCATE, RELEASE, STRLEN, LOWERCASE, MEMCMP = 0x3BA2AC, 0x3BA304, 0x172D390, 0x170F4C0, 0x172C660
COPY = (0x203AD0, 0x172C760)
READY, SELECTED, OPTIONS_POINTER = 0x2254658, 0x2254660, 0x2254668
FRAME_START, RECORD_SIZE = -0x50, 0x28
STACK, HEAP = 0x5200000, 0x5300000
RANGES = {
    "initialize_application_preset_records": (INITIALIZE, TABLE_READY),
    "hash_case_folded_name": (NAME_HASH, 0x8EC03),
    "compare_case_folded_names": (NAME_EQUAL, 0x5C2FC),
    "construct_application_name": (STRING_FROM_C, 0x3608B),
    "copy_application_name": (STRING_COPY, 0x361B9),
    "publish_selected_application_callback": (0x1FD7BF, 0x1FD899),
    "publish_settings_and_invoke_callback": (0x1FED16, 0x1FED92),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x1FC55E], 0) == READY
    assert rip_target(instructions[0x1FC565], 0) == SELECTED
    assert rip_target(instructions[0x1FD87B], 0) == READY
    assert rip_target(instructions[0x1FD886], 0) == SELECTED
    assert rip_target(instructions[0x1FED4A], 0) == OPTIONS_POINTER
    assert rip_target(instructions[0x1FED81], 1) == READY
    assert instructions[0x1FED88].op_str == "rax"
    assert instructions[0x1FD7BF].op_str == hex(NAME_HASH)
    assert instructions[0x1FD807].op_str == hex(NAME_EQUAL)
    rows = []
    ordered = [inst for address, inst in sorted(instructions.items()) if INITIALIZE <= address < TABLE_READY]
    for index, load in enumerate(ordered):
        if (load.mnemonic != "lea" or load.operands[0].reg != X86_REG_RDX
                or load.operands[1].mem.base != X86_REG_RIP):
            continue
        assert ordered[index + 1].op_str == hex(STRING_FROM_C)
        text = rip_target(load, 1)
        name = image.get_string_at_rva(text).decode("ascii")
        begin, after = ordered[index + 2:index + 4]
        callback = rip_target(begin, 1) if begin.mnemonic == "lea" else 0
        assert (callback and after.operands[1].reg == X86_REG_RAX) or (
            not callback and begin.mnemonic == "nop" and after.operands[1].type == X86_OP_IMM
            and after.operands[1].imm == 0
        )
        owner = after.operands[0]
        displacement = FRAME_START + len(rows) * RECORD_SIZE
        assert after.mnemonic == "mov" and owner.type == X86_OP_MEM
        assert owner.mem.base == X86_REG_RBP and owner.mem.disp == displacement + 32
        rows.append(dict(name=name, text_rva=text, callback_rva=callback, record_offset=displacement))
    assert len(rows) == 57 and len({row["name"].lower() for row in rows}) == len(rows)
    return ranges, rows


def folded_hash(name):
    state = 0xCBF29CE484222325
    for byte in name.lower().encode("ascii"):
        state = ((state ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return state


class ApplicationPresetProbe:
    def __init__(self, image, rows):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        self.stack_pointer = STACK + 0x4008
        self.heap, self.allocations = HEAP, {}
        services = {ALLOCATE: self.allocate, RELEASE: self.release, STRLEN: self.strlen, LOWERCASE: self.lowercase,
                    MEMCMP: self.compare_bytes, **dict.fromkeys(COPY, self.copy_bytes)}
        native = tuple(span for name, span in RANGES.items() if not name.startswith("publish_"))
        map_ranges(self.machine, image, (*native, *((addr, addr + 1) for addr in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((row["text_rva"], row["text_rva"] + len(row["name"]) + 1) for row in rows),
                   UC_PROT_READ, reuse_pages=True)
        for address, space in ((STACK, 0x8000), (HEAP, 0x20000), (READY & -0x1000, 0x1000)):
            self.machine.mem_map(address, space, UC_PROT_READ | UC_PROT_WRITE)
        for addr, callback in services.items():
            self.machine.mem_write(addr, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=addr, end=addr)

    def put(self, address, layout, *values):
        self.machine.mem_write(address, struct.pack(f"<{layout}", *values))

    def get(self, address, layout):
        return struct.unpack(f"<{layout}", self.machine.mem_read(address, struct.calcsize(f"<{layout}")))

    def reserve(self, length):
        pointer = self.heap
        self.heap = (self.heap + length + 15) & -16
        assert 0 < length <= 0x1000 and self.heap < HEAP + 0x20000
        self.allocations[pointer] = length
        self.machine.mem_write(pointer, bytes(length))
        return pointer

    def allocate(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.reserve(uc.reg_read(UC_X86_REG_RCX)))

    def release(self, uc, address, size, data):
        pointer, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        assert self.allocations.pop(pointer) == length

    def strlen(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, uc.mem_read(pointer, 64).index(0))

    def lowercase(self, uc, address, size, data):
        value = uc.reg_read(UC_X86_REG_RCX) & 0xFFFFFFFF
        assert 0 <= value < 128
        uc.reg_write(UC_X86_REG_RAX, bytes((value,)).lower()[0])

    def copy_bytes(self, uc, address, size, data):
        dest, src, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert count < 0x1000
        if count:
            uc.mem_write(dest, bytes(uc.mem_read(src, count)))
        uc.reg_write(UC_X86_REG_RAX, dest)

    def compare_bytes(self, uc, address, size, data):
        first, second, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert count < 0x1000
        a, b = uc.mem_read(first, count), uc.mem_read(second, count)
        uc.reg_write(UC_X86_REG_RAX, ((a > b) - (a < b)) & 0xFFFFFFFF)

    def call(self, rva, first, second=0):
        self.put(self.stack_pointer, "Q", RETURN)
        for reg, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, first), (UC_X86_REG_RDX, second)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(rva, RETURN, count=20000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        return self.machine.reg_read(UC_X86_REG_RAX)

    def construct(self, rows):
        self.put(READY, "B", 0xFF)
        self.put(SELECTED, "Q", 0xDEAD)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        self.machine.emu_start(INITIALIZE, TABLE_READY, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == TABLE_READY
        assert self.get(READY, "B") == (0,) and self.get(SELECTED, "Q") == (0,)
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        for row in rows:
            record = frame + row["record_offset"]
            inline, length, capacity, target = self.get(record, "16s3Q")
            assert 0 <= length <= capacity <= 63 and target == row["callback_rva"]
            data = inline[:length] if capacity < 16 else bytes(self.machine.mem_read(struct.unpack_from("<Q", inline)[0], length))
            assert data.decode("ascii") == row["name"]

    def make_string(self, name):
        payload = name.encode("ascii")
        string = self.reserve(32)
        if len(payload) <= 15:
            self.put(string, "16s2Q", payload, len(payload), 15)
        else:
            data = self.reserve(len(payload) + 1)
            self.machine.mem_write(data, payload + b"\0")
            self.put(string, "Q8x2Q", data, len(payload), len(payload))
        return string


def compare(image, rows):
    probe = ApplicationPresetProbe(image, rows)
    probe.construct(rows)
    end = probe.heap
    initialized_allocations = probe.allocations.copy()
    hashes, equalities = 0, 0
    for row in rows:
        for form in (row["name"], row["name"].lower(), row["name"].swapcase(), row["name"] + ".exe", row["name"] + " "):
            probe.heap, probe.allocations = end, initialized_allocations.copy()
            first, second = probe.make_string(row["name"]), probe.make_string(form)
            fixture_allocations = probe.allocations.copy()
            digest = probe.call(NAME_HASH, second)
            assert digest == folded_hash(form)
            assert (probe.call(NAME_EQUAL, first, second) & 0xFF) == (form.lower() == row["name"].lower())
            assert probe.allocations == fixture_allocations
            hashes += 1
            equalities += 1
    callbacks = [row["callback_rva"] for row in rows if row["callback_rva"]]
    return dict(application_rows=len(rows), rows_with_callback=len(callbacks), distinct_callbacks=len(set(callbacks)),
                heap_backed_names=len(initialized_allocations), hash_cases=hashes, equality_cases=equalities)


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
    ranges, rows = observe(args.dll, image)
    result = dict(sha256=digest, ranges=ranges, applications=rows, comparison=compare(image, rows),
                  fixtures=["runtime allocation, byte movement, and ASCII lowercase services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
