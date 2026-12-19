"""Trace all four Intel writer-state guards and the addresses taken inside their storage."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations
import json
from pathlib import Path
import re
import struct

import capstone
from capstone import x86_const as cx
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_absolute_relocation_state import FINAL_GATE, NEIGHBOR_GATE, SECTION_VECTOR, WRITER_TESTS
from .audit_intel_function_data_emission import INIT_EPOCH, INIT_RELOCATION_STATE, RELOCATION_FLAG, TLS_SLOT_INDEX
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


STATE_END = 0x225433C
GLOBAL_EPOCH, LOCK, CONDITION = 0x215BE70, 0x2211188, 0x2211180
HEADER, FOOTER, REGISTER, CLEANUP = 0x3BA35C, 0x3BA414, 0x3BA790, 0x143350
# Each entry gives the inline TLS check, its join and the out-of-line initialization path.
GATES = {
    "translator": (0x1811D2, 0x1811F7, 0x18E2DD, 0x18E318),
    "writer_metadata": (0x15765C, 0x157681, 0x15B4F5, 0x15B538),
    "writer_table_item": (0x1581F5, 0x15821A, 0x158D47, 0x158D89),
    "writer_absolute_operand": (0x158A39, 0x158A5E, 0x158D89, 0x158DCB),
}
# All four normal instruction boundaries which take an address inside this state.
MEMBER_REFS = {0x17EBAE: 0x2254318, 0x17EBDE: 0x2254300, 0x17EDCE: 0x2254318, 0x17EDFE: 0x2254300}
WRAPPERS = {0x17EBA0: 0x17EBC1, 0x17EBD0: 0x17EBF1, 0x17EDC0: 0x17EDE1, 0x17EDF0: 0x17EE11}
IMPORTS = {0x1FC9DE0: "AcquireSRWLockExclusive", 0x1FCA310: "ReleaseSRWLockExclusive",
           0x1FCA418: "SleepConditionVariableSRW", 0x1FCA4C8: "WakeAllConditionVariable"}
ONEXIT, FREE = 0x3BA7A8, 0x3BA304
RANGES = {
    **{f"{name}_guard": (start, join + 1) for name, (start, join, _, _) in GATES.items()},
    **{f"{name}_initialization": (first, end) for name, (_, _, first, end) in GATES.items()},
    "initialize_state": (INIT_RELOCATION_STATE, 0x17EB72),
    "acquire_or_refresh_epoch": (HEADER, 0x3BA3D7),
    "publish_epoch": (FOOTER, 0x3BA47D),
    "register_exit_callback": (REGISTER, 0x3BA7A7),
    "exit_thunk": (CLEANUP, CLEANUP + 5),
    "destroy_state": (0x17EC70, 0x17ED8D),
    **{f"member_cleanup_{pc:x}": (pc, end) for pc, end in WRAPPERS.items()},
    "destroy_vector": (0x342C0, 0x3432A),
    "instruction_matching_an_interior_rva": (0xDD6670, 0xDD66F6),
}
# Separate private TLS arrays and stacks model two serialized Windows threads.
ARENA, TLS_A, TLS_B, STACK, SERVICES, RETURN = 0x5000000, 0x5001000, 0x5002000, 0x5008000, 0x5010000, 0x5010080
RW, RX = UC_PROT_READ | UC_PROT_WRITE, UC_PROT_READ | UC_PROT_EXEC


def literal_offsets(data, low, high, width):
    suffix = low.to_bytes(width, "little")[2:]
    assert (high - 1).to_bytes(width, "little")[2:] == suffix
    matches, index = [], data.find(suffix)
    while index != -1:
        if index >= 2:
            value = int.from_bytes(data[index - 2:index - 2 + width], "little")
            if low <= value < high:
                matches.append((index - 2, value))
        index = data.find(suffix, index + 1)
    return matches


def references(image, code):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    touches, interior, sections = set(), set(), []
    for section in image.sections:
        if not section.Characteristics & 0x20000000:
            continue
        raw = section.get_data()[:section.Misc_VirtualSize]
        base = section.VirtualAddress
        sections.append(dict(section=section.Name.rstrip(b"\0").decode(), start=base, bytes=len(raw),
                             sha256=hashlib.sha256(raw).hexdigest()))
        for match in re.finditer(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", raw):
            disp = match.end()
            if disp + 4 > len(raw):
                continue
            near = base + disp + 4 + struct.unpack_from("<i", raw, disp)[0]
            # Up to 64 operand bytes can overlap the flags. A 15-byte instruction
            # with an opcode, ModRM and disp32 can have at most nine trailing bytes.
            if not RELOCATION_FLAG - 63 - 9 <= near < STATE_END:
                continue
            for start in range(max(0, disp - 11), disp - 1):
                row = next(decoder.disasm(raw[start:start + 15], base + start, count=1), None)
                if row is None or row.address + row.disp_offset != base + disp:
                    continue
                for op in row.operands:
                    if op.type != cx.X86_OP_MEM or op.mem.base != cx.X86_REG_RIP:
                        continue
                    address = row.address + row.size + op.mem.disp
                    if 0 < op.size <= 64 and address <= RELOCATION_FLAG + 1 and address + op.size > RELOCATION_FLAG:
                        touches.add((row.address, address, op.size, row.mnemonic, row.op_str))
                    if row.mnemonic == "lea" and RELOCATION_FLAG <= address < STATE_END:
                        interior.add((base + disp, address))
    assert {r[0] for r in touches} == {*WRITER_TESTS, SECTION_VECTOR, FINAL_GATE, NEIGHBOR_GATE, 0x17EB23}
    assert {(row[2], row[3], row[4][-3:]) for row in touches if row[0] == 0x17EB23} == {(2, "mov", ", 0")}
    assert all(row[3] == "cmp" for row in touches if row[0] != 0x17EB23)
    fields = {(site + code[site].disp_offset, target) for site, target in MEMBER_REFS.items()}
    assert interior == fields
    for site, target in MEMBER_REFS.items():
        assert rip_target(code[site], 1) == target and code[site + code[site].size].op_str == "0x342c0"

    mapped = image.OPTIONAL_HEADER.ImageBase
    rvas = literal_offsets(image.__data__, RELOCATION_FLAG, STATE_END, 4)
    absolute = literal_offsets(image.__data__, mapped + RELOCATION_FLAG, mapped + STATE_END, 8)
    assert not absolute and len(rvas) == 1
    position, value = rvas[0]
    pc = image.get_rva_from_offset(position)
    assert (pc, value, code[pc].mnemonic, code[pc].op_str) == (0xDD66BE, 0x22542F6, "test", "byte ptr [rdx + 0x25], 2")
    entries = [row.rva for page in image.DIRECTORY_ENTRY_BASERELOC for row in page.entries if row.type == 10]
    assert len(entries) == 107147
    assert all(not mapped + RELOCATION_FLAG <= image.get_qword_at_rva(rva) < mapped + STATE_END for rva in entries)
    return dict(executable_bytes=sections, byte_overlaps=sorted(touches), interior_address_loads=MEMBER_REFS,
                dir64_words_checked=len(entries), dir64_pointers_into_state=0, literal_va_matches=absolute,
                literal_rva_match=dict(file_offset=position, value=value, instruction_rva=pc, instruction=code[pc].op_str))


class StateLifetime:
    def __init__(self, image):
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(self.vm, image, RANGES.values(), RX)
        self.vm.mem_map(ARENA, 0x10000, RW)
        self.vm.mem_map(SERVICES, 0x1000, RX)
        for page in {v & -0x1000 for v in (*IMPORTS, RELOCATION_FLAG, TLS_SLOT_INDEX, GLOBAL_EPOCH, LOCK)}:
            self.vm.mem_map(page, 0x1000, RW)
        for i, (iat, name) in enumerate(IMPORTS.items()):
            target = SERVICES + 16 * i
            self.write(iat, "Q", target)
            self.service(target, name)
        self.service(ONEXIT, "register")
        self.service(FREE, "free")
        self.vm.hook_add(UC_HOOK_CODE, self.enter, begin=INIT_RELOCATION_STATE, end=INIT_RELOCATION_STATE)
        self.vm.hook_add(UC_HOOK_CODE, self.enter, begin=HEADER, end=HEADER)
        self.vm.hook_add(UC_HOOK_MEM_WRITE, self.write_state, begin=RELOCATION_FLAG, end=STATE_END - 1)
        tls = image.DIRECTORY_ENTRY_TLS.struct
        base = image.OPTIONAL_HEADER.ImageBase
        assert tls.AddressOfIndex - base == TLS_SLOT_INDEX
        self.template = read_rva(image, tls.StartAddressOfRawData - base, tls.EndAddressOfRawData - tls.StartAddressOfRawData)
        self.initial_epoch = struct.unpack_from("<i", self.template, 4)[0]
        assert self.initial_epoch == struct.unpack("<i", read_rva(image, GLOBAL_EPOCH, 4))[0] == -(1 << 31)

    def write(self, address, form, *values):
        self.vm.mem_write(address, struct.pack("<" + form, *values))

    def epoch(self, address):
        return struct.unpack("<i", self.vm.mem_read(address, 4))[0]

    def enter(self, vm, pc, size, unused):
        self.events["constructor" if pc == INIT_RELOCATION_STATE else "header"] += 1

    def write_state(self, vm, access, address, size, value, unused):
        self.state_writes.append((vm.reg_read(x86.UC_X86_REG_RIP), address - RELOCATION_FLAG, size))

    def service(self, target, name):
        self.vm.mem_write(target, b"\xc3")
        self.vm.hook_add(UC_HOOK_CODE, self.call_service, name, begin=target, end=target)

    def call_service(self, vm, pc, size, name):
        self.events[name] += 1
        arg = vm.reg_read(x86.UC_X86_REG_RCX)
        if name == "AcquireSRWLockExclusive":
            assert arg == LOCK and not self.locked
            self.locked = True
        elif name == "ReleaseSRWLockExclusive":
            assert arg == LOCK and self.locked
            self.locked = False
        elif name == "WakeAllConditionVariable":
            assert arg == CONDITION and not self.locked
        elif name == "register":
            assert arg == CLEANUP
            vm.reg_write(x86.UC_X86_REG_RAX, arg)
        elif name == "free":
            self.frees.append((arg, vm.reg_read(x86.UC_X86_REG_RDX)))
        else:
            raise AssertionError(f"Unexpected service during serialized entry: {name}")

    def reset(self, slot):
        self.events, self.state_writes, self.frees, self.locked = Counter(), [], [], False
        self.vm.mem_write(RELOCATION_FLAG, bytes(INIT_EPOCH + 4 - RELOCATION_FLAG))
        self.write(GLOBAL_EPOCH, "i", self.initial_epoch)
        self.write(TLS_SLOT_INDEX, "I", slot)
        for teb in (TLS_A, TLS_B):
            self.write(teb + 0x58, "Q", teb + 0x100)
            self.write(teb + 0x100 + 8 * slot, "Q", teb + 0x200)
            self.vm.mem_write(teb + 0x200, self.template)

    def run(self, start, stop, teb=TLS_A):
        stack = STACK + (0x1000 if teb == TLS_B else 0)
        # The guard executes inside a function with an aligned call-site stack.
        sp = stack if stop != RETURN else stack - 8
        self.write(sp, "Q", RETURN)
        self.vm.reg_write(x86.UC_X86_REG_RSP, sp)
        self.vm.reg_write(x86.UC_X86_REG_RBP, stack + 0x100)
        self.vm.reg_write(x86.UC_X86_REG_GS_BASE, teb)
        self.vm.emu_start(start, stop, count=4000)
        assert self.vm.reg_read(x86.UC_X86_REG_RIP) == stop
        assert self.vm.reg_read(x86.UC_X86_REG_RSP) == stack and not self.locked

    def sequence(self, order, slot):
        self.reset(slot)
        steps = []
        for name, teb in zip((*order, *reversed(order)), (TLS_A, TLS_A, TLS_B, TLS_B) * 2, strict=True):
            begin, end, _, _ = GATES[name]
            before = self.events.copy()
            self.run(begin, end, teb)
            assert self.epoch(INIT_EPOCH) == self.epoch(GLOBAL_EPOCH) == self.epoch(teb + 0x204) == self.initial_epoch + 1
            assert bytes(self.vm.mem_read(RELOCATION_FLAG, 2)) == b"\0\0"
            steps.append(dict(site=name, thread="A" if teb == TLS_A else "B", calls=dict(self.events - before)))
        assert self.events == Counter(header=2, constructor=1, register=1, AcquireSRWLockExclusive=3,
                                      ReleaseSRWLockExclusive=3, WakeAllConditionVariable=1)
        assert steps[0]["calls"]["constructor"] == steps[2]["calls"]["header"] == 1
        assert all(not row["calls"] for i, row in enumerate(steps) if i not in (0, 2))
        touched = {byte for _, offset, width in self.state_writes for byte in range(offset, offset + width)}
        assert touched == {0, 1, *range(8, STATE_END - RELOCATION_FLAG)}
        writes = list(self.state_writes)
        self.state_writes.clear()
        self.run(CLEANUP, RETURN)
        assert not self.frees and not self.state_writes
        return steps, writes

    def member_cleanup(self, wrapper, member, count):
        self.reset(0)
        self.run(*GATES["translator"][:2])
        obj = ARENA + 0x4000
        words = (obj, obj + 8, obj + 8 * count) if count else (0, 0, 0)
        self.write(member, "3Q", *words)
        previous = bytes(self.vm.mem_read(RELOCATION_FLAG, STATE_END - RELOCATION_FLAG))
        self.state_writes.clear()
        self.vm.reg_write(x86.UC_X86_REG_RDX, STACK + 0x200)
        self.run(wrapper, RETURN)
        expected = bytearray(previous)
        expected[member - RELOCATION_FLAG:member - RELOCATION_FLAG + 24] = bytes(24)
        assert bytes(self.vm.mem_read(RELOCATION_FLAG, len(previous))) == expected
        assert self.frees == ([(obj, count * 8)] if count else [])
        touched = {b + RELOCATION_FLAG for _, offset, width in self.state_writes for b in range(offset, offset + width)}
        assert touched == (set(range(member, member + 24)) if count else set())
        return dict(wrapper=wrapper, member=member, capacity_bytes=8 * count, freed=len(self.frees), bytes_written=len(touched))


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1, 5, 9])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    imports = {row.address - image.OPTIONAL_HEADER.ImageBase: row.name.decode()
               for descriptor in image.DIRECTORY_ENTRY_IMPORT for row in descriptor.imports if row.name}
    assert IMPORTS == {slot: imports[slot] for slot in IMPORTS}
    index = references(image, code)
    probe = StateLifetime(image)
    sequences, first_examples, digest = 0, {}, hashlib.sha256()
    for order in permutations(GATES):
        for slot in (0, 3):
            steps, writes = probe.sequence(order, slot)
            key = order[0]
            first_examples.setdefault(key, dict(tls_slot=slot, steps=steps, constructor_writes=writes))
            digest.update(json.dumps([slot, steps, writes], sort_keys=True).encode())
            sequences += 1
    aliases = []
    for wrapper, end in WRAPPERS.items():
        (member,) = (t for site, t in MEMBER_REFS.items() if wrapper < site < end)
        aliases.extend(probe.member_cleanup(wrapper, member, count) for count in (0, 4))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, storage=[RELOCATION_FLAG, STATE_END], references=index,
                tls_epoch_at_load=probe.initial_epoch, published_epoch=probe.initial_epoch + 1,
                sequences=sequences, guard_visits=sequences * 8, constructor_calls=sequences,
                cold_entry_examples=first_examples, sequence_sha256=digest.hexdigest(), member_cleanups=aliases,
                fixtures=["original TLS template and process epoch, zero-filled static storage and two serialized thread contexts",
                          "Windows lock, wake, exit registration and allocator boundaries recorded in the private replay",
                          "every possible RIP displacement instruction start in file-backed executable sections for operands up to 64 bytes",
                          "all DIR64 targets, literal preferred addresses and unaligned 32-bit RVA encodings inside the 92-byte storage"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
