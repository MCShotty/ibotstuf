"""Verify native module selection and image identity checks on shipped profiles."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from uuid import UUID

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_application_presets import ApplicationPresetProbe, HEAP, NAME_EQUAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import PROFILE, installed_files, read_module
from .audit_package_trace_response import map_buffer


LOOKUP, CHECK_IDENTITY, ACCEPT, REJECT = 0xA0EC0, 0xA179C, 0xA1D48, 0xA1F40
READ_CODEVIEW, MAP_FILE, FINGERPRINT = 0x57E50, 0x57BA0, 0x55280
MODULE_HANDLE, MODULE_PATH, UNMAP, CLOSE = 0x1FCA078, 0x1FCA068, 0x1FCA480, 0x1FC9E10
FILE_VIEW, STUBS = 0x5500000, 0x5510000
RANGES = {
    "find_module_by_name": (LOOKUP, 0xA1035),
    "copy_flatbuffer_string": (0xA0B90, 0xA0C56),
    "append_unmatched_module": (0xA0CC0, 0xA0E7B),
    "read_pe_codeview_identity": (READ_CODEVIEW, 0x58086),
    "check_profile_module_identity": (CHECK_IDENTITY, ACCEPT),
    "record_unavailable_image": (0xA1FF2, 0xA1FFA),
    "pass_accepted_response_profile_to_module_reader": (0xB3458, 0xB3470),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert code[0xA0F88].op_str == hex(NAME_EQUAL)
    assert code[0xA1A28].op_str == hex(READ_CODEVIEW)
    assert code[0xA1AB7].op_str == hex(FINGERPRINT)
    assert code[0xB346A].op_str == hex(0xA1730)
    assert rip_target(code[0xA1966], 0) == MODULE_HANDLE
    assert rip_target(code[0xA1981], 0) == MODULE_PATH
    assert rip_target(code[0x57FD5], 0) == UNMAP and rip_target(code[0x57FE0], 1) == CLOSE
    assert code[0xA1C0B].op_str == "rsi, qword ptr [rsi + rax]"
    assert code[0xA1C2A].op_str == "rsi, qword ptr [rbp + 0x430]"
    assert code[0x58078].op_str == "eax, dword ptr [r9 + 0x14]"
    assert code[0x5807C].op_str == "qword ptr [rsi], rax"
    return ranges


def fixture_image(guid, age, sections, signature):
    data = bytearray(0x1000)
    data[:2] = b"MZ"
    nt = 0x80
    struct.pack_into("<I", data, 0x3C, nt)
    struct.pack_into("<IHH12xHH", data, nt, 0x4550, 0x8664, sections, 0xF0, 0)
    struct.pack_into("<H", data, nt + 0x18, 0x20B)
    directory_rva = 0x1000 + 0x304
    directory_raw = 0x400 + 0x304
    if sections == 2:
        directory_rva = 0x3000 + 0x30
        directory_raw = 0x800 + 0x30
    struct.pack_into("<2I", data, nt + 0xB8, directory_rva, 28)
    first_section = nt + 0x18 + 0xF0
    for i, name in enumerate((b".text", b".rdata")[:sections]):
        address = 0x1000 + 0x2000 * i
        raw = 0x400 + 0x400 * i
        struct.pack_into("<8s4I16x", data, first_section + 40 * i, name, 0x400, address, 0x400, raw)
    debug_rva, debug_raw = 0x1090, 0x490
    struct.pack_into("<12x4I", data, directory_raw, 2, 36, debug_rva, debug_raw)
    struct.pack_into("<4s16sI12s", data, debug_raw, signature, guid, age, b"fixture.pdb")
    return data


class IdentityProbe(ApplicationPresetProbe):
    def __init__(self, image, *, file_view=FILE_VIEW, file_size=0x1000):
        super().__init__(image, ())
        self.file_view = file_view
        vm = self.machine
        service_code = ((MAP_FILE, MAP_FILE + 1), (FINGERPRINT, FINGERPRINT + 1), (ACCEPT, ACCEPT + 1))
        map_ranges(vm, image, (*RANGES.values(), *service_code), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(vm, image, ((0x1EDA734, 0x1EDA735),), UC_PROT_READ, reuse_pages=True)
        vm.mem_map(STUBS, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_map(file_view, (file_size + 4095) & -4096, UC_PROT_READ)
        for slot, entry, callback in (
            (MODULE_HANDLE, STUBS, self.lookup_module),
            (MODULE_PATH, STUBS + 0x10, self.module_path),
            (UNMAP, STUBS + 0x20, self.unmap),
            (CLOSE, STUBS + 0x30, self.close),
            (None, MAP_FILE, self.map_file),
            (None, FINGERPRINT, self.fingerprint),
        ):
            if slot:
                page = slot & -0x1000
                if not any(first <= page <= last for first, last, _ in vm.mem_regions()):
                    vm.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
                self.put(slot, "Q", entry)
            vm.mem_write(entry, b"\xc3")
            vm.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)
        vm.hook_add(UC_HOOK_CODE, self.stop, begin=REJECT, end=REJECT)

    def stop(self, vm, address, size, data):
        vm.emu_stop()

    def lookup_module(self, vm, address, size, data):
        name = vm.mem_read(vm.reg_read(UC_X86_REG_RCX), 64).split(b"\0", 1)[0]
        assert name == self.name.encode("ascii")
        vm.reg_write(UC_X86_REG_RAX, 11 if self.loaded else 0)

    def module_path(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == 11
        dest, limit = (vm.reg_read(reg) for reg in (UC_X86_REG_RDX, UC_X86_REG_R8))
        assert len(self.path) < limit
        vm.mem_write(dest, self.path + b"\0")
        vm.reg_write(UC_X86_REG_RAX, len(self.path))

    def map_file(self, vm, address, size, data):
        path = vm.mem_read(vm.reg_read(UC_X86_REG_RCX), 64).split(b"\0", 1)[0]
        assert path == self.path
        for reg, value in ((UC_X86_REG_RDX, 21), (UC_X86_REG_R8, 22), (UC_X86_REG_R9, self.file_view)):
            self.put(vm.reg_read(reg), "Q", value)
        vm.reg_write(UC_X86_REG_RAX, 1)
        self.services.append("map")

    def unmap(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.file_view
        self.services.append("unmap")
        vm.reg_write(UC_X86_REG_RAX, 1)

    def close(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) in (21, 22)
        self.services.append("close")
        vm.reg_write(UC_X86_REG_RAX, 1)

    def fingerprint(self, vm, address, size, data):
        output, path = (vm.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        assert self.read_string(path).encode("ascii") == self.path
        result = self.reserve(len(self.digest))
        vm.mem_write(result, self.digest)
        self.put(output, "3Q", result, result + len(self.digest), result + len(self.digest))
        vm.reg_write(UC_X86_REG_RAX, 1)
        self.services.append("digest")

    def read_string(self, address):
        inline, length, capacity = self.get(address, "16s2Q")
        text = inline[:length] if capacity < 16 else self.machine.mem_read(struct.unpack_from("<Q", inline)[0], length)
        return text.decode("ascii")

    def lookup(self, root, text):
        self.heap, self.allocations = HEAP, {}
        string, index = self.make_string(text), self.reserve(4)
        self.put(index, "I", 0xDEADBEEF)
        allocations = self.allocations.copy()
        self.machine.reg_write(UC_X86_REG_R8, index)
        found = bool(self.call(LOOKUP, PROFILE + root, string) & 0xFF)
        assert self.allocations == allocations
        return found, self.get(index, "I")[0]

    def match(self, root, name, *, source=None, digest=None, loaded=True):
        self.heap, self.allocations = HEAP, {}
        self.name, self.loaded, self.digest = name, loaded, digest
        self.path = b"C:\\fixture\\" + name.encode("ascii")
        self.services = []
        if source:
            self.machine.mem_write(self.file_view, bytes(source))
        control, entries = self.reserve(0x50), self.reserve(0x10)
        self.put(control + 8, "5Q", entries, entries, entries + 0x10, 0, PROFILE + root)
        frame = (self.stack_pointer & -16) + 0x80
        self.put(frame + 0x880, "Q", control)
        vm = self.machine
        for reg, value in ((UC_X86_REG_RSP, self.stack_pointer & -16), (UC_X86_REG_RBP, frame), (UC_X86_REG_RSI, control)):
            vm.reg_write(reg, value)
        vm.emu_start(CHECK_IDENTITY, ACCEPT, count=50000)
        end = vm.reg_read(UC_X86_REG_RIP)
        assert end in (ACCEPT, REJECT)
        if end == REJECT:
            assert self.get(control + 0x10, "Q") == (entries + 8,)
            assert self.get(entries, "Q") == (0,)
        else:
            assert self.get(control + 0x10, "Q") == (entries,)
        return end == ACCEPT, tuple(self.services)


def audit(dll, tables, members):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = IdentityProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    witnesses = []
    for name, file in sorted(files.items()):
        profile = (members / file["member"]).read_bytes()
        assert profile[4:8] == b"BTF0" and len(profile) == file["size_bytes"]
        root, = struct.unpack_from("<I", profile)
        modules = _target(profile, _fields(profile, root, (4, 4))[1])
        module, = (read_module(profile, _target(profile, slot)) for slot in _vector(profile, modules))
        filename, identity = module["file_name"], module["identity"]
        size = map_buffer(probe.machine, profile)
        try:
            lookup_cases = (filename, filename.lower(), filename.swapcase(), "C:\\fixture\\" + filename, filename + "x")
            for index, text in enumerate(lookup_cases):
                assert probe.lookup(root, text) == ((True, 0) if index < 3 else (False, 0xDEADBEEF))
            assert probe.match(root, filename, loaded=False) == (False, ())
            if identity["kind"] == "guid":
                guid, age = UUID(identity["guid"]).bytes_le, identity["tail"]
                cases = ((guid, age, 1, b"RSDS", True), (guid, age, 2, b"RSDS", True),
                         (guid, age ^ 1, 2, b"RSDS", False), (bytes([guid[0] ^ 1]) + guid[1:], age, 2, b"RSDS", False),
                         (guid, age, 2, b"NB10", False))
                for selected, counter, sections, signature, expected in cases:
                    source = fixture_image(selected, counter, sections, signature)
                    assert probe.match(root, filename, source=source) == (expected, ("map", "unmap", "close", "close"))
                _, age_field = _fields(profile, identity["offset"], (16, 8))
                assert age_field is not None
                probe.put(PROFILE + age_field, "Q", age | (1 << 32))
                assert probe.match(root, filename, source=fixture_image(guid, age, 2, b"RSDS"))[0] is False
                probe.put(PROFILE + age_field, "Q", age)
                identity_cases = len(cases) + 2
            else:
                digest = bytes.fromhex(identity["value"])
                assert probe.match(root, filename, digest=digest) == (True, ("digest",))
                assert probe.match(root, filename, digest=digest[:-1] + bytes([digest[-1] ^ 1])) == (False, ("digest",))
                vector, first, second = _fields(profile, identity["offset"], (4, 1, 1))
                for field in (first, second):
                    probe.put(PROFILE + field, "B", profile[field] ^ 1)
                    assert probe.match(root, filename, digest=digest) == (False, ("digest",))
                    probe.put(PROFILE + field, "B", profile[field])
                length_field = _target(profile, vector)
                probe.put(PROFILE + length_field, "I", len(digest) - 1)
                assert probe.match(root, filename, digest=digest) == (False, ("digest",))
                probe.put(PROFILE + length_field, "I", len(digest))
                identity_cases = 6
            witnesses.append(dict(name=name, module=filename, kind=identity["kind"], lookup_cases=len(lookup_cases),
                                  identity_cases=identity_cases))
        finally:
            probe.machine.mem_unmap(PROFILE, size)
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, profiles=witnesses,
                comparison=dict(profiles=len(witnesses), lookup_cases=sum(row["lookup_cases"] for row in witnesses),
                                identity_cases=sum(row["identity_cases"] for row in witnesses)),
                fixtures=["loaded-module name and path lookup", "mapped PE files with synthetic RSDS identities",
                          "provided file fingerprints for the 64-byte comparison", "runtime allocation and byte movement"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("tables", type=Path)
    cli.add_argument("--members", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")


if __name__ == "__main__":
    main()
