"""Verify the original module identity selection and its cache reuse handoff."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX

from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_module_file_fingerprint import FingerprintProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_translation_cache_reuse import CacheReuseProbe
from .audit_intel_translation_image_loader import ImageVectors
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_identity import (
    CLOSE, FILE_VIEW, FINGERPRINT, MAP_FILE, MODULE_HANDLE, MODULE_PATH, READ_CODEVIEW, UNMAP, fixture_image,
)


ENTRY, IDENTITY_VTABLE = 0xC01F0, 0x1EC2C88
RANGES = {
    "select_and_store_the_module_identity": (ENTRY, 0xC075E),
    "read_the_codeview_guid_and_age": (READ_CODEVIEW, 0x58086),
    "create_the_native_module_path_string": (0x35FB0, 0x3608B),
    "measure_the_native_module_path_string": (0x172D390, 0x172D438),
}
SERVICES = {
    "module_handle": (MODULE_HANDLE, 0x1752580, b"GetModuleHandleA"),
    "module_path": (MODULE_PATH, 0x1752590, b"GetModuleFileNameA"),
    "unmap": (UNMAP, 0x17525A0, b"UnmapViewOfFile"),
    "close": (CLOSE, 0x17525B0, b"CloseHandle"),
}
GUID = bytes.fromhex("f42530453d197d40973a8ad89a112fe5")


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imports = {entry.address - image.OPTIONAL_HEADER.ImageBase: entry.name
               for library in image.DIRECTORY_ENTRY_IMPORT for entry in library.imports}
    for key, site, operand in (("module_handle", 0xC0311, 0), ("module_path", 0xC032D, 0),
                               ("unmap", 0x57FD5, 0), ("close", 0x57FE0, 1)):
        slot, _, name = SERVICES[key]
        assert rip_target(code[site], operand) == slot and imports[slot] == name
    for site, operands in (
        (0xC0215, "eax, dword ptr [rcx + 8]"), (0xC027F, "0x57e50"), (0x57E7F, "0x57ba0"),
        (0x58059, "dword ptr [r9 + rcx], 0x53445352"), (0x58078, "eax, dword ptr [r9 + 0x14]"),
        (0xC0359, "0x55280"), (0xC03BC, "dword ptr [rbp + 0x130], 2"),
        (0xC05AF, "dword ptr [rsi + 8], eax"), (0xC06E7, "0x5aab0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ModuleIdentityProbe(CacheReuseProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (MAP_FILE, MAP_FILE + 1), (FINGERPRINT, FINGERPRINT + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(FILE_VIEW, 0x1000)
        for name, (slot, target, _) in SERVICES.items():
            page = slot & -0x1000
            if not any(first <= page <= last for first, last, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ)
            self.put(slot, "Q", target)
            self.install_service(target, getattr(self, name))
        self.install_service(MAP_FILE, self.map_file)
        self.install_service(FINGERPRINT, self.file_digest)

    def install_service(self, entry, handler):
        self.machine.mem_write(entry, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, handler, begin=entry, end=entry)

    def c_string(self, address):
        return bytes(self.machine.mem_read(address, 96)).split(b"\0", 1)[0]

    def module_handle(self, vm, address, size, data):
        assert self.c_string(self.arguments()[0]) == self.basename
        self.events.append("module_handle")
        vm.reg_write(UC_X86_REG_RAX, 11 if self.loaded else 0)

    def module_path(self, vm, address, size, data):
        module, target, capacity, _ = self.arguments()
        assert module == 11 and capacity == 260
        self.events.append("module_path")
        if self.path_available:
            vm.mem_write(target, self.path + b"\0")
        vm.reg_write(UC_X86_REG_RAX, len(self.path) if self.path_available else 0)

    def map_file(self, vm, address, size, data):
        name, file, mapping, view = self.arguments()
        assert self.c_string(name) == self.basename
        self.events.append("map")
        if self.mapped:
            self.put(file, "Q", 21)
            self.put(mapping, "Q", 22)
            self.put(view, "Q", FILE_VIEW)
        vm.reg_write(UC_X86_REG_RAX, int(self.mapped))

    def unmap(self, vm, address, size, data):
        assert self.arguments()[0] == FILE_VIEW
        self.events.append("unmap")
        vm.reg_write(UC_X86_REG_RAX, 1)

    def close(self, vm, address, size, data):
        assert self.arguments()[0] in (21, 22)
        self.events.append("close")
        vm.reg_write(UC_X86_REG_RAX, 1)

    def file_digest(self, vm, address, size, data):
        output, path, _, _ = self.arguments()
        assert self.get_string(path) == self.path
        self.events.append("digest")
        if self.digest is not None:
            buffer = self.reserve(len(self.digest))
            self.machine.mem_write(buffer, self.digest)
            self.put(output, "3Q", buffer, buffer + len(self.digest), buffer + len(self.digest))
        vm.reg_write(UC_X86_REG_RAX, int(self.digest is not None))

    def read_identity(self, address):
        kind, = self.get(address + 8, "I")
        if kind == 1:
            return kind, self.get(address + 0xC, "20s")[0]
        start, end, limit = self.get(address + 0x20, "3Q")
        if kind == 2:
            assert end == limit == start + 64
            return kind, bytes(self.machine.mem_read(start, 64))
        assert kind == 0 and start == end == limit == 0
        return 0, b""

    def select(self, source, expected, name, *, cached=None, loaded=True, path_available=True, mapped=True, digest=None):
        self.cursor, self.allocations = HEAP, {}
        self.basename, self.path = name, b"X:\\fixtures\\" + name
        self.loaded, self.path_available, self.mapped, self.digest = loaded, path_available, mapped, digest
        self.machine.mem_write(FILE_VIEW, bytes(source))
        module, first, second = (self.reserve(length) for length in (0x58, 0x38, 0x38))
        self.put_string(module + 0x38, name)
        if cached is not None:
            kind, value = cached
            self.put(module + 8, "I", kind)
            if kind == 1:
                self.put(module + 0xC, "20s", value)
            else:
                address = self.reserve(len(value))
                self.machine.mem_write(address, value)
                self.put(module + 0x20, "3Q", address, address + 64, address + 64)
        self.events = []
        before = set(self.allocations)
        self.invoke(ENTRY, module, first)
        returned = self.read_identity(first)
        trace = tuple(self.events)
        assert self.get(first, "Q") == (IDENTITY_VTABLE,)
        assert returned == self.read_identity(module) == expected
        self.events = []
        self.invoke(ENTRY, module, second)
        assert self.read_identity(second) == returned
        assert self.events == ([] if returned[0] else list(trace))
        expected_allocations = before.copy()
        if returned[0] == 2:
            vectors = {self.get(address + 0x20, "Q")[0] for address in (module, first, second)}
            assert len(vectors) == 3
            expected_allocations.update(vectors)
        assert set(self.allocations) == expected_allocations
        return dict(identity_kind=returned[0], identity=returned[1].hex(), service_calls=trace, second_calls=self.events)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe, fingerprint, records = ModuleIdentityProbe(image), FingerprintProbe(image), FunctionRecordProbe(image)
    functions = records.replay(0, *fixtures())["records"][:2]
    start, = records.get(records.writer + 0x60, "Q")
    function_data = bytes(records.machine.mem_read(start, len(functions) * RECORD_SIZE))
    probe.vectors = ImageVectors(b"\x90" * 13, {rva: i for i, (rva, _) in enumerate(functions)},
                                 ((), (), ()), ((), (), ()), ())
    results = []
    for sections, name in product((1, 2), (b"Small.exe", b"Long synthetic module name.exe")):
        good, bad = (fixture_image(GUID, 0x87654321, sections, signature) for signature in (b"RSDS", b"NB10"))
        pdb = (1, GUID + struct.pack("<I", 0x87654321))
        hash_value = bytes.fromhex(fingerprint.fingerprint(bytes(bad))["sha512"])
        digest = (2, hash_value)
        map_calls = ("map", "unmap", "close", "close")
        full_hash_calls = (*map_calls, "module_handle", "module_path", "digest")
        cases = (
            ("codeview", good, pdb, {}, map_calls),
            ("sha512", bad, digest, {"digest": hash_value}, full_hash_calls),
            ("cached_codeview", bad, pdb, {"cached": pdb}, ()),
            ("cached_sha512", good, digest, {"cached": digest}, ()),
            ("failed_pe_map", bad, digest, {"mapped": False, "digest": hash_value}, ("map", "module_handle", "module_path", "digest")),
            ("module_unavailable", bad, (0, b""), {"loaded": False}, (*map_calls, "module_handle")),
            ("path_unavailable", bad, (0, b""), {"path_available": False}, (*map_calls, "module_handle", "module_path")),
            ("digest_unavailable", bad, (0, b""), {}, full_hash_calls),
        )
        for label, source, expected, options, events in cases:
            result = probe.select(source, expected, name, **options)
            assert result["service_calls"] == events
            kind, value = result["identity_kind"], bytes.fromhex(result["identity"])
            reuse = probe.reuse(function_data, functions, kind, value, b"", kind, value, b"", 3, False, False) if kind else {}
            assert not kind or reuse["reused"]
            results.append(dict(case=label, sections=sections, name_bytes=len(name), cache_reuse=reuse, **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(cases=len(results), reused_caches=sum(bool(row["cache_reuse"]) for row in results),
                                cached_without_services=sum(not row["service_calls"] for row in results)),
                fixtures=["PE debug records in emulator memory and original native SHA-512 results", "simulated module and file services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
