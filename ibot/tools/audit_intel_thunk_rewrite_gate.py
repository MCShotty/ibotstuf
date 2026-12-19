"""Trace recovered Intel function records through the original image rewrite gate."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from .audit_intel_icp_profile_attachment import FRAME, SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_metadata_loader import FunctionLoaderProbe
from .audit_intel_x86_shortening import map_ranges


MODULE, MODULE_READY = 0x1023E3, 0x10241A
MODULE_IMPORT_THUNK = (0x17522A0, 0x17522A6)
START = 0xCE20A
CHECK, DONE, WRITER = 0xCE8F4, 0xCE9C8, 0xC2EA0
CONSTRUCT, DESTROY = 0x101F80, 0x102E70
IMAGE = FRAME - 8
PATH, MODULE_HANDLE = b"synthetic.aglf", 0x140000000
RANGES = {
    "construct_image_reader": (CONSTRUCT, 0x102065),
    "construct_reader_path": (0x35FB0, 0x3608B),
    "measure_reader_path": (0x172D390, 0x172D432),
    "read_mapped_module_size": (MODULE, MODULE_READY),
    "prepare_rewrite_from_module_size": (START, 0xCE424),
    "clone_auxiliary_relocation_vector": (0xC0F00, 0xC11B2),
    "check_function_offsets": (CHECK, 0xCE92E),
    "accept_empty_function_vector": (0xCE9F4, 0xCE9FC),
    "close_image_reader_and_call_writer": (0xCE610, 0xCE630),
    "reject_and_remove_incompatible_file": (0xCE88B, CHECK),
    "destroy_image_reader": (DESTROY, 0x102F11),
    "destroy_reader_index": (0x103190, 0x103305),
    "destroy_reader_sections": (0x9E5F0, 0x9E6A2),
    "initialize_reader_index": (0x76690, 0x768AB),
    "call_target_original_writer": (WRITER, WRITER + 1),
}
IMPORTS = {
    "get_process": (0x1FC9FB0, 0x17524B0, b"GetCurrentProcess"),
    "get_module": (0x1FCA220, 0x17524C0, b"K32GetModuleInformation"),
    "get_attributes": (0x1FCA008, 0x17524D0, b"GetFileAttributesA"),
    "set_attributes": (0x1FCA398, 0x17524E0, b"SetFileAttributesA"),
    "delete_file": (0x1FC9EB8, 0x17524F0, b"DeleteFileA"),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image,
                                              {**RANGES, "get_module_information_import_thunk": MODULE_IMPORT_THUNK})
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imports = {entry.address - image.OPTIONAL_HEADER.ImageBase: entry.name
               for dll_entry in image.DIRECTORY_ENTRY_IMPORT for entry in dll_entry.imports}
    for site, (slot, _, name) in zip((0x1023E7, 0x17522A0, 0xCE8A7, 0xCE8C7, 0xCE8E9), IMPORTS.values()):
        assert rip_target(code[site], 0) == slot and imports[slot] == name
    for site, operands in (
        (0x102413, "eax, dword ptr [rbp - 0x48]"), (0x102416, "qword ptr [rsi + 0x30], rax"),
        (START, "ebx, dword ptr [rbp + 0x28]"),
        (0xCE910, "dword ptr [rcx - 0x60], ebx"), (0xCE917, "0xce610"), (0xCE9F4, "sil, 1"),
        (0xCE614, "0x102e70"), (0xCE61C, "0xce88b"), (0xCE622, "rcx, [rbp + 0xf0]"), (0xCE62B, "0xc2ea0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class RewriteGateProbe(FunctionLoaderProbe):
    code_ranges = {**FunctionLoaderProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (MODULE_IMPORT_THUNK,), UC_PROT_READ, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1ECD750, 0x1ECD788), (0x1EDA734, 0x1EDA744)),
                   UC_PROT_READ, reuse_pages=True)
        map_ranges(self.machine, image, tuple((slot, slot + 8) for slot, _, _ in IMPORTS.values()),
                   UC_PROT_READ, reuse_pages=True)
        for name, (slot, stub, _) in IMPORTS.items():
            self.put(slot, "Q", stub)
            self.machine.mem_write(stub, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=stub, end=stub)
        self.machine.hook_add(UC_HOOK_CODE, self.note_comparison, begin=0xCE910, end=0xCE910)
        self.machine.hook_add(UC_HOOK_CODE, self.note_writer, begin=WRITER, end=WRITER)

    def get_process(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, 0xFFFFFFFFFFFFFFFF)

    def get_module(self, uc, address, size, data):
        process, module, output, length = self.arguments()
        assert (process, module, length) == (0xFFFFFFFFFFFFFFFF, MODULE_HANDLE, 24)
        self.put(output, "QI4xQ", module, self.image_size, 0)
        uc.reg_write(UC_X86_REG_RAX, 1)

    def check_path(self, uc):
        assert bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RCX), len(PATH) + 1)) == PATH + b"\0"

    def get_attributes(self, uc, address, size, data):
        self.check_path(uc)
        self.file_operations.append("get_attributes")
        uc.reg_write(UC_X86_REG_RAX, 0x21)

    def set_attributes(self, uc, address, size, data):
        self.check_path(uc)
        assert uc.reg_read(UC_X86_REG_RDX) == 0x20
        self.file_operations.append("clear_read_only")
        uc.reg_write(UC_X86_REG_RAX, 1)

    def delete_file(self, uc, address, size, data):
        self.check_path(uc)
        self.file_operations.append("delete_file")
        uc.reg_write(UC_X86_REG_RAX, 1)

    def note_comparison(self, uc, address, size, data):
        record = uc.reg_read(UC_X86_REG_RCX) - RECORD_SIZE
        self.compared.append(self.get(record + 8, "I")[0])

    def note_writer(self, uc, address, size, data):
        writer, mode, _, _ = self.arguments()
        assert (writer, mode) == (FRAME + 0xF0, 0)
        self.handed_off = True
        uc.emu_stop()

    def check_rewrite(self, expected, image_size):
        self.image_size, self.file_operations = image_size, []
        self.handed_off, self.compared = False, []
        self.machine.mem_write(IMAGE, bytes(0xB0))
        before = set(self.allocations)
        assert self.invoke(CONSTRUCT, IMAGE) == IMAGE
        self.run_span(MODULE, MODULE_READY, ((UC_X86_REG_RSI, IMAGE), (UC_X86_REG_RDI, MODULE_HANDLE)))
        assert self.get(FRAME + 0x28, "2Q") == (image_size, MODULE_HANDLE)
        path = self.reserve(0x98)
        self.machine.mem_write(path + 0x78, PATH + b"\0")
        self.put(path + 0x90, "Q", 15)
        self.put(FRAME + 0x370, "Q", path)
        self.put(FRAME + 0x3C0, "Q", path + 0x78)
        self.put(FRAME + 0x1B0, "9Q", *((0,) * 9))

        first, end, _ = self.get(FRAME + 0x150, "3Q")
        records = self.machine.mem_read(first, end - first) if first != end else b""
        self.machine.reg_write(UC_X86_REG_RSP, SP)
        self.machine.reg_write(UC_X86_REG_RBP, FRAME)
        self.machine.emu_start(START, DONE, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == (WRITER if self.handed_off else DONE)
        expected_comparisons = []
        failed = False
        for rva, _ in expected:
            expected_comparisons.append(rva)
            if rva >= image_size:
                failed = True
                break
        assert self.compared == expected_comparisons
        assert self.handed_off == (not failed)
        assert self.file_operations == (["get_attributes", "clear_read_only", "delete_file"] if failed else [])
        if records:
            assert self.machine.mem_read(first, end - first) == records
        assert set(self.allocations) == before | {path}
        return dict(image_size=image_size, compared=self.compared, handed_off=self.handed_off,
                    file_operations=self.file_operations)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), RewriteGateProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    cases = []
    for n, kind in product((0, 1, len(emitted)), (1, 2)):
        expected = emitted[:n]
        source = writer.machine.mem_read(begin, n * RECORD_SIZE) if n else b""
        bounds = {0, 0x80000000, 0xFFFFFFFF}
        for rva, _ in expected:
            bounds.update((rva, rva + 1))
        for bound in sorted(bounds):
            file = loader.frame_metadata(source, expected, 16, kind, 48)
            loader.load_function_vector(expected, 4)
            result = loader.check_rewrite(expected, bound)
            cases.append(dict(identity_kind=kind, records=expected, metadata_sha256=file["metadata_sha256"], **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(files=len(cases), accepted=sum(case["handed_off"] for case in cases),
                                function_comparisons=sum(len(case["compared"]) for case in cases)),
                fixtures=["native decompressed metadata and loaded function vector",
                          "mapped-module and file-attribute services simulated in memory",
                          "empty auxiliary image-reader storage", "writer calls observed at their entry"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
