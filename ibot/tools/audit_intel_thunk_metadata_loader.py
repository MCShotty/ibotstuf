"""Verify the native image metadata loader's function-vector deserialization."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_RAX

from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_thunk_function_records import DESTRUCTOR, RECORD_SIZE, VTABLE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_metadata_file import FunctionMetadataFileProbe
from .audit_intel_translation_file import OUTPUT


LOAD, LOADED = 0xCD0BE, 0xCD620
IMAGE_READER, FUNCTION_READER = 0x1EC4E58, 0x1EC4858
RANGES = {
    "load_function_vector_from_image_metadata": (LOAD, LOADED),
    "destroy_previous_function_record": (DESTRUCTOR, 0xD2147),
    "move_records_during_function_vector_growth": (0xD43E0, 0xD44BE),
    "release_previous_function_name": (0x348C0, 0x34946),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert "@UTranslationImageInformation@" in vtable_class(image, IMAGE_READER)
    assert "@UTranslationFunctionInformation@" in vtable_class(image, FUNCTION_READER)
    assert rip_target(code[0xCD16F], 1) == VTABLE
    assert rip_target(code[0xCD5A8], 1) == FUNCTION_READER
    for site, operands in (
        (0xCD0E8, "qword ptr [rax]"), (0xCD116, "edx, word ptr [rdx + 6]"),
        (0xCD12F, "edx, word ptr [r8 + 6]"), (0xCD24A, "qword ptr [rbp + 0x158], 0x68"),
        (0xCD5CB, "qword ptr [rax + 0x18]"), (0xCD5D0, "0xce017"), (0xCD61A, "0xcd150"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FunctionLoaderProbe(FunctionMetadataFileProbe):
    code_ranges = {**FunctionMetadataFileProbe.code_ranges, **RANGES}

    def load_function_vector(self, expected, capacity, *, native_records=None):
        address, = self.get(OUTPUT, "Q")
        root = address + self.get(address, "I")[0]
        wrapper = self.reserve(16)
        self.put(wrapper, "2Q", IMAGE_READER, root)
        self.put(FRAME + 0x3D8, "Q", wrapper)

        first = self.reserve(capacity * RECORD_SIZE) if capacity else 0
        previous = min(capacity, 2)
        stale_names = []
        for index in range(previous):
            record = first + index * RECORD_SIZE
            name = f"previous-function-name-{index}".encode("ascii")
            self.machine.mem_write(record, bytes(self.seed(0xFEDC0000 + index, name, 1, 8, (0xFFFFFFFF,) * 12)))
            stale_names.append(self.get(record + 0x10, "Q")[0])
        self.put(FRAME + 0x150, "3Q", first, first + previous * RECORD_SIZE, first + capacity * RECORD_SIZE)

        self.run_span(LOAD, LOADED, ((UC_X86_REG_RAX, root),), instruction_limit=700_000)
        begin, end, limit = self.get(FRAME + 0x150, "3Q")
        assert end == begin + len(expected) * RECORD_SIZE and end <= limit
        assert all(pointer not in self.allocations for pointer in stale_names)
        if begin != first:
            assert first not in self.allocations
        if capacity >= len(expected):
            assert begin == first
        result = []
        for index, (rva, thunk) in enumerate(expected):
            record = begin + index * RECORD_SIZE
            assert self.get(record, "QI") == (VTABLE, rva)
            assert self.get(record + 0x10, "16s2Q") == (bytes(16), 0, 15)
            words = (0,) * 12 if native_records is None else struct.unpack_from(
                "<12I", native_records, index * RECORD_SIZE + 0x38)
            assert self.get(record + 0x30, "B3xI12I") == (thunk, 0, *words)
            result.append((rva, thunk))
        return dict(initial_capacity=capacity, previous_records=previous, decoded=result,
                    final_capacity=(limit - begin) // RECORD_SIZE)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), FunctionLoaderProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    samples = []
    for n, capacity, kind in product((0, 1, len(emitted)), (0, 1, 4, 12), (1, 2)):
        source = writer.machine.mem_read(begin, n * RECORD_SIZE) if n else b""
        file = loader.frame_metadata(source, emitted[:n], 16, kind, 48)
        result = loader.load_function_vector(emitted[:n], capacity)
        samples.append(dict(identity_kind=kind, metadata_sha256=file["metadata_sha256"], **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=samples,
                comparison=dict(files=len(samples), loaded_functions=sum(len(row["decoded"]) for row in samples),
                                previous_functions_destroyed=sum(row["previous_records"] for row in samples),
                                growth_cases=sum(row["final_capacity"] > row["initial_capacity"] for row in samples)),
                fixtures=["image root wrapper pointing to the native decompressed metadata", "previously allocated loader records",
                          "runtime memory services and Cabinet API simulation"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
