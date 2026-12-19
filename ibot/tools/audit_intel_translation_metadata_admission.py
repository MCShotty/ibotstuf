"""Verify original AGLF metadata before constructing the image reader."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import BASE, fixup
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_metadata_loader import IMAGE_READER
from .audit_intel_translation_file import OUTPUT
from .audit_intel_translation_image_loader import LOAD_IMAGE, ImageVectors, TranslationImageLoaderProbe
from .audit_intel_translation_metadata import fixture_rows
from .audit_intel_x86_shortening import map_ranges


START, REJECTED, DESTROY = 0xCC446, 0xCE017, 0x370E0
RANGES = {
    "initialize_and_admit_the_verified_root": (START, LOAD_IMAGE),
    "verify_root_and_first_nested_vector": (0xCC5C8, 0xCC98C),
    "validate_nested_vectors_and_allocate_the_reader": (0xCECBD, 0xCF409),
    "verify_a_vector_of_dwords": (0xD2750, 0xD27A8),
    "verify_a_table_field_offset": (0xD2A50, 0xD2ABD),
    "verify_function_information_rows": (0xD39A0, 0xD3FD3),
    "verify_a_vector_of_qwords": (0xD3FE0, 0xD4038),
    "verify_a_vector_of_relocations": (0xD4040, 0xD436A),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0xCF3D4], 1) == IMAGE_READER
    for site, operands in (
        (0xCC446, "rcx, qword ptr [rbp + 0x240]"), (0xCC4A4, "xmmword ptr [rbp + 0x2c0], xmm0"),
        (0xCC4B7, "rax, 0x7fffffff"), (0xCC502, "0xce017"), (0xCC6C6, "r14, r14"),
        (0xCEF4D, "0xd39a0"), (0xCEFA6, "0xd3fe0"), (0xCF28D, "0xd4040"),
        (0xCF3B0, "0xd2750"), (0xCF3C8, "0x3ba2ac"), (0xCF3E5, "qword ptr [rcx + 8], rsi"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class MetadataAdmissionProbe(TranslationImageLoaderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (REJECTED, REJECTED + 2)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, ((IMAGE_READER, IMAGE_READER + 8),), UC_PROT_READ, reuse_pages=True)
        assert self.get(IMAGE_READER, "Q") == (image.OPTIONAL_HEADER.ImageBase + DESTROY,)
        self.put(IMAGE_READER, "Q", DESTROY)
        self.machine.hook_add(UC_HOOK_CODE, self.reject, begin=REJECTED, end=REJECTED)

    def reject(self, vm, address, size, data):
        vm.emu_stop()

    def admit(self, address, length, accepted):
        self.put(FRAME + 0x240, "3Q", address, address + length, address + length)
        self.put(FRAME + 0x3D8, "Q", 0)
        before = set(self.allocations)
        self.run_span(START, LOAD_IMAGE if accepted else REJECTED, instruction_limit=800_000)
        wrapper, = self.get(FRAME + 0x3D8, "Q")
        assert bool(wrapper) == accepted
        if wrapper:
            root = address + self.get(address, "I")[0]
            assert self.get(wrapper, "2Q") == (IMAGE_READER, root)
            assert self.allocations[wrapper] == 16
        assert set(self.allocations) - before == ({wrapper} if wrapper else set())
        return wrapper

    def open_root(self, address, length):
        return self.admit(address, length, True)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    records, probe = FunctionRecordProbe(image), MetadataAdmissionProbe(image)
    emitted = records.replay(0, *fixtures())["records"]
    start, = records.get(records.writer + 0x60, "Q")
    index = records.read_record_index()
    cases = []
    for count, capacity, kind, populated in product((0, 1, len(emitted)), (0, 2, 12), (1, 2), (False, True)):
        length = 13 if count <= 1 else 0x1003
        code = bytes((43 * i + 7) & 255 for i in range(length))
        arrays = ((0, 0xFEDC1021, 0x100000002), (0xF000000000000001,), (1, 3, 4)) if populated else ((), (), ())
        layout = (fixup(1, 7, 1, 4), fixup(3, 13, 5, 1)) if populated else ()
        trampolines = (fixup(0, 0x10, 0x20),) if count > 1 else ()
        words = (0, 8, 0x89ABCDEF) if count else ()
        probe.vectors = ImageVectors(code, {key: value for key, value in index.items() if value < count}, arrays,
                                     (layout, trampolines, fixture_rows(count, 3)), words)
        functions = bytes(records.machine.mem_read(start, count * RECORD_SIZE)) if count else b""
        info = probe.frame_metadata(functions, emitted[:count], 16, kind, 48)
        address, end = probe.get(OUTPUT, "2Q")
        truncated = (4, (end - address) // 2)
        for size in truncated:
            probe.admit(address, size, False)
        writer, relocated = probe.load(emitted[:count], functions, capacity)
        checked = probe.verify_fixups(writer, relocated, BASE, BASE + 0x50000)
        reader, = probe.get(FRAME + 0x3D8, "Q")
        probe.invoke(DESTROY, reader, 1)
        assert reader not in probe.allocations
        cases.append(dict(functions=count, identity_kind=kind, initial_capacity=capacity, populated_arrays=populated,
                          truncated_spans=truncated, **info, **checked))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(accepted_images=len(cases), refused_truncations=sum(len(row["truncated_spans"]) for row in cases),
                                function_records=sum(row["functions"] for row in cases)),
                fixtures=["complete native AGLF payloads and shorter views of the same bytes",
                          "native reader creation, loading and cleanup with simulated runtime services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
