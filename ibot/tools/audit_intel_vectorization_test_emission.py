"""Replay the disabled-by-default VectorizationTest writer on emulated buffers."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R13

from .audit_intel_function_data_emission import INIT_EPOCH
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_thunk_emission import ORIGIN
from .audit_intel_thunk_function_records import RECORD_SIZE, RANGES as RECORD_RANGES, VTABLE
from .audit_intel_thunk_metadata_loader import FunctionLoaderProbe
from .audit_intel_x86_shortening import map_ranges


GATE, DONE = 0x15762F, 0x157694
EMIT, ANCHOR = 0x143360, 0x22542F8
SETTING_SLOT, INITIALIZER = 0x218, (0x65D09, 0x65D69)
PREFERRED_TEXT = 0x140001000
OUTPUT_CAPACITY, FIRST_BODY_SIZE, TOTAL_SIZE = 0x3000, 676, 1317
FIRST_AUX_START = (FIRST_BODY_SIZE + 15) & -16
SECOND_BODY_START = FIRST_AUX_START + 256
RANGES = {
    "call_vectorization_test_from_final_image_emitter": (GATE, DONE),
    "emit_vectorization_test_code_and_metadata": (EMIT, 0x149BFB),
    "build_code_fragment_vectors": (0x14F130, 0x14F2FB),
    "free_code_fragment_vectors": (0x127610, 0x1276F2),
    "add_code_fragment_offset": (0xA0CC0, 0xA0E7B),
}
READ_ONLY = ((0x1EC5D10, 0x1EC6460), (0x1ECE750, 0x1ECE780))


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {
        **RANGES, "initialize_vectorization_test_option": INITIALIZER,
        "publish_option_objects": (0x67C4D, 0x67C9D),
    })
    assert image.get_string_at_rva(rip_target(code[0x65D28], 1)) == b"Settings::VectorizationTest"
    assert rip_target(code[GATE], 1) == OPTIONS_GLOBAL and rip_target(code[0x157682], 1) == ANCHOR
    for site, operands in (
        (0x65D09, "rsi, [rbp + 0x380]"), (0x65D10, "dword ptr [rbp + 0x1370], 0"),
        (0x67C69, "rax, qword ptr [rbp + rsi*8 + 0x168]"), (0x67C88, "qword ptr [rdx + rsi*8], rax"),
        (0x157636, "rax, qword ptr [rax + 0x218]"), (0x15763D, "dword ptr [rax + 0x30], 0"),
        (0x157641, "0x157694"), (0x157647, "r13, 0xfffffffffffffff0"), (0x15768F, "0x143360"),
        (0x149785, "0xda3a0"), (0x1497CF, "dword ptr [rdi + 0x38], esi"),
        (0x149977, "0xda3a0"), (0x1499B8, "dword ptr [rdi + 0x38], esi"), (0x1499D3, "qword ptr [rcx + 0x68], 2"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class VectorizationTestProbe(FunctionLoaderProbe):
    code_ranges = {**FunctionLoaderProbe.code_ranges, **RECORD_RANGES, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000)
        map_ranges(self.machine, image, READ_ONLY, UC_PROT_READ, reuse_pages=True)

    def make_test_code(self, option, cursor, original_base, anchor, prior):
        self.cursor, self.allocations = HEAP, {}
        context, writer = self.reserve(0x300), self.reserve(0x78)
        head, settings, flag = self.reserve(0x30), self.reserve(SETTING_SLOT + 8), self.reserve(0x38)
        output = self.reserve(OUTPUT_CAPACITY)
        self.machine.mem_write(output, b"\xCC" * OUTPUT_CAPACITY)
        self.put(context + 0x20, "Q", writer)
        self.put(context + 0x68, "Q", 9)
        self.put(context + 0x90, "Q", original_base)
        self.put(context + 0x2B8, "Q", output)
        self.put(context + 0x2D8, "Q", output + 0x100)
        self.put(context + 0x2E0, "Q", 31)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(writer + 0x50, "2Q", head, 0)
        self.put(OPTIONS_GLOBAL, "Q", settings)
        self.put(settings + SETTING_SLOT, "Q", flag)
        self.put(flag + 0x30, "I", option)
        self.put(ANCHOR, "Q", anchor)
        self.put(INIT_EPOCH, "I", 0)
        self.put(FRAME + 0x3E0, "Q", context)

        rvas = (0x1404E72E8 - anchor, 0x140D3B970 + 0x1000 - anchor)
        if prior:
            self.invoke(0xDA3A0, writer, rvas[0], 0)
            self.invoke(0xDA3A0, writer, rvas[1], 1)
        self.run_span(GATE, DONE, ((UC_X86_REG_R13, cursor),))
        begins, ends, _ = self.get(writer + 0x60, "3Q")
        extent_size = TOTAL_SIZE if option else 0
        assert self.get(context + 0x2E0, "Q") == (31 + extent_size,)
        assert self.get(context + 0x68, "Q") == (9 + (2 if option else 0),)
        count = 2 if option or prior else 0
        assert self.get(writer + 0x58, "Q") == (count,) and ends == begins + count * RECORD_SIZE
        assert len(self.allocations) == (9 if count else 6)

        offset = 0x100 + ((cursor + 15) & -16)
        code = bytes(self.machine.mem_read(output, OUTPUT_CAPACITY))
        assert code[:offset] == b"\xcc" * offset
        assert code[offset + extent_size:] == b"\xcc" * (OUTPUT_CAPACITY - offset - extent_size)
        thunk_bits = (0, 1) if prior else (1, 0)
        words = []
        expected = list(zip(rvas, thunk_bits, strict=True)) if count else []
        for i, (rva, thunk) in enumerate(expected):
            record = begins + i * RECORD_SIZE
            assert self.get(record, "QI") == (VTABLE, rva)
            if not option:
                fields = (0,) * 12
            elif i == 0:
                fields = (offset, offset + FIRST_BODY_SIZE, 0, 0, 0, 0,
                          offset + FIRST_AUX_START, offset + SECOND_BODY_START, 0, 0, 0, 0)
            else:
                fields = (offset + SECOND_BODY_START, offset + TOTAL_SIZE, *((0,) * 10))
            assert self.get(record + 0x30, "B3xI12I") == (thunk, 0, *fields)
            words.append(fields)
        raw = self.machine.mem_read(begins, count * RECORD_SIZE) if count else b""
        return raw, expected, dict(extent_size=extent_size,
                                   extent_sha256=hashlib.sha256(code[offset:offset + extent_size]).hexdigest(),
                                   start_offset=offset, extent_words=words, records=expected)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    loader = VectorizationTestProbe(image)
    cases = []
    inputs = ((0, 0, 0, False), (1, 0, 0, True), (16, 0x1000000, 0x1000, False), (0x37, 0x100000000, 0x200, True))
    for option, (cursor, original_delta, anchor_delta, prior) in product((0, 1, 0x100, 0xFFFFFFFF), inputs):
        native, records, result = loader.make_test_code(option, cursor, ORIGIN + original_delta,
                                                       PREFERRED_TEXT + anchor_delta, prior)
        container = loader.frame_metadata(native, records, 16, 1, 48)
        loader.load_function_vector(records, 4, native_records=native)
        cases.append(dict(option=option, cursor=cursor, original_delta=original_delta, anchor_delta=anchor_delta,
                          existing_records=prior, metadata_sha256=container["metadata_sha256"], **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, option="Settings::VectorizationTest", default=0,
                cases=cases, comparison=dict(runs=len(cases), enabled_runs=sum(bool(case["option"]) for case in cases),
                                            extent_bytes=sum(case["extent_size"] for case in cases)),
                fixtures=["original and translated bases and layout cursor", "writable emulated code buffer",
                          "runtime memory services and deterministic Cabinet simulation"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
