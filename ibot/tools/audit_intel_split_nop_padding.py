"""Replay Intel's native x86 emission of annotated NOP lengths."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_R9

from ibot.reference.function_splitting import fragment_emission_offsets
from ibot.reference.x86_relaxation import x86_nop_padding
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_fragment_emission import CONTEXT, FORMAT, FragmentEmissionProbe
from .audit_intel_x86_emission import BACKEND, BACKEND_VTABLE
from .audit_intel_x86_shortening import SUBTARGET, map_ranges


WRITE, MAXIMUM = 0x7708F0, 0x770890
STREAM_TABLE, STREAM_WRITE = 0x1EC5B18, 0x2C1E10
NOP_TABLE, NOP_TABLE_16 = 0x1D2B580, 0x1D2B5F0
RANGES = {
    "route_annotated_x86_nops": (0x7E3061, 0x7E318D),
    "read_explicit_nop_length": (0x30ED60, 0x30EDF2),
    "max_x86_nop_width": (MAXIMUM, 0x7708E5),
    "write_target_nop_bytes": (WRITE, 0x7709E3),
    "initialize_nop_stream": (0x2C1070, 0x2C10D3),
    "append_nop_pattern": (0x2C0590, 0x2C0693),
    "append_nop_prefix": (0x2C0510, 0x2C058B),
    "append_bytes_to_stream_buffer": (0x2C1100, 0x2C118C),
    "append_to_nop_vector": (STREAM_WRITE, 0x2C1E77),
    "finish_nop_stream": (0x2C0040, 0x2C005A),
    "grow_nop_byte_vector": (0x2815E0, 0x281707),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x770915], 1) == NOP_TABLE
    assert rip_target(instructions[0x770925], 1) == NOP_TABLE_16
    for table, slot, method in ((BACKEND_VTABLE, 0xB0, MAXIMUM), (BACKEND_VTABLE, 0xB8, WRITE), (STREAM_TABLE, 0x40, STREAM_WRITE)):
        raw, = struct.unpack("<Q", read_rva(image, table + slot, 8))
        assert raw == image.OPTIONAL_HEADER.ImageBase + method
    for address, max_width, features in ((NOP_TABLE, 10, 2), (NOP_TABLE_16, 4, 1 << 63)):
        for width in range(1, max_width + 1):
            assert read_rva(image, address + 11 * (width - 1), width) == x86_nop_padding(width, features, 0)
    for site, mnemonic, operands in (
        (0x7E308A, "call", "qword ptr [rax + 0xf8]"), (0x7E30AB, "call", "0x30ed60"),
        (0x30EDD1, "cmp", "al, 8"), (0x30EDE9, "mov", "dword ptr [r10], edx"),
        (0x7E311A, "mov", "r8d, dword ptr [rsp + 0x68]"), (0x7E3130, "call", "qword ptr [rax + 0xb8]"),
        (0x7E3150, "call", "qword ptr [rax + 0x1e8]"), (0x7E3187, "call", "qword ptr [rax + 0x4b0]"),
        (0x770985, "call", "0x2c0510"), (0x7709B4, "call", "0x2c0590"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, length_annotation_tag=8, native_emitter="split-fragment-emission.json",
                synthetic_inputs=["decoded x86 instructions and layout", "architecture and subtarget feature words",
                                  "assembler context, section objects and runtime services"])


class NopPaddingProbe(FragmentEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((NOP_TABLE, NOP_TABLE_16 + 44), (STREAM_TABLE + 0x40, STREAM_TABLE + 0x48)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(BACKEND_VTABLE + 0xB0, "2Q", MAXIMUM, WRITE)
        self.put(STREAM_TABLE + 0x40, "Q", STREAM_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.note_length, begin=WRITE, end=WRITE)

    def note_length(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BACKEND and uc.reg_read(UC_X86_REG_R9) == SUBTARGET
        self.nop_lengths.append(uc.reg_read(UC_X86_REG_R8))

    def initialize(self, align_primary, align_secondary):
        super().initialize(align_primary, align_secondary)
        self.put(FORMAT + 0x20, "I", self.architecture)
        self.put(CONTEXT + 0x408, "Q", BACKEND)
        self.put(SUBTARGET + 0xE0, "2Q", *self.features)

    def padding(self, rows, architecture, features, align):
        self.architecture, self.features, self.nop_lengths = architecture, features, []
        return self.emit((rows,), align_primary=align)[0]


def length_annotation(length):
    return IMMEDIATE, (8 << 56) | length


def compare(image):
    probe = NopPaddingProbe(image)
    totals = Counter(cases=0, native_padding_requests=0, explicit_nop_bytes=0, unannotated_nops=0,
                     zero_width_requests=0, truncated_lengths=0, multi_byte_prefixes=0, blocked_by_architecture=0)
    digest = hashlib.sha256()
    features = ((0, 0), (1 << 63, 0x1C0), (2, 0x1C0), (2, 0), (0, 0x82), (2, 0x180), (0, 0x100))
    for size, (feature, tuning), architecture, align in product(
        (0, 1, 4, 7, 9, 10, 11, 14, 15, 16, 23, 29, 31, 32, 33, 63), features, (0x25, 0x26, 3), (False, True),
    ):
        tag = length_annotation(size)
        long_tag = length_annotation((1 << 32) + size)
        extra_tag = (IMMEDIATE, (9 << 56) | 13)
        marker = (MARKER, 0)
        nop = ("NOOP", ())
        typed = ("NOOP", (marker, tag))
        combined = ("NOOP", (marker, extra_tag, long_tag, length_annotation(1)))
        wrong_annotation = ("NOOP", (marker, extra_tag))
        ret = ("RET64", (marker, length_annotation(0)))
        rows = ((4, 0, 1, (nop, typed, ret)), (8, 4, 0, (combined, wrong_annotation, ret)),
                (16, 0, 0, (typed,)))
        active = architecture in (0x25, 0x26)
        encoded = x86_nop_padding(size, feature, tuning).hex() if active else "90"
        return_code = "66c3" if feature & (1 << 63) else "c3"
        expected_codes = ("90" + encoded + return_code, encoded + "90" + return_code, encoded)
        sizes = tuple((len(code) // 2, alignment, limit) for code, (alignment, limit, _, _) in zip(expected_codes, rows, strict=True))
        end, positions = fragment_emission_offsets(sizes, align=align, prefix_size=1)
        labels, fragments = probe.padding(rows, architecture, (feature, tuning), align)
        recorded = (size, feature, tuning, architecture, align, labels, fragments, probe.nop_lengths)
        assert labels == (0, end, *positions), (recorded, end, positions)
        assert "".join(fragment[1] for fragment in fragments if len(fragment) == 2) == "cc" + "".join(expected_codes), recorded
        assert probe.nop_lengths == ([size] * 3 if active else [])
        totals.update(cases=1, native_padding_requests=len(probe.nop_lengths), explicit_nop_bytes=sum(probe.nop_lengths),
                      unannotated_nops=2, zero_width_requests=len(probe.nop_lengths) if size == 0 else 0,
                      truncated_lengths=active, multi_byte_prefixes=active and feature == 2 and tuning == 0x180 and size > 10,
                      blocked_by_architecture=not active)
        digest.update(json.dumps(recorded).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
