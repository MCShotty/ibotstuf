"""Compare Intel's normal writer fixups with the private image buffer model."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ

from ..reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_translation_metadata import TranslationMetadataProbe
from .audit_intel_x86_shortening import map_ranges


ENTRY, TABLE, END = 0xE1BA0, 0x1ECE1F0, 0xE2054
BASE, MASK = 0x140000000, (1 << 64) - 1
INITIAL = bytes((index * 19 + 1) & 255 for index in range(0x700))
RANGES = {
    "normal_writer_orders_fixups_before_thunk_worker": (0xC3936, 0xC3973),
    "apply_native_relocation_vectors": (ENTRY, END),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0xE1BCC], 1) == OPTIONS_GLOBAL
    assert rip_target(code[0xE1E09], 1) == TABLE
    offsets = struct.unpack("<6i", read_rva(image, TABLE, 24))
    switches = tuple(TABLE + offset for offset in offsets)
    assert switches == (0xE1EBF, 0xE2026, 0xE1E95, 0xE1E6B, 0xE1E6B, 0xE1E12)
    for site, operands in (
        (0xC3947, "0xe1ba0"), (0xC3966, "0xdad40"), (0xE1BD3, "r8, qword ptr [rax + 0x360]"),
        (0xE1DF2, "r11, qword ptr [rcx + 0xf0]"), (0xE1EEB, "rdi, qword ptr [rcx + 0xd8]"),
        (0xE1EA8, "r10, al"), (0xE1ED2, "r10, eax"), (0xE1F1F, "qword ptr [r11 + r10], r9"),
        (0xE1F7B, "dword ptr [r11 + r10], r9d"), (0xE2024, "eax, eax"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, switches


class RuntimeRelocationProbe(TranslationMetadataProbe):
    code_ranges = {**TranslationMetadataProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000)
        map_ranges(self.machine, image, ((TABLE, TABLE + 24),), UC_PROT_READ, reuse_pages=True)

    def apply(self, layout, trampolines, original, translated, *, static=0, exception=1, body=INITIAL):
        self.cursor, self.allocations = HEAP, {}
        self.machine.mem_write(WRITER, bytes(0x1A0))
        settings, static_option, exception_option = self.reserve(0x368), self.reserve(0x38), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", settings)
        self.put(settings + 0x358, "2Q", exception_option, static_option)
        self.put(static_option + 0x30, "B", static)
        self.put(exception_option + 0x30, "I", exception)
        storage = self.reserve(len(body))
        self.machine.mem_write(storage, body)
        self.put(WRITER + 0x20, "2Q", storage, storage + len(body))
        self.seed_relocations(0xF0, layout)
        self.seed_relocations(0xD8, trampolines)
        result = self.invoke_relocator(translated, original)
        return result, bytes(self.machine.mem_read(storage, len(body)))

    def invoke_relocator(self, translated, original):
        accepted = self.invoke(ENTRY, WRITER, translated, original) & 0xFF
        assert accepted in (0, 1)
        return bool(accepted)


def fixup(kind, target, position, addend=0):
    return (kind, 1, 0, target, 0x140, position, addend & MASK)


def cases():
    relative = (fixup(1, 0x250, 0x30, 5), fixup(3, 0x6A, 0x40, 1),
                fixup(4, 0x2A, 0x50, 0x100), fixup(5, 0x330, 0x60), fixup(6, 0x2341, 0x70, 0x1234))
    external = (fixup(0, 0x1000, 0x90, 9), fixup(1, 0x1100, 0xA0, 4))
    yield "empty", (), (), BASE, BASE
    for original, delta in product((BASE, 0xFFFFFFFFFFFFC000), (-0x10000, 0, 0x10000)):
        yield "mixed_vectors", relative, external, original, (original + delta) & MASK
    yield "absolute_address_wrap", (), (fixup(0, 0x200, 0xA0),), MASK - 15, BASE
    for kind, bit_size in ((1, 32), (3, 8), (6, 32)):
        limit = 1 << (bit_size - 1)
        for value in (-limit - 1, -limit, -limit + 1, limit - 1, limit, limit + 1):
            position = 0x190
            adjustment = -value - (0 if kind == 6 else position)
            yield "layout_displacement_bound", (fixup(kind, 0, position, adjustment),), (), BASE, BASE
    for kind, delta in product((4, 5), (-(1 << 31) - 1, -(1 << 31), (1 << 31) - 1, 1 << 31)):
        yield "layout_base_difference_bound", (fixup(kind, 0, 0x174),), (), BASE, BASE + delta
    for value in (-(1 << 31) - 1, -(1 << 31), (1 << 31) - 1, 1 << 31):
        yield "external_displacement_bound", (), (fixup(1, 0, 0x200, -0x200 - value),), BASE, BASE
    for invalid in (0, 2, 7):
        yield "unsupported_layout_kind", (relative[0], fixup(invalid, 0, 0x230), relative[1]), external, BASE, BASE
    yield "later_layout_overflow", (relative[0], fixup(3, 0x1000, 0x221), relative[1]), external, BASE, BASE
    yield "unsupported_external_kind", relative, (external[0], fixup(2, 0, 0x230), external[1]), BASE, BASE
    yield "overlapping_writes_follow_vector_order", (*relative, fixup(6, 7, 0x30, 0)), (
        fixup(0, 0x870, 0x30), fixup(1, 0x420, 0x34, 4),
    ), BASE, BASE + 0x100000


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges, switches = observe(dll, image)
    probe = RuntimeRelocationProbe(image)
    results = []
    for name, layout, trampolines, original, translated in cases():
        accepted, actual = probe.apply(layout, trampolines, original, translated)
        expected = bytearray(INITIAL)
        assert apply_runtime_relocations(expected, layout, trampolines, original, translated) == accepted
        assert actual == expected
        diffs = [(index, byte) for index, (before, byte) in enumerate(zip(INITIAL, actual, strict=True)) if before != byte]
        results.append(dict(case=name, layout=layout, trampolines=trampolines, original_base=original,
                            translated_base=translated, accepted=accepted, changed_bytes=diffs))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, layout_jump_table=switches, cases=results,
                comparison=dict(runs=len(results), accepted=sum(row["accepted"] for row in results),
                                relocation_rows=sum(len(row["layout"]) + len(row["trampolines"]) for row in results)),
                fixtures=["emulated writer buffers and relocation rows", "StaticBT clear and exception handling enabled"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
