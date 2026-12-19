"""Trace Intel's assignment of laid-out function extents into the thunk records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_thunk_emission import IMAGE_BYTES, ORIGIN
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_registry import ThunkRegistryProbe


ENTRY, DONE = 0x159FC8, 0x15A1CD
LAYOUT_ROW_SIZE, OFFSET_MASK = 0x58, 0xFFFFFFFF
RANGES = {"bind_laid_out_extents_to_existing_function_metadata": (ENTRY, DONE)}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x159FF0, "rdi, 0x58"), (0x15A01A, "0x11f020"), (0x15A044, "dword ptr [r8 + 0x20], eax"),
        (0x15A115, "rcx, rcx"), (0x15A122, "edx, dword ptr [r8 + 0x2b0]"),
        (0x15A12C, "edx, dword ptr [r8 + 0x2b8]"), (0x15A135, "dword ptr [rax + 0x38], edx"),
        (0x15A160, "dword ptr [rax + 0x40], edx"), (0x15A18F, "dword ptr [rax + 0x50], edx"),
        (0x15A1C0, "rcx, qword ptr [rcx + 0x28], 0x68"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ThunkLayoutProbe(ThunkRegistryProbe):
    code_ranges = {**ThunkRegistryProbe.code_ranges, **RANGES}

    def prepare_layout(self, native, index, rvas, layout_base, translated_base):
        self.cursor, self.allocations = HEAP, {}
        writer, controller = self.reserve(0x78), self.reserve(0x2C0)
        head = self.reserve((len(index) + 1) * 0x30)
        put_address_tree(self, head, index.items(), stride=0x30)
        records = self.reserve(len(native))
        self.machine.mem_write(records, bytes(native))
        self.put(writer + 0x50, "5Q", head, len(index), records, records + len(native), records + len(native))
        first = self.reserve(len(rvas) * LAYOUT_ROW_SIZE) if rvas else 0
        for row_index, rva in enumerate(rvas):
            function = self.reserve(0x68)
            self.put(function + 0x60, "Q", ORIGIN + rva)
            self.put(first + row_index * LAYOUT_ROW_SIZE, "Q", function)
        self.put(controller + 0x20, "3Q", writer, first, first + len(rvas) * LAYOUT_ROW_SIZE)
        self.put(controller + 0x90, "Q", ORIGIN)
        self.put(controller + 0x2B0, "2Q", layout_base, translated_base)
        self.put(FRAME + 0x3E0, "Q", controller)
        return controller, records, first

    def resolve_extents(self, records, expected):
        self.run_span(ENTRY, DONE)
        actual = self.machine.mem_read(records, len(expected))
        assert actual == expected
        layout = [[list(self.get(records + i * RECORD_SIZE + field, "2I")) for field in (0x38, 0x40, 0x50)]
                  for i in range(len(expected) // RECORD_SIZE)]
        return actual, layout

    def bind_extents(self, native, index, rows, layout_base, translated_base):
        _, records, first = self.prepare_layout(native, index, [rva for rva, _ in rows], layout_base, translated_base)
        expected = bytearray(native)
        writes = 0
        for row_index, (rva, extents) in enumerate(rows):
            row = first + row_index * LAYOUT_ROW_SIZE
            self.put(row + 0x20, "6Q", *(value for extent in extents for value in extent))
            for field, (start, size) in zip((0x38, 0x40, 0x50), extents, strict=True):
                if size:
                    offset = (layout_base + start - translated_base) & OFFSET_MASK
                    destination = index[rva] * RECORD_SIZE + field
                    struct.pack_into("<2I", expected, destination, offset, (offset + size) & OFFSET_MASK)
                    writes += 1
        actual, layout = self.resolve_extents(records, expected)
        return actual, layout, writes


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), ThunkLayoutProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    native = writer.machine.mem_read(begin, len(emitted) * RECORD_SIZE)
    index = writer.read_record_index()
    shuffled = (6, 2, 1, 4, 0, 3, 7, 5)
    ordinary = tuple((emitted[i][0], ((0x200 + i * 0x140, 17 + i), (0x1800 + i * 0x40, i),
                                      (0x2300 + i * 0x30, 0 if i % 2 else 13))) for i in shuffled)
    revised = ordinary + ((ordinary[0][0], ((0x950, 9), (0, 0), (0x2D00, 10))),)
    wrap = ((emitted[0][0], ((0xFFFFFFFF, 2), (0x100000000, 0x200000000), (0x100000002, 1))),)
    scenarios = (
        ("empty_layout", 0, (), False), ("all_extents", 0x1000, ordinary, True),
        ("overwrite_existing_offsets", 0x800, revised, True), ("unsigned_field_truncation", 0, wrap, False),
        ("layout_origin_precedes_translation", -0x801, wrap, False),
    )
    cases = []
    translated_base = ORIGIN + 0x80000
    for kind, (name, delta, rows, emit) in product((1, 2), scenarios):
        actual, layout, writes = loader.bind_extents(native, index, rows, translated_base + delta, translated_base)
        container = loader.frame_metadata(actual, emitted, 16, kind, 48)
        loader.load_function_vector(emitted, 4, native_records=actual)
        jumps = []
        if emit:
            registry = loader.create_registry()
            entries = loader.register(registry, [rva for rva, _ in emitted])
            ordered = [(*record, extents[0][0]) for record, extents in zip(emitted, layout, strict=True)]
            outcomes = loader.replay_thunks(ordered, translated_base, registry, entries, {}, write_ok=True)
            jumps = [row for row in outcomes if row["decision"] == "written"]
            assert len(jumps) == sum(thunk for _, thunk in emitted)
        cases.append(dict(identity_kind=kind, layout=name, layout_delta=delta, input_rows=len(rows),
                          metadata_sha256=container["metadata_sha256"], offsets=layout, pair_writes=writes, jumps=jumps))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, function_rvas=[rva for rva, _ in emitted], cases=cases,
                comparison=dict(files=len(cases), layout_rows=sum(case["input_rows"] for case in cases),
                                extent_pairs=sum(case["pair_writes"] for case in cases),
                                emitted_thunks=sum(len(case["jumps"]) for case in cases)),
                fixtures=["native thunk records and their original address index", "laid-out segment bases and lengths",
                          "simulated Cabinet and stream services and image buffer"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
