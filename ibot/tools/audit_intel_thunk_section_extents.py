"""Trace native layout-region routing into function metadata in an emulated image."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_R13

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_thunk_emission import ORIGIN
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_layout_offsets import LAYOUT_ROW_SIZE, OFFSET_MASK, ThunkLayoutProbe


ASSIGN = 0x142F70
SPECIAL, CONTINUE = 0x15776F, 0x157877
RANGES = {
    "assign_region_by_layout_object": (ASSIGN, 0x14306B),
    "get_layout_index_entry": (0x141110, 0x141441),
    "record_special_region_on_first_layout_row": (SPECIAL, 0x15778A),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x142F86, "rax, qword ptr [rcx + 0x40]"), (0x142FCA, "rbx, qword ptr [rcx + 0x50]"),
        (0x143012, "0x14305f"), (0x143019, "al"), (0x143031, "0x141110"),
        (0x143049, "qword ptr [rax + rcx + 0x30], rdi"), (0x143055, "qword ptr [rax + rcx + 0x20], rdi"),
        (0x15776F, "rax, qword ptr [rdi + 0x28]"), (0x157781, "qword ptr [rax + 0x48], r13"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class SectionExtentProbe(ThunkLayoutProbe):
    code_ranges = {**ThunkLayoutProbe.code_ranges, **RANGES}

    def assign_regions(self, native, index, rvas, indexes, calls, special, layout_base, translated_base):
        controller, records, first = self.prepare_layout(native, index, rvas, layout_base, translated_base)
        for field, mapping in zip((0x40, 0x50), indexes, strict=True):
            head = self.reserve((len(mapping) + 1) * 0x30)
            put_address_tree(self, head, mapping.items(), stride=0x30)
            self.put(controller + field, "2Q", head, len(mapping))
        first_index, second_index = indexes
        expected_regions = [[(0, 0), (0, 0), (0, 0)] for _ in rvas]
        decisions = []
        before = set(self.allocations)

        def check_regions():
            for position, regions in enumerate(expected_regions):
                assert self.get(first + position * LAYOUT_ROW_SIZE + 0x20, "6Q") == tuple(
                    value for region in regions for value in region
                )

        for key, start, stop in calls:
            if key in second_index:
                selected = (second_index[key], 1)
            elif key in first_index:
                selected = (first_index[key], 0)
            else:
                selected = None
            self.invoke(ASSIGN, controller, key, stop, start)
            if selected is not None:
                row, region = selected
                expected_regions[row][region] = (start, stop - start)
            check_regions()
            decisions.append(dict(key=key, begin=start, end=stop, destination=selected))
        assert set(self.allocations) == before
        if special is not None:
            start, stop = special
            self.put(FRAME + 0x280, "Q", start)
            self.run_span(SPECIAL, CONTINUE, ((UC_X86_REG_RDI, controller), (UC_X86_REG_R13, stop)))
            expected_regions[0][2] = (start, stop - start)
            check_regions()

        expected = bytearray(native)
        for rva, regions in zip(rvas, expected_regions, strict=True):
            for field, (start, size) in zip((0x38, 0x40, 0x50), regions, strict=True):
                if size:
                    relative = (layout_base + start - translated_base) & OFFSET_MASK
                    struct.pack_into("<2I", expected, index[rva] * RECORD_SIZE + field,
                                     relative, (relative + size) & OFFSET_MASK)
        result, layout = self.resolve_extents(records, expected)
        return result, layout, decisions


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), SectionExtentProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    source = writer.machine.mem_read(begin, len(emitted) * RECORD_SIZE)
    index = writer.read_record_index()
    rvas = [emitted[i][0] for i in (6, 1, 2, 5, 4, 0, 7, 3)]
    large_key = 0x8000000000002000
    indexes = ({0x1000: 2, 0x3000: 5, large_key: 3}, {0x3000: 1, 0x5000: 6, large_key: 4})
    calls = ((0x1000, 0x10, 0x50), (0x1001, 0x60, 0x70), (0x2999, 0x80, 0x90),
             (0x3000, 0x110, 0x120), (0x5000, 0x210, 0x230), (0x5001, 0x240, 0x250),
             (large_key - 1, 0x340, 0x370), (large_key, 0x380, 0x3B0), (large_key + 1, 0x400, 0x410),
             (0x3000, 0x440, 0x490), (0x1000, 0x590, 0x590), (0, 0x760, 0x780))
    scenarios = (
        (indexes, None), (indexes, (0x810, 0x850)), ((indexes[0], {}), None),
        (({}, indexes[1]), (0x910, 0x910)), (({0: 7}, {}), None),
    )
    results = []
    translation = ORIGIN + 0x90000
    for kind, (membership, special) in product((1, 2), scenarios):
        native, layout, decisions = loader.assign_regions(source, index, rvas, membership, calls, special,
                                                           translation + 0x1000, translation)
        container = loader.frame_metadata(native, emitted, 16, kind, 48)
        loader.load_function_vector(emitted, 4, native_records=native)
        results.append(dict(identity_kind=kind, indexed_rvas=rvas, indexes=membership, special=special,
                            layout=layout, metadata_sha256=container["metadata_sha256"], decisions=decisions))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(files=len(results), region_calls=sum(len(case["decisions"]) for case in results),
                                routed=sum(row["destination"] is not None for case in results for row in case["decisions"]),
                                special_regions=sum(case["special"] is not None for case in results)),
                fixtures=["two writer layout indexes and original function order", "section boundaries and translated base",
                          "native metadata and loader with simulated Cabinet and file services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
