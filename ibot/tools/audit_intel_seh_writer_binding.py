"""Follow raw SEH scopes to the native writer's boundary and landing labels."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_fh3_lift import DROP, vtable_entries
from .audit_intel_fh3_writer_binding import FIND_INSTRUCTION, INSTRUCTIONS, LOOKUP_LABEL, RANGES as FH3_RANGES
from .audit_intel_fh4_header import FUNCTION, IMAGE, IMAGE_SIZE, OUT, SP
from .audit_intel_fh4_lift import RETURN
from .audit_intel_fh4_writer_binding import LABEL_TREE, LABELS, OWNER, WORK, WORK_SIZE, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_seh_lift import SEH_WRITER, SEHLiftProbe
from .audit_intel_x86_shortening import map_ranges


BIND, MISSING_END = 0x11F650, 0x11F722
RANGES = {
    "bind_native_seh_scope_labels": (BIND, 0x11F875),
    "find_instruction_by_offset": FH3_RANGES["find_instruction_by_offset"],
    "lookup_local_label": FH3_RANGES["lookup_local_label"],
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_entries(image, SEH_WRITER + 8, 1) == (BIND,)
    for site, operands in (
        (0x11F6E6, hex(LOOKUP_LABEL)), (0x11F6EE, "qword ptr [r14 + 0x10], rax"),
        (0x11F6FF, hex(FIND_INSTRUCTION)), (0x11F7D3, "rax, rcx"), (0x11F7F5, "esi, dword ptr [rax + 0x20]"),
        (0x11F805, hex(LOOKUP_LABEL)), (0x11F80B, "qword ptr [r14 + 0x18], rax"), (0x11F816, "0x11f6c0"),
        (0x11F6C1, "qword ptr [r14 + 0x28], rax"), (0x11F829, hex(LOOKUP_LABEL)),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class SEHBindingProbe(SEHLiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(WORK, WORK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_failure, begin=MISSING_END, end=MISSING_END)

    def load_bound_scopes(self, scopes, instruction_offsets, *, gs, start, size):
        source_scopes = tuple((start + begin, start + end, action, start + landing if landing else 0)
                              for begin, end, action, landing in scopes)
        self.prepare_seh(source_scopes, (start, start + size))
        obj, control = self.read_seh(gs=gs, flags=1)
        self.put(OUT, "2Q", obj, control)
        self.machine.mem_write(WORK, bytes(WORK_SIZE))
        self.put(WRITER, "Q40xQ", SEH_WRITER, IMAGE)
        self.put(OWNER + 0x2B, "B", 1)
        self.put(OWNER + 0x60, "2Q", IMAGE + start, size)
        labels = {offset: LABELS + i * 0x40 for i, offset in enumerate(instruction_offsets)}
        put_address_tree(self, LABEL_TREE, labels.items())
        put_address_tree(self, INSTRUCTIONS, ((offset, 0) for offset in instruction_offsets))
        self.put(OWNER + 0x2E0, "4Q", LABEL_TREE, len(labels), INSTRUCTIONS, len(instruction_offsets))

        source = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        self.put(SP, "Q", RETURN)
        failure = self.run(BIND, RETURN, WRITER, OWNER, OUT, 0)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source
        return obj, control, labels, source_scopes, failure

    def bind_scopes(self, scopes, instruction_offsets, *, gs, start, size, missing_end=False):
        obj, control, labels, source_scopes, failure = self.load_bound_scopes(scopes, instruction_offsets, gs=gs, start=start, size=size)
        if missing_end:
            assert failure == MISSING_END
            return failure
        assert not failure
        assert self.read(control + 8, "2I") == (1, 1)
        rows = self.vector(obj + 0x28, 48, set())
        assert len(rows) == len(scopes)
        bound = []
        for row, original, (begin, end, _action, landing) in zip(rows, source_scopes, scopes, strict=True):
            boundary = min(offset for offset in instruction_offsets if offset >= end)
            pad = landing or boundary
            assert self.read(row, "4I4Q") == (*original, labels[begin], labels[boundary], 0, labels[pad])
            bound.append((begin, boundary, pad))
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert not self.allocations
        return tuple(bound)


def compare(image):
    probe, totals, witnesses, digest = SEHBindingProbe(image), Counter(), [], hashlib.sha256()
    scopes = ((0, 60, 0, 0), (7, 31, 1, 48), (12, 59, 0x1800, 0), (12, 40, 0x2900, 55), (32, 55, 0x3800, 0))
    offsets = (0, 7, 12, 25, 32, 40, 48, 55, 63)
    for gs, size, start, records, code in product(
        (False, True), (64, 192), (FUNCTION, 0x3800), (scopes[:1], scopes, scopes[::-1]),
        (offsets, (*offsets[:-1], 59, 63), (*offsets[:-1], 60, 63)),
    ):
        rows = probe.bind_scopes(records, code, gs=gs, start=start, size=size)
        totals.update(replays=1, scopes=len(rows), next_instruction_ends=sum(row[1] != scope[1] for row, scope in zip(rows, records, strict=True)),
                      inherited_landing_labels=sum(scope[-1] == 0 for scope in records))
        witness = dict(gs=gs, size=size, source_rva=start, scopes=records, instruction_offsets=code, bound_offsets=rows)
        digest.update(repr(witness).encode("ascii"))
        if gs and start == FUNCTION and size == 64 and records == scopes:
            witnesses.append(witness)
    failure = probe.bind_scopes(((0, 64, 0, 0),), offsets, gs=True, start=FUNCTION, size=64, missing_end=True)
    return dict(totals=dict(totals), missing_end_diagnostic_rva=failure, witnesses=witnesses, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["seh-lift.json", "fh3-writer-binding.json"],
                  fixtures=["native SEH scope records and supplied ordered instruction and label trees"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
