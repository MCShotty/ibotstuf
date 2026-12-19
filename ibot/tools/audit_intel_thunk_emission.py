"""Replay Intel's native thunk selection and emission with an emulated image buffer."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RSP, UC_X86_REG_R13

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_rewrite_gate import MODULE_HANDLE, RewriteGateProbe


ENTRY, DONE = 0xDC456, 0xDC818
ORIGIN, IMAGE_BYTES = MODULE_HANDLE, 4096
EMULATED_SOURCE = bytes((index * 13 + 37) % 256 for index in range(IMAGE_BYTES))
SAVE, WRITE, END_DIAGNOSTIC = 0xDC64F, 0x10EB00, 0x941C0
RANGES = {
    "call_thunk_worker_from_original_image_writer": (0xC3E1D, 0xC3E45),
    "preserve_original_bytes_and_emit_entry_thunks": (ENTRY, DONE),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    diagnostic = rip_target(code[0xDC569], 1)
    assert image.get_string_at_rva(diagnostic) == b"Failed to thunk by direct jump method.\n"
    for site, operands in (
        (0xC3E37, "0xdad40"), (0xDC49D, "byte ptr [r15 + 0x30], 0"), (0xDC4EF, "qword ptr [rcx + 0x20], r9"),
        (0xDC4A4, "r9d, dword ptr [r15 + 8]"), (0xDC50B, "r14d, dword ptr [r15 + 0x38]"),
        (0xDC52D, "rcx, 0x7ffffffb"), (0xDC534, "0xdc5bd"), (0xDC5D0, "byte ptr [rbp + 0x1a0], 0xe9"),
        (0xDC5D7, "eax, -5"), (0xDC64F, "0x172c760"), (0xDC773, "0x10eb00"),
        (0xDC482, "byte ptr [rax + 0x30], cl"), (0xDC7FE, "xmmword ptr [rdx], xmm6"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ThunkEmissionProbe(RewriteGateProbe):
    code_ranges = {**RewriteGateProbe.code_ranges, **RANGES}
    writes_image_view = True

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(ORIGIN, IMAGE_BYTES, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.save_original, begin=SAVE, end=SAVE)
        for entry, callback in ((WRITE, self.write_thunk), (END_DIAGNOSTIC, self.end_thunk_log)):
            if not any(begin <= entry <= end for begin, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(entry & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(entry, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)

    def save_original(self, uc, address, size, data):
        _, source, length, _ = self.arguments()
        assert ORIGIN <= source <= ORIGIN + IMAGE_BYTES - 5 and length == 5

    def begin_diagnostic(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) == FRAME + 0x1F0:
            site, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
            self.thunk_logs.append({0xDC559: "out_of_range", 0xDC7A4: "write_failed"}[site])
            self.put(FRAME + 0x219, "B", 0)
        else:
            super().begin_diagnostic(uc, address, size, data)

    def end_thunk_log(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FRAME + 0x1F0

    def write_thunk(self, uc, address, size, data):
        stream, source, buffer, length = self.arguments()
        assert (stream, length) == (self.stream, 5) and ORIGIN <= source <= ORIGIN + IMAGE_BYTES - length
        assert self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "B") == (1,)
        patch = bytes(uc.mem_read(buffer, length))
        self.writes.append((source - ORIGIN, patch.hex()))
        if self.write_ok:
            uc.mem_write(source, patch)
        uc.reg_write(UC_X86_REG_RAX, int(self.write_ok))

    def write_succeeded(self, rva):
        return self.write_ok

    def emit(self, records, target_base, registry, *, write_ok, reuse_saved_bytes):
        context = self.reserve(0xC8)
        head = self.reserve((len(registry) + 1) * 0x30)
        entries, previous = {}, {}
        for rva, present in registry:
            row = self.reserve(0x38) if present else 0
            entries[rva] = row
            if row and reuse_saved_bytes:
                old = self.reserve(3)
                self.machine.mem_write(old, b"old")
                self.put(row + 0x10, "3Q", old, old + 3, old + 3)
                previous[rva] = old
        put_address_tree(self, head, ((ORIGIN + rva, row) for rva, row in entries.items()), stride=0x30)
        self.put(context + 0x20, "Q", head)
        self.put(context + 0x60, "Q", context + 0x80)
        return self.replay_thunks(records, target_base, context, entries, previous, write_ok=write_ok)

    def replay_thunks(self, records, target_base, context, entries, previous, *, write_ok):
        self.machine.mem_write(ORIGIN, EMULATED_SOURCE)
        self.writes, self.thunk_logs, self.write_ok = [], [], write_ok
        self.stream, = self.get(context + 0x60, "Q")
        self.put(FRAME + 0x340, "Q", FRAME + 0xF0)
        self.put(FRAME + 0x128, "Q", target_base)
        self.put(FRAME + 0x350, "2Q", ORIGIN, context)
        self.run_span(ENTRY, DONE, ((UC_X86_REG_R13, FRAME + 0xF0),))

        expected_writes, logs, changed = [], [], bytearray(EMULATED_SOURCE)
        rows, updated = [], set()
        for rva, thunk, translated in records:
            row = entries.get(rva)
            target = target_base + translated
            distance = target - (ORIGIN + rva)
            if not thunk or not row:
                rows.append(dict(rva=rva, decision="flag_clear" if not thunk else "missing_entry"))
                continue
            if abs(distance) >= 0x7FFFFFFB:
                assert self.get(row + 0x30, "B") == (0,)
                logs.append("out_of_range")
                rows.append(dict(rva=rva, distance=distance, decision="out_of_range"))
                continue
            updated.add(rva)
            patch = struct.pack("<Bi", 0xE9, distance - 5)
            expected_writes.append((rva, patch.hex()))
            accepted = self.write_succeeded(rva)
            if accepted and self.writes_image_view:
                changed[rva:rva + 5] = patch
            if not accepted:
                logs.append("write_failed")
            start, end, limit = self.get(row + 0x10, "3Q")
            assert limit == start + 5 and end == (limit if accepted else start)
            assert self.get(row, "2Q") == ((ORIGIN + rva, target) if accepted else (0, 0))
            assert self.get(row + 0x28, "I4xB") == (int(accepted), int(accepted))
            saved = EMULATED_SOURCE[rva:rva + 5]
            assert bytes(self.machine.mem_read(start, 5)) == saved
            rows.append(dict(rva=rva, distance=distance, bytes=patch.hex(), original=saved.hex(),
                             decision="written" if accepted else "write_failed"))
        for rva, row in entries.items():
            if row and rva not in updated:
                assert self.get(row, "2Q") == (0, 0)
                assert self.get(row + 0x10, "Q")[0] == previous.get(rva, 0)
            if rva in previous:
                assert (previous[rva] in self.allocations) == (rva not in updated)
        assert self.writes == expected_writes and self.thunk_logs == logs
        assert bytes(self.machine.mem_read(ORIGIN, IMAGE_BYTES)) == changed
        return rows


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), ThunkEmissionProbe(image)
    emitted = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    source = writer.machine.mem_read(begin, len(emitted) * RECORD_SIZE)
    rows = tuple((rva, thunk, 0x2000 + index * 0x200) for index, (rva, thunk) in enumerate(emitted))
    for index, (_, _, translated) in enumerate(rows):
        struct.pack_into("<I", source, index * RECORD_SIZE + 0x38, translated)
    registry = tuple((rva, True) for rva, _, _ in rows)
    partial = ((rows[0][0] + 1, True), (rows[5][0], False), (rows[6][0], True))
    scenarios = [
        ("available_entries", 0x100000, registry, True, False),
        ("empty_registry", 0x100000, (), True, False),
        ("sparse_registry", 0x100000, partial, True, False),
        ("replace_saved_bytes", 0x100000, registry, True, True),
        ("write_declined", 0x100000, registry, False, True),
    ]
    for distance in (-0x7FFFFFFB, -0x7FFFFFFA, -1, 0, 1, 0x7FFFFFFA, 0x7FFFFFFB):
        scenarios.append(("first_record_distance", distance, registry, True, False))
    cases = []
    for kind, (scenario, distance, entries, write_ok, reuse) in product((1, 2), scenarios):
        container = loader.frame_metadata(source, emitted, 16, kind, 48)
        loader.load_function_vector(emitted, 4, native_records=source)
        assert loader.check_rewrite(emitted, IMAGE_BYTES)["handed_off"]
        first_rva, _, first_translated = rows[0]
        target_base = ORIGIN + distance + first_rva - first_translated
        results = loader.emit(rows, target_base, entries, write_ok=write_ok, reuse_saved_bytes=reuse)
        cases.append(dict(identity_kind=kind, scenario=scenario, first_distance=distance,
                          target_base=target_base, metadata_sha256=container["metadata_sha256"], records=results))
    decisions = [row["decision"] for case in cases for row in case["records"]]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(files=len(cases), decisions=len(decisions), emitted=decisions.count("written"),
                                range_rejections=decisions.count("out_of_range"), write_failures=decisions.count("write_failed")),
                fixtures=["recovered native records with supplied translated offsets",
                          "image writer's original and translated bases and thunk registry supplied by the harness",
                          "runtime copies, logging, and writes to an emulated image buffer"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
