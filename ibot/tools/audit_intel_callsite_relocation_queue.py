"""Follow native callsite relocations into Intel's emulated replacement queue."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RCX, UC_X86_REG_RSP

from ..reference.translation_metadata import callsite_relocations
from .audit_intel_callsite_relocation import ORIGINAL_BASE, CallsiteRelocationProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_emission import EMULATED_SOURCE, IMAGE_BYTES, ORIGIN
from .audit_intel_thunk_replacement_queue import ReplacementQueueProbe
from .audit_intel_translation_image_loader import ImageVectors, TranslationImageLoaderProbe


START, DONE = 0xDBE2B, 0xDC456
DIAGNOSTIC_RETURN, QUEUE_RETURN = 0xDBF08, 0xDBEA1
RANGES = {
    "save_original_callsite_words_and_submit_displacements": (START, DONE),
    "release_temporary_saved_bytes": (0xD9130, 0xD9250),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    diagnostic = image.get_string_at_rva(rip_target(code[0xDBF5A], 1))
    for site, operands in (
        (0xDBE2C, "rcx, qword ptr [r13 + 0xc0]"), (0xDBE92, "rdx, rsi"), (0xDBE9C, "0x10eb00"),
        (0xDBEC6, "rsi, qword ptr [rbp + 0x350]"), (0xDBED8, "rcx, rsi"), (0xDBEDB, "rax, rcx"),
        (0xDBEE8, "rcx, rax"), (0xDBEEB, "0xdbfb1"), (0xDBF8E, "rax, qword ptr [rbp + 0x348]"),
        (0xDBFEF, "edx, dword ptr [rsi]"), (0xDC063, "qword ptr [rax + 0x38], r15"),
        (0xDC408, "0xd9130"), (0xDBE87, "byte ptr [rsp + 0x20], 0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, diagnostic.decode("ascii")


class CallsiteQueueProbe(ReplacementQueueProbe, TranslationImageLoaderProbe):
    code_ranges = {**ReplacementQueueProbe.code_ranges, **TranslationImageLoaderProbe.code_ranges, **RANGES}

    def write_thunk(self, vm, address, size, data):
        if self.get(vm.reg_read(UC_X86_REG_RSP), "Q") != (QUEUE_RETURN,):
            super().write_thunk(vm, address, size, data)
            return
        stream, source, buffer, length = self.arguments()
        assert (stream, length) == (self.stream, 4) and ORIGIN <= source <= ORIGIN + IMAGE_BYTES - length
        assert self.get(vm.reg_read(UC_X86_REG_RSP) + 0x28, "B") == (0,)
        self.submitted_words.append((source - ORIGIN, bytes(vm.mem_read(buffer, length))))

    def begin_diagnostic(self, vm, address, size, data):
        if self.get(vm.reg_read(UC_X86_REG_RSP), "Q") != (DIAGNOSTIC_RETURN,):
            super().begin_diagnostic(vm, address, size, data)
            return
        assert vm.reg_read(UC_X86_REG_RCX) == FRAME + 0x1F0
        self.range_diagnostics += 1
        self.put(FRAME + 0x219, "B", 0)

    def replay_calls(self, rows, target_base, kind, previous, duplicates, waits):
        self.vectors = ImageVectors(b"", {}, ((), (), ()), ((), (), rows), ())
        frame = self.frame_metadata(b"", [], 16, kind, 48)
        writer, _ = self.load([], b"", 0)
        registry = self.create_registry()
        original = self.reserve(0x20 * previous) if previous else 0
        if previous:
            word = self.reserve(4)
            self.machine.mem_write(word, b"prev")
            self.put(original, "4Q", ORIGIN + 0x80, word, word + 4, word + 4)
        end = original + (0x20 if previous else 0)
        self.put(registry + 0x30, "3Q", original, end, original + 0x20 * previous)
        initial = {row[5]: b"first" for row in rows[:1]} if duplicates else {}
        self.prepare_queue(registry, initial, waits)
        self.machine.mem_write(ORIGIN, EMULATED_SOURCE)
        self.put(FRAME + 0x340, "Q", writer)
        self.put(FRAME + 0x128, "Q", target_base)
        self.put(FRAME + 0x350, "2Q", ORIGIN, registry)
        self.submitted_words, self.range_diagnostics = [], 0
        before = set(self.allocations)
        self.run_span(START, DONE, ((UC_X86_REG_R13, writer),))

        expected, saved = [], [(0x80, b"prev")] if previous else []
        rejected, overflows = [], 0
        queue = {position: (data.hex(), 0) for position, data in initial.items()}
        for _, _, _, target, _, position, addend in rows:
            displacement = target_base + target - (ORIGIN + position + addend)
            overflows += not -(1 << 31) <= displacement < (1 << 31)
            patch = struct.pack("<I", displacement & 0xFFFFFFFF)
            expected.append((position, patch))
            saved.append((position, EMULATED_SOURCE[position:position + 4]))
            if position in queue:
                rejected.append(position)
            else:
                queue[position] = (patch.hex(), 0)
        assert self.submitted_words == expected and self.range_diagnostics == overflows
        assert self.lock_calls == len(rows) + len(initial) and self.wait_calls == waits and not self.queue_locked
        actual_queue = self.queue_rows()
        assert {position: row[2:] for position, row in actual_queue.items()} == queue
        assert all(actual_queue[position] == row for position, row in self.original_queue.items())

        begin, end, limit = self.get(registry + 0x30, "3Q")
        assert (end - begin) == 0x20 * len(saved) and end <= limit
        freed = {original} if original and begin != original else set()
        owned = {begin} if begin and begin != original else set()
        for i, (position, data) in enumerate(saved):
            address, first, last, capacity = self.get(begin + 0x20 * i, "4Q")
            assert address == ORIGIN + position and last == capacity == first + 4
            assert self.allocations[first] == 4 and bytes(self.machine.mem_read(first, 4)) == data
            if not previous or i:
                owned.add(first)
        owned.update(pointer for position, row in actual_queue.items() if position not in initial for pointer in row[:2])
        assert set(self.allocations) == (before - freed) | owned
        assert bytes(self.machine.mem_read(ORIGIN, IMAGE_BYTES)) == EMULATED_SOURCE
        return dict(metadata_sha256=frame["metadata_sha256"], old_vector_capacity=previous, target_delta=target_base - ORIGIN,
                    submitted=[(position, data.hex()) for position, data in expected], duplicates=rejected,
                    saved_words=len(saved), range_diagnostics=overflows, waits=waits)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges, diagnostic = observe(dll, image)
    producer, probe = CallsiteRelocationProbe(image), CallsiteQueueProbe(image)
    functions = ((0x100, 0x4000), (0x180, 0x5000), (0x220, 0x5200))
    decoded = ((0x310, 0x100, 0x100), (0x320, 0x180, 0x180), (0x340, 0x180, 0x220), (0x360, 0x220, 0x220))
    recorded = ((0x310, 0x100), (0x38C, 0x100), (0x3AC, 0x180), (0x3C8, 0x220))
    flags = {0x100: 1, 0x180: 0, 0x220: 1}
    producer.cursor, producer.allocations = HEAP, {}
    rows = producer.produce(functions, decoded, recorded, flags, output_base=ORIGINAL_BASE + 0x100000, prefix=())
    assert rows == callsite_relocations(functions, decoded, recorded, {0x100, 0x220})
    cases = []
    for kind, previous, duplicates in product((1, 2), (0, 1, 12), (False, True)):
        result = probe.replay_calls(rows, ORIGIN + 0x100000, kind, previous, duplicates, 1 if duplicates else 0)
        cases.append(dict(case="native_producer_rows", identity_kind=kind, **result))
    single = rows[:1]
    _, _, _, target, _, position, addend = single[0]
    for displacement in (-(1 << 31) - 1, -(1 << 31), (1 << 31) - 1, 1 << 31):
        base = ORIGIN + position + addend - target + displacement
        cases.append(dict(case="signed_range_boundary", identity_kind=1, **probe.replay_calls(single, base, 1, 0, False, 0)))
    cases.append(dict(case="empty_vector", identity_kind=2, **probe.replay_calls((), ORIGIN, 2, 1, False, 0)))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, diagnostic=diagnostic, producer_rows=rows, cases=cases,
                comparison=dict(files=len(cases), submitted=sum(len(row["submitted"]) for row in cases),
                                duplicates=sum(len(row["duplicates"]) for row in cases),
                                range_diagnostics=sum(row["range_diagnostics"] for row in cases)),
                fixtures=["native producer output and signed displacement controls", "synthetic original image bytes",
                          "emulated replacement queue and services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
