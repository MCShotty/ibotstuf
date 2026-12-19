"""Replay original callsite and entry replacements on a private PE image."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

from .audit_intel_callsite_relocation import ORIGINAL_BASE, CallsiteRelocationProbe
from .audit_intel_callsite_relocation_queue import CallsiteQueueProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_static_exception_directory import IMAGE_STATE
from .audit_intel_static_image_emission import NT, SECTION_TABLE, StaticEmissionProbe, image_code, pe_fixture
from .audit_intel_thunk_emission import EMULATED_SOURCE, ORIGIN
from .audit_intel_thunk_function_records import RECORD_SIZE
from .audit_intel_x86_shortening import map_ranges


APPLY, COPIED, COPY = 0xDC88D, 0xDD781, 0xDD72A
TABLE, IMAGE_EPOCH = 0x1ECE1D4, 0x2250498
ACTUAL_BASE = ORIGIN - 0x1000
RANGES = {
    "copy_and_rebase_queued_addresses_then_apply_the_private_file_edits": (APPLY, COPIED),
    "replace_working_edit_vector_storage": (0xD9290, 0xD93D6),
    "release_the_completed_private_edit_vector": (0xB7700, 0xB7820),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0xDCEE6], 1) == TABLE
    assert rip_target(code[0xDD508], 1) == IMAGE_EPOCH
    assert rip_target(code[0xDD657], 1) == IMAGE_STATE
    for site, operands in (
        (0xDCA08, "rax, qword ptr [rsi + 0x18]"), (0xDCA52, "rbx, qword ptr [r12 + 0x28]"),
        (0xDCA5D, "r14, qword ptr [r12 + 0x30]"), (0xDCF24, "r9, qword ptr [rbp + 0x350]"),
        (0xDD0EF, "r14, qword ptr [rax + 0x48]"), (0xDD503, "qword ptr [rcx + 0x50], rax"),
        (0xDD711, "ecx, dword ptr [r9 + rdx*8 + 0x14]"), (COPY, "0x203ad0"), (0xDD77C, "0xb7700"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def raw_position(data, rva, length):
    count, = struct.unpack_from("<H", data, NT + 6)
    for i in range(count):
        size, address, raw_size, raw = struct.unpack_from("<4I", data, SECTION_TABLE + 40 * i + 8)
        if address <= rva < address + size:
            assert rva + length <= address + min(size, raw_size)
            return raw + rva - address
    raise ValueError("Fixture range must be backed by a private PE section")


class StaticReplacementProbe(CallsiteQueueProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (COPIED, COPIED + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, ((TABLE, TABLE + 28),), UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.record_copy, begin=COPY, end=COPY)

    def record_copy(self, vm, address, size, data):
        target, source, length = (vm.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert self.image_begin <= target <= self.image_end - length
        self.output_writes.append((target - self.image_begin, bytes(vm.mem_read(source, length))))

    def submit_thunk(self, registry, target):
        rva, offset = 0x158, 0x664
        record = self.reserve(RECORD_SIZE)
        row = self.seed(rva, b"", 1, 0, (offset, offset + 16, *([0] * 10)))
        self.machine.mem_write(record, bytes(row))
        self.put(FRAME + 0x150, "3Q", record, record + RECORD_SIZE, record + RECORD_SIZE)
        entries = self.register(registry, (rva,))
        outcomes = self.replay_thunks(((rva, 1, offset),), target, registry, entries, {}, write_ok=True)
        assert outcomes[0]["decision"] == "written"
        return rva

    def apply_static(self, image, rva, rows, thunk, extra, kind):
        target = ACTUAL_BASE + rva
        self.replay_calls(rows, target, kind, 0, False, 0)
        registry, = self.get(FRAME + 0x358, "Q")
        entry = self.submit_thunk(registry, target) if thunk else None
        queued = self.queue_rows()

        replacements = []
        if extra:
            if queued:
                replacements.append((0x1000 + next(iter(queued)) + 1, b"\x33\x44"))
            replacements.append((rva + 0x640, b"\x90\x90\x90"))
        vector = self.reserve(0x20 * len(replacements)) if replacements else 0
        storage = set()
        for i, (position, payload) in enumerate(replacements):
            pointer = self.reserve(len(payload))
            storage.add(pointer)
            self.machine.mem_write(pointer, payload)
            self.put(vector + 0x20 * i, "4Q", position, pointer, pointer + len(payload), pointer + len(payload))
        end = vector + 0x20 * len(replacements)
        self.put(registry + 0x48, "3Q", vector, end, end)

        self.image_begin, state = self.reserve(len(image)), self.reserve(0x40)
        self.image_end = self.image_begin + len(image)
        self.machine.mem_write(self.image_begin, image)
        self.put(state, "QI12xQ", self.image_begin, len(image), self.image_begin + NT)
        self.put(IMAGE_STATE, "Q", state)
        self.put(IMAGE_EPOCH, "I", 0)
        self.put(FRAME + 0x340, "Q", registry)
        self.put(FRAME + 0x350, "Q", ACTUAL_BASE)
        self.output_writes = []
        before = set(self.allocations)
        self.run_span(APPLY, COPIED, instruction_limit=800_000)

        assert self.queue_rows() == queued and self.get(registry + 0x48, "3Q") == (vector, vector, end)
        assert set(self.allocations) == before - storage
        expected = bytearray(image)
        all_writes = [(offset + 0x1000, bytes.fromhex(row[2])) for offset, row in queued.items()] + replacements
        raw_writes = []
        for address, payload in all_writes:
            offset = raw_position(image, address, len(payload))
            raw_writes.append((offset, payload))
            expected[offset:offset + len(payload)] = payload
        actual = bytes(self.machine.mem_read(self.image_begin, len(image)))
        assert actual == expected and self.output_writes == raw_writes
        return dict(queued_calls=len(queued) - int(thunk), queued_entry=entry, late_relative_edits=len(replacements),
                    destinations=[(rva, raw, data.hex()) for (rva, _), (raw, data) in zip(all_writes, raw_writes, strict=True)],
                    file_sha256=hashlib.sha256(actual).hexdigest())


def code_image(probe, sections):
    source, rva, raw = pe_fixture(sections, 0x1000, 0x400, b"")
    source[raw - 0x400:raw] = EMULATED_SOURCE[:0x400]
    probe.write_image(source, image_code(0x700), rva, raw, 0x400, 0x1000, False)
    cells, = probe.get(FRAME - 0x10, "Q")
    address, length = probe.get(cells, "QI")
    return bytes(probe.machine.mem_read(address, length)), rva


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe, emitter, producer = StaticReplacementProbe(image), StaticEmissionProbe(image), CallsiteRelocationProbe(image)
    functions = ((0x100, 0x560), (0x180, 0x510))
    decoded = tuple((0x200 + 7 * i, functions[i % 2][0], functions[i % 2][0]) for i in range(11))
    recorded = ((0x207, 0x180), (0x303, 0x100))
    producer.cursor, producer.allocations = HEAP, {}
    rows = producer.produce(functions, decoded, recorded, {0x100: 1, 0x180: 1},
                            output_base=ORIGINAL_BASE + 0x8000, prefix=())
    assert len(rows) == 13
    cases = []
    for sections in (1, 8):
        native, rva = code_image(emitter, sections)
        for selected, thunk, extra, kind in product(((), rows[:2], rows), (False, True), (False, True), (1, 2)):
            result = probe.apply_static(native, rva, selected, thunk, extra, kind)
            cases.append(dict(source_sections=sections, identity_kind=kind, call_rows=len(selected), **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(images=len(cases), writes=sum(len(row["destinations"]) for row in cases),
                                entry_jumps=sum(row["queued_entry"] is not None for row in cases),
                                late_relative_writes=sum(row["late_relative_edits"] for row in cases)),
                fixtures=["native static emission in emulator-owned PE buffers", "native callsite and entry queue rows",
                          "explicit image-relative late edits and simulated runtime memory services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
