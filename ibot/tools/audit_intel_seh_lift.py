"""Verify Intel's table-based SEH reader, scope validation and ownership."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_fh3_lift import DROP, PARENT, PARENT_SERVICE, PARENT_TABLE, READER, RANGES as SHARED_RANGES, vtable_entries
from .audit_intel_fh4_header import CONTEXT, IMAGE, IMAGE_SIZE, LANG_DATA, OUT, SOURCE, SP
from .audit_intel_fh4_lift import GS_DATA, HEAP, RETURN, FH4LiftProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


ADMIT, LIFT = 0xEB320, 0xEB630
SEH_READER, SEH_OBJECT, SEH_CONTROL, SEH_WRITER = 0x1EC4F98, 0x1EC5268, 0x1EC51D8, 0x1EC71A8
RANGES = {
    "validate_seh_scopes_and_load_gs_data": (ADMIT, 0xEB561),
    "lift_fixed_width_seh_records": (LIFT, 0xEB95A),
    "release_seh_scope_vector": (0xEBC60, 0xEBCF6),
    "free_seh_control_block": (0xA0890, 0xA08CB),
    "destroy_language_data": SHARED_RANGES["destroy_owned_fh3_object"],
    **{name: SHARED_RANGES[name] for name in ("shared_release", "delete_control_via_vtable")},
}
REJECTIONS = {
    0xEB4B6: b"!(table->Entries[i].FilterOrFinally.GetRawData() == 1 && table->Entries[i].LabelLPad.GetRawData() == 0)",
    0xEB4D8: b"table->Entries[i].LabelStart.ToPtr(image_base_address) >= reinterpret_cast<uint64_t*>(eh_info->begin)",
    0xEB4FA: b"table->Entries[i].LabelEnd.ToPtr(image_base_address) <= reinterpret_cast<uint64_t*>(eh_info->end)",
    0xEB51C: b"table->Entries[i].LabelEnd.ToPtr(image_base_address) > table->Entries[i].LabelStart.ToPtr(image_base_address)",
    0xEB53E: b"table->NumEntries > 0",
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    tables = (
        (SEH_READER, b".?AVTableSEH@EH@@", (ADMIT, LIFT)),
        (SEH_OBJECT, b".?AUSEHLSD@EH@@", (0xEBC60,)),
        (SEH_CONTROL, b".?AV?$_Ref_count_obj2@USEHLSD@EH@@@std@@", (0xEB2A0, 0xA0880, 0xA0890)),
        (SEH_WRITER, b".?AVSEHWriter@EH@@", (0x16FC10, 0x11F650, 0x11FA30, 0x120AB0, 0x120D60)),
    )
    base = image.OPTIONAL_HEADER.ImageBase
    for address, name, slots in tables:
        locator, = struct.unpack("<Q", read_rva(image, address - 8, 8))
        descriptor, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
        assert image.get_string_at_rva(descriptor + 16) == name
        assert vtable_entries(image, address, len(slots)) == slots
    for address, message in REJECTIONS.items():
        assert image.get_string_at_rva(rip_target(code[address], 1)) == message
    assert rip_target(code[0xEB68D], 1) == SEH_CONTROL and rip_target(code[0xEB6A6], 1) == SEH_OBJECT
    for site, operands in (
        (0xEB3B6, "r9d, 4"), (0xEB3C8, "dword ptr [rax + 8], 5"), (0xEB3EB, "qword ptr [rax + 8]"),
        (0xEB728, "rbx, 0x30"), (0xEB73A, "r12, 0x10"), (0xEB8FD, "edi, 5"), (0xEBC8C, "rcx, qword ptr [r8 + 0x28]"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return dict(ranges=ranges, tables={name.decode(): dict(vtable=address, methods=slots) for address, name, slots in tables})


class SEHLiftProbe(FH4LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        tables = ((SEH_READER, 2), (SEH_OBJECT, 1), (SEH_CONTROL, 3))
        map_ranges(self.machine, image, ((table, table + count * 8) for table, count in tables), UC_PROT_READ, reuse_pages=True)
        for table, count in tables:
            self.put(table, f"{count}Q", *vtable_entries(image, table, count))
        self.machine.mem_map(PARENT_SERVICE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(PARENT_SERVICE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.read_parent, begin=PARENT_SERVICE, end=PARENT_SERVICE)
        for address in REJECTIONS:
            self.machine.hook_add(UC_HOOK_CODE, self.stop_failure, begin=address, end=address)

    def read_parent(self, vm, _address, _size, _data):
        args = tuple(vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9))
        assert args[:3] == (PARENT, CONTEXT, SOURCE) and self.read(READER + 8, "I") == (1,)
        self.parent_flags.append(args[3])

    def prepare_seh(self, scopes, bounds, *, count=None):
        self.machine.mem_write(IMAGE, bytes(IMAGE_SIZE))
        self.put(LANG_DATA, "i", len(scopes) if count is None else count)
        for i, row in enumerate(scopes):
            self.put(LANG_DATA + 4 + i * 16, "4I", *row)
        self.put(LANG_DATA + 4 + 16 * len(scopes), "3I", *GS_DATA)
        self.put(CONTEXT + 0x88, "Q", IMAGE)
        self.put(SOURCE, "2Q8xQ", *(IMAGE + rva for rva in bounds), LANG_DATA)
        self.put(SOURCE + 0x30, "2Q", 0, 0)
        self.put(READER, "QI4xQ", SEH_READER, 0, PARENT)
        self.put(PARENT, "Q", PARENT_TABLE)
        self.put(PARENT_TABLE, "Q", PARENT_SERVICE)
        self.put(SP, "Q", RETURN)
        self.parent_flags = []
        self.cursor, self.allocations, self.released = HEAP, {}, 0

    def read_seh(self, *, gs, flags):
        self.put(SP, "Q", RETURN)
        if gs:
            assert not self.run(ADMIT, RETURN, READER, CONTEXT, SOURCE, flags)
            assert self.parent_flags == [flags | 4] and self.read(READER + 8, "I") == (5,)
            result = SOURCE + 0x30
        else:
            assert not self.run(LIFT, RETURN, READER, OUT, 1, IMAGE)
            assert self.machine.reg_read(x86.UC_X86_REG_RAX) == OUT
            result = OUT
        obj, control = self.read(result, "2Q")
        assert obj == control + 16 and self.allocations[control] == 0x58
        assert self.read(control, "3QI") == (SEH_CONTROL, 0x100000001, SEH_OBJECT, 5 if gs else 1)
        assert self.read(obj + 0x24, "B") == (gs,)
        if gs:
            assert self.read(obj + 0x18, "3I") == GS_DATA
        return obj, control

    def replay_seh(self, scopes, bounds, *, gs, flags, replace):
        self.prepare_seh(scopes, bounds)
        source = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        prior = set()
        if replace:
            previous = self.read_seh(gs=False, flags=0)
            prior = set(self.allocations)
            self.put(SOURCE + 0x30, "2Q", *previous)
        obj, control = self.read_seh(gs=gs, flags=flags)
        owned = {control}
        actual = tuple(self.read(row, "4I4Q") for row in self.vector(obj + 0x28, 48, owned))
        assert actual == tuple((*scope, 0, 0, 0, 0) for scope in scopes)
        assert self.allocations.keys() == owned and not self.allocations.keys() & prior
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert not self.allocations and self.read(control + 8, "2I") == (0, 0)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source
        return self.released


def compare(image):
    probe, totals, witnesses, digest = SEHLiftProbe(image), Counter(), [], hashlib.sha256()
    bounds = (0x300, 0x720)
    scopes = ((0x300, 0x720, 0, 0), (0x348, 0x414, 1, 0x580), (0x35C, 0x39C, 0x1000, 0), (0x3C4, 0x680, 0x2000, 0x6C0))
    for gs, flags, form in product((False, True), (0, 3, 9), (scopes[:1], scopes, scopes[::-1], scopes * 3, scopes * 5)):
        for replace in ((False, True) if gs else (False,)):
            released = probe.replay_seh(form, bounds, gs=gs, flags=flags, replace=replace)
            totals.update(replays=1, scopes=len(form), prior_objects_released=int(replace), allocations_released=released)
            witness = dict(gs=gs, flags=flags, replaced=replace, scopes=form, released_allocations=released)
            digest.update(repr(witness).encode("ascii"))
            if flags == 9 and len(form) == len(scopes):
                witnesses.append(witness)
    rejects = (
        ((), 0, 0xEB53E), ((), -1, 0xEB53E),
        (((0x2FF, 0x320, 0, 0),), 1, 0xEB4D8), (((0x300, 0x721, 0, 0),), 1, 0xEB4FA),
        (((0x330, 0x330, 0, 0),), 1, 0xEB51C), (((0x348, 0x340, 0, 0),), 1, 0xEB51C),
        (((0x320, 0x340, 1, 0),), 1, 0xEB4B6), ((scopes[0], (0x33C, 0x340, 1, 0)), 2, 0xEB4B6),
    )
    failures = []
    for rows, count, expected in rejects:
        probe.prepare_seh(rows, bounds, count=count)
        assert probe.run(ADMIT, RETURN, READER, CONTEXT, SOURCE, 0) == expected
        assert not probe.parent_flags and not probe.allocations and probe.read(SOURCE + 0x30, "2Q") == (0, 0)
        failures.append(dict(count=count, scopes=rows, rejection=REJECTIONS[expected].decode("ascii")))
    return dict(totals=dict(totals), witnesses=witnesses, failures=failures, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image),
                  fixtures=["synthetic source scope bounds and records, native SEH admission and lift",
                            "supplied enclosing handler-reader service for the GS path, native shared release"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
