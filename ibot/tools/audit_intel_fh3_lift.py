"""Recover the pinned FH3 reader's admission, raw records and owned lifetime."""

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

from .audit_intel_fh4_header import CONTEXT, FN_INFO, IMAGE, IMAGE_SIZE, IP_MAP, LANG_DATA, OUT, SCRATCH, SOURCE, SP, TRY_MAP, UNWIND
from .audit_intel_fh4_lift import GS_DATA, HANDLERS, HEAP, RETURN, FH4LiftProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


ADMIT, LIFT, REJECT = 0xEC610, 0xEC810, 0xEC71E
DROP = 0x9E6E0
READER_VTABLE, FH3_OBJECT, FH3_CONTROL, WRITER_VTABLE = 0x1EC4FB8, 0x1EC5398, 0x1EC5308, 0x1EC7598
RANGES = {
    "recognize_fh3_magic_and_load_gs_metadata": (ADMIT, 0xEC741),
    "lift_fh3_tables": (LIFT, 0xED4E9),
    "release_temporary_try_graph": (0xEE230, 0xEE32C),
    "release_owned_try_and_handler_vectors": (0xEE000, 0xEE0E7),
    "release_fh3_language_data": (0xEE4B0, 0xEE5AE),
    "shared_release": (DROP, 0x9E714),
    "destroy_owned_fh3_object": (0xEB2A0, 0xEB2B0),
    "delete_control_via_vtable": (0xA0880, 0xA088F),
    "free_fh3_control_block": (0xEE6B0, 0xEE6EB),
}
PARENT_SERVICE = 0x4000000
READER, PARENT, PARENT_TABLE = (SCRATCH + offset for offset in (0x500, 0x580, 0x5C0))
MAGIC = 0x19930522


def vtable_entries(image, pointer, count):
    base = image.OPTIONAL_HEADER.ImageBase
    return tuple(address - base for address in struct.unpack(f"<{count}Q", read_rva(image, pointer, count * 8)))


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    tables = (
        (READER_VTABLE, b".?AVCXXFH3@EH@@", (ADMIT, LIFT)),
        (FH3_OBJECT, b".?AUFH3LSD@EH@@", (0xEE4B0,)),
        (FH3_CONTROL, b".?AV?$_Ref_count_obj2@UFH3LSD@EH@@@std@@", (0xEB2A0, 0xA0880, 0xEE6B0)),
        (WRITER_VTABLE, b".?AVFH3Writer@EH@@", (0x16FC10, 0x127E50, 0x128270, 0x1283C0, 0x128B60)),
    )
    base = image.OPTIONAL_HEADER.ImageBase
    for address, name, slots in tables:
        locator, = struct.unpack("<Q", read_rva(image, address - 8, 8))
        descriptor, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
        assert image.get_string_at_rva(descriptor + 16) == name
        assert vtable_entries(image, address, len(slots)) == slots
    assert rip_target(code[0xEC897], 1) == FH3_CONTROL and rip_target(code[0xEC8B6], 1) == FH3_OBJECT
    for site, operands in (
        (0xEC63B, "r8d, 0x1fffffff"), (0xEC649, f"r8d, {MAGIC:#x}"), (0xEC677, "qword ptr [rax]"),
        (0xEC67D, "dword ptr [rax + 8], 6"), (0xEC6A0, "qword ptr [rax + 8]"),
        (0xECB15, "qword ptr [r12 + 0x60], r14"), (0xECBB5, "0xecb8a"), (0xECBBE, "0xecb8a"),
        (0xECE11, "r15, 0x38"), (0xED41F, "0xee230"), (0xED486, "dword ptr [rbp + 0xac], 6"),
        (0xEE53B, "0xee000"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return dict(ranges=ranges, tables={name.decode(): dict(vtable=address, methods=slots) for address, name, slots in tables})


class FH3LiftProbe(FH4LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        vtables = ((READER_VTABLE, 2), (FH3_OBJECT, 1), (FH3_CONTROL, 3))
        map_ranges(self.machine, image, ((table, table + count * 8) for table, count in vtables), UC_PROT_READ, reuse_pages=True)
        for table, count in vtables:
            self.put(table, f"{count}Q", *vtable_entries(image, table, count))
        self.machine.mem_map(PARENT_SERVICE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(PARENT_SERVICE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.read_parent, begin=PARENT_SERVICE, end=PARENT_SERVICE)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_failure, begin=REJECT, end=REJECT)

    def read_parent(self, vm, _address, _size, _data):
        args = tuple(vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9))
        assert args[:3] == (PARENT, CONTEXT, SOURCE) and self.read(READER + 8, "I") == (2,)
        self.parent_flags.append(args[3])

    def prepare_fh3(self, magic, unwind, tries, ips, bounds):
        self.machine.mem_write(IMAGE, bytes(IMAGE_SIZE))
        header = (magic, len(unwind), UNWIND if unwind else 0, len(tries), TRY_MAP if tries else 0,
                  len(ips), IP_MAP if ips else 0, -16, 0, 1)
        self.put(IMAGE + FN_INFO, "7Ii2I", *header)
        for index, row in enumerate(unwind):
            self.put(IMAGE + UNWIND + index * 8, "iI", *row)
        for index, row in enumerate(ips):
            self.put(IMAGE + IP_MAP + index * 8, "Ii", *row)
        for index, (low, high, catch_high, catches) in enumerate(tries):
            handler_list = HANDLERS + index * 0x100 if catches else 0
            self.put(IMAGE + TRY_MAP + index * 20, "3i2I", low, high, catch_high, len(catches), handler_list)
            for i, row in enumerate(catches):
                self.put(IMAGE + handler_list + i * 20, "IIiIi", *row)
        self.put(CONTEXT + 0x88, "Q", IMAGE)
        self.put(SOURCE, "2Q8xQ", *(IMAGE + rva for rva in bounds), LANG_DATA)
        self.put(SOURCE + 0x30, "2Q", 0, 0)
        self.put(LANG_DATA, "4I", FN_INFO, *GS_DATA)
        self.put(READER, "QI4xQ", READER_VTABLE, 0, PARENT)
        self.put(PARENT, "Q", PARENT_TABLE)
        self.put(PARENT_TABLE, "Q", PARENT_SERVICE)
        self.put(SP, "Q", RETURN)
        self.parent_flags = []
        self.cursor, self.allocations, self.released = HEAP, {}, 0
        return header

    def read_fh3(self, *, gs, flags):
        if gs:
            assert not self.run(ADMIT, RETURN, READER, CONTEXT, SOURCE, flags, instruction_limit=120_000)
            assert self.parent_flags == [flags | 2] and self.read(READER + 8, "I") == (6,)
            result = SOURCE + 0x30
        else:
            assert not self.run(LIFT, RETURN, READER, OUT, 2, IMAGE, instruction_limit=120_000)
            assert self.machine.reg_read(x86.UC_X86_REG_RAX) == OUT
            result = OUT
        obj, control = self.read(result, "2Q")
        assert control == HEAP and obj == HEAP + 16 and self.allocations[control] == 0xB0
        assert self.read(control, "3QI") == (FH3_CONTROL, 0x100000001, FH3_OBJECT, 6 if gs else 2)
        assert self.read(obj + 0x24, "B") == (gs,)
        if gs:
            assert self.read(obj + 0x18, "3I") == GS_DATA
        return obj, control

    def lift_fh3(self, magic, unwind, tries, ips, bounds, *, gs, flags):
        header = self.prepare_fh3(magic, unwind, tries, ips, bounds)
        source = bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE))
        obj, control = self.read_fh3(gs=gs, flags=flags)
        assert self.read(obj + 0x28, "7Ii2I") == header

        owned = {control}
        expanded_unwind = tuple(self.read(row, "iIQ") for row in self.vector(obj + 0x50, 16, owned))
        assert expanded_unwind == tuple((*row, 0) for row in unwind)
        expanded_ip = tuple(self.read(row, "IiQ") for row in self.vector(obj + 0x80, 16, owned))
        assert expanded_ip == tuple((rva, state, 0) for rva, state in ips if bounds[0] <= rva < bounds[1])
        expanded_tries = []
        actual_tries = self.vector(obj + 0x68, 48, owned)
        for index, ((low, high, catch_high, catches), row) in enumerate(zip(tries, actual_tries, strict=True)):
            payload = self.read(row, "3i2I")
            assert payload == (low, high, catch_high, len(catches), HANDLERS + index * 0x100 if catches else 0)
            actual_catches = tuple(self.read(catch, "IIiIi4x4Q") for catch in self.vector(row + 0x18, 56, owned))
            assert actual_catches == tuple((*catch, 0, 0, 0, 0) for catch in catches)
            expanded_tries.append((payload, actual_catches))
        assert self.allocations.keys() == owned
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0, instruction_limit=100_000)
        assert not self.allocations and self.read(control + 8, "2I") == (0, 0)
        assert bytes(self.machine.mem_read(IMAGE, IMAGE_SIZE)) == source
        return dict(unwind=expanded_unwind, tries=expanded_tries, ip=expanded_ip, released_allocations=self.released)


def compare(image):
    probe, totals, witnesses, digest = FH3LiftProbe(image), Counter(), [], hashlib.sha256()
    unwind_rows = ((-1, 0), (0, 0x1800), (1, 0), (0, 0x1808), (3, 0))
    catches = ((0, 0, 0, 0x1600, 0), (7, 0x4800, -32, 0x1700, 0x40), (0x40, 0x4900, 32, 0x1708, -8))
    tries = ((0, 1, 2, ()), (1, 2, 3, catches), (2, 4, 5, catches[:1]))
    ips = ((0x5FF, 4), (0x600, -1), (0x602, 1), (0x602, 3), (0x605, 2), (0x6A0, 0), (0x6A1, -1))
    for gs, high, actions, handlers, ip, bounds in product(
        (False, True), (0, 1, 4, 7), ((), unwind_rows), ((), tries), ((), ips, ips[::-1]), ((0x600, 0x6A0), (0x602, 0x602)),
    ):
        magic = MAGIC | (high << 29)
        result = probe.lift_fh3(magic, actions, handlers, ip, bounds, gs=gs, flags=high)
        totals.update(replays=1, unwind_actions=len(actions), zero_action_rvas=sum(not action for _, action in actions),
                      tries=len(handlers), handlers=sum(len(row[-1]) for row in handlers), ip_rows=len(result["ip"]),
                      filtered_ip_rows=len(ip) - len(result["ip"]), allocations_released=result["released_allocations"])
        witness = dict(gs=gs, magic=magic, bounds=bounds, reversed_ips=ip == ips[::-1], **result)
        digest.update(repr(witness).encode("ascii"))
        if high == 7 and actions and handlers and ip:
            witnesses.append(witness)
    rejected = []
    for version, high in product((MAGIC - 2, MAGIC - 1, MAGIC + 1, 0), (0, 7)):
        magic = version | (high << 29)
        probe.prepare_fh3(magic, (), (), (), (0x600, 0x6A0))
        assert probe.run(ADMIT, RETURN, READER, CONTEXT, SOURCE, high) == REJECT
        assert not probe.parent_flags and not probe.allocations and probe.read(SOURCE + 0x30, "2Q") == (0, 0)
        rejected.append(magic)
    return dict(totals=dict(totals), rejected_magic=rejected, witnesses=witnesses, result_sha256=digest.hexdigest())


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
                  fixtures=["constructed fixed-width FH3 records and supplied enclosing runtime function bounds",
                            "supplied enclosing handler-reader service for the GS admission path",
                            "native lift and shared release with allocation and copy services supplied"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
