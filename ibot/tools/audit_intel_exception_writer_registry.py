"""Verify the native registration of exception writers and their settings."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_basic_unwind_metadata import GS_WRITER, PLAIN_WRITER
from .audit_intel_fh3_lift import WRITER_VTABLE as FH3_WRITER
from .audit_intel_fh4_header import SP, STACK
from .audit_intel_fh4_lift import HEAP, RETURN, FH4LiftProbe
from .audit_intel_fh4_writer_binding import VTABLE as FH4_WRITER, WORK, WORK_SIZE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_seh_lift import SEH_WRITER
from .audit_intel_x86_shortening import map_ranges


REGISTER, DONE, FIND_OR_INSERT = 0x1647E4, 0x164F40, 0x16C670
RANGES = {
    "construct_and_register_exception_writers": (REGISTER, DONE),
    "find_or_insert_writer_registry_key": (FIND_OR_INSERT, 0x16CADC),
    "release_temporary_registry_entry": (0xF74A0, 0xF751B),
    "construct_exception_handling_option": (0x67482, 0x674E2),
    "construct_static_translation_option": (0x674E2, 0x675EC),
}
TABLES = {
    "plain": (PLAIN_WRITER, 0x1EC73E8, 0x1649D2, (0,)),
    "seh": (SEH_WRITER, 0x1EC70D8, 0x1648A6, (1, 5)),
    "fh3": (FH3_WRITER, 0x1EC7508, 0x164A68, (2, 6)),
    "fh4": (FH4_WRITER, 0x1EC72C8, 0x16493C, (3, 7)),
    "gs": (GS_WRITER, 0x1EC7628, 0x164AFE, (4,)),
}
ORDER = (1, 5, 3, 7, 0, 2, 6, 4)
KEY_STORES = (0x164B38, 0x164B9F, 0x164C01, 0x164C69, 0x164CCC, 0x164D34, 0x164D9D, 0x164E01)
CONTEXT, OPTION, EXCEPTION, STATIC, LIST, BUCKETS = (WORK + offset for offset in (0, 0x1000, 0x1400, 0x1480, 0x1500, 0x1600))
FRAME = STACK + 0x1000


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[REGISTER], 1) == OPTIONS_GLOBAL
    for _, (table, _, site, _) in TABLES.items():
        assert rip_target(code[site], 1) == table
    assert tuple(code[address].operands[1].imm for address in KEY_STORES) == ORDER
    assert image.get_string_at_rva(rip_target(code[0x674A1], 1)) == b"Settings::EnableBTExceptionHandling"
    assert image.get_string_at_rva(rip_target(code[0x67510], 1)) == b"Settings::StaticBT"
    for site, operands in (
        (0x1647F2, "dword ptr [rax + 0x30], 0"), (0x1647F6, hex(DONE)), (0x164898, "byte ptr [rcx + 0x50], al"),
        (0x164B31, "rsi, [rax + 0x390]"), (0x164B4C, hex(FIND_OR_INSERT)), (0x67489, "dword ptr [rbp + 0x13bc], 1"),
        (0x6756C, "byte ptr [rax + 0x30], 0"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class WriterRegistryProbe(FH4LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 1)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(WORK, WORK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def register(self, *, exception, static, buckets, bases):
        binary, output, original, translated = bases
        self.machine.mem_write(WORK, bytes(WORK_SIZE))
        self.put(OPTIONS_GLOBAL, "Q", OPTION)
        self.put(OPTION + 0x358, "2Q", EXCEPTION, STATIC)
        self.put(EXCEPTION + 0x30, "I", exception)
        self.put(STATIC + 0x30, "B", static)
        for offset, value in ((0x220, binary), (0x20, output), (0x90, original), (0x2A8, translated)):
            self.put(CONTEXT + offset, "Q", value)
        target = CONTEXT + 0x390
        cap = BUCKETS + 16 * buckets
        self.put(target, "f4x7Q", 1.0, LIST, 0, BUCKETS, cap, cap, buckets - 1, buckets)
        self.put(LIST, "2Q", LIST, LIST)
        self.put(BUCKETS, f"{2 * buckets}Q", *([LIST] * (2 * buckets)))
        self.put(FRAME + 0x1D0, "Q", CONTEXT)
        self.cursor, self.allocations, self.released = HEAP, {}, 0
        self.machine.reg_write(x86.UC_X86_REG_RBP, FRAME)
        self.machine.reg_write(x86.UC_X86_REG_RSP, SP - 8)
        self.machine.emu_start(REGISTER, DONE, count=40_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == DONE
        size = len(ORDER) if exception else 0
        assert self.read(target + 0x10, "6Q") == (size, BUCKETS, cap, cap, buckets - 1, buckets)

        entries, current = {}, self.read(LIST, "Q")[0]
        prior = LIST
        while current != LIST:
            assert len(entries) < size and self.allocations[current] == 0x28
            next_entry, previous, tag, obj, control = self.read(current, "2QI4x2Q")
            assert prior == previous and tag not in entries and obj == control + 16
            entries[tag] = current, control
            prior, current = current, next_entry
        assert self.read(LIST + 8, "Q") == (prior,)
        assert set(entries) == (set(ORDER) if exception else set())
        registry = {}
        owned = {row[0] for row in entries.values()}
        if exception:
            for writer, (table, shared, _, tags) in TABLES.items():
                controls = {entries[tag][1] for tag in tags}
                control, = controls
                assert self.allocations[control] == 0x58 and control not in owned
                owned.add(control)
                assert self.read(control, "Q2I8QB") == (shared, len(tags), 1, table, 0, 0, 0, binary, output, original, translated, static)
                registry[writer] = dict(tags=tags, reference_count=len(tags), vtable=table)
            for tag, (entry, _) in entries.items():
                key = WORK + 0x1F00
                self.put(key, "I", tag)
                self.put(SP, "Q", RETURN)
                assert not self.run(FIND_OR_INSERT, RETURN, target, key, 0, 0)
                assert self.machine.reg_read(x86.UC_X86_REG_RAX) == entry + 0x18
        assert self.allocations.keys() == owned and not self.released
        return registry, len(owned)


def compare(image):
    probe, totals, witnesses, digest = WriterRegistryProbe(image), Counter(), [], hashlib.sha256()
    bases = ((0x1000000, 0x2000000, 0x180000000, 0x182000000), (0x6200000, 0x6B00000, 0x7FFAABCD0010, 0x7FFAA0000000))
    for enable, static, buckets, values in product((0, 1, 2), (0, 1), (8, 16, 32), bases):
        registered, allocations = probe.register(exception=enable, static=static, buckets=buckets, bases=values)
        result = dict(exception_option=enable, static_bt=static, buckets=buckets, context_fields=values,
                      registry=registered, allocations=allocations)
        digest.update(repr(result).encode("ascii"))
        totals.update(replays=1, writers=len(registered), native_tag_lookups=len(ORDER) if enable else 0, disabled=int(not enable))
        if buckets == 8 and values == bases[0] and enable in (0, 1):
            witnesses.append(result)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), registration_order=ORDER,
                  components=["basic-unwind-metadata.json", "seh-image-metadata.json", "fh3-image-metadata.json", "fh4-image-metadata.json"],
                  fixtures=["native writer construction and hash-table insertion with supplied option and context values"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
