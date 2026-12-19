"""Resolve native secondary entries and recover their entry ordinals."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_false_dep_callee_admission import LOCK, UNLOCK, RANGES as CALLEE_RANGES
from .audit_intel_fh4_writer_binding import RANGES as SYMBOL_RANGES
from .audit_intel_icp_callee_liveness import FIND_FUNCTION
from .audit_intel_icp_jump_validation import BC, ENTRY_SP
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL, OFFSETS, ReferenceQueueProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


ORDINAL, INSERT = 0x296BC0, 0x2AE7A0
ADMISSION, ACCEPTED, REJECTED = 0x376B4E, 0x376B7D, 0x376EBE
RANGES = {
    **{name: CALLEE_RANGES[name] for name in (
        "resolve_callee_and_record_exits", "find_function_for_symbol", "callee_entry_ordinal",
    )},
    "insert_symbol_to_function_association": SYMBOL_RANGES["associate_secondary_entry"],
}
ARENA = 0x5710000
PRIMARY, PRIMARY_NAMES, ARG, INSERTED, ORDINAL_OUTPUT, BLOCK_VECTOR, BLOCKS = (
    ARENA + offset for offset in (0, 0x80, 0x100, 0x120, 0x140, 0x200, 0x400)
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, operand in (
        (0x2FFCF1, "rbx, qword ptr [rax + 0x18]"), (0x296BCB, "dword ptr [rcx + 0xe8], 0"),
        (0x296C3A, "0x29c6b0"), (0x296C4D, "rsi"), (0x296C59, "rax, qword ptr [rdi + 0x2e0]"),
        (0x296C60, "esi, 1"), (0x296CE4, "rsi"), (0x2FFD00, hex(ORDINAL)),
        (0x2FFD05, "qword ptr [rsi], rax"), (0x376B61, hex(FIND_FUNCTION)),
        (0x376B69, "rax, rax"), (0x376B72, "qword ptr [rsp + 0x58], r12"), (0x376B77, hex(REJECTED)),
    ):
        assert code[address].op_str == operand, hex(address)
    return ranges


class EntryOrdinalProbe(ReferenceQueueProbe):
    def __init__(self, image):
        super().__init__(image)
        query_ranges = tuple(RANGES[name] for name in ("find_function_for_symbol", "callee_entry_ordinal"))
        exits = ((ACCEPTED, ACCEPTED + 1), (REJECTED, REJECTED + 1))
        map_ranges(self.machine, image, (*query_ranges, (ADMISSION, ACCEPTED), *exits), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((LOCK, self.lock), (UNLOCK, self.unlock)):
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def lock(self, vm, _address, _size, _data):
        assert not self.locked and vm.reg_read(x86.UC_X86_REG_RCX) == BC + 0x328
        self.locked = True
        self.lookup_count += 1

    def unlock(self, vm, _address, _size, _data):
        assert self.locked and vm.reg_read(x86.UC_X86_REG_RCX) == BC + 0x328
        self.locked = False

    def get_entries(self, start, registration):
        self.seed_functions(False, False, True)
        self.locked, self.lookup_count = False, 0
        owner = self.functions[start]
        self.put(ARG, "Q", PRIMARY)
        assert self.invoke(INSERT, BC + 0x2E8, INSERTED, ARG) == INSERTED
        node, = self.get(INSERTED, "Q")
        self.put(node + 0x18, "Q", owner)
        self.put(PRIMARY_NAMES, "Q", PRIMARY)
        self.put(owner + 0x30, "QI", PRIMARY_NAMES, 1)
        for offset in registration:
            self.resolve_cross_reference(start + offset)
        self.verify_queue(tuple(start + offset for offset in registration))
        self.drain()
        assert self.visits == [(owner, offset) for offset in registration] and not self.warnings
        return owner, {offset: self.labels[owner, offset][1] for offset in registration}

    def query(self, owner, entries, layout):
        self.put(owner + 0x3E0, "Q2I", BLOCK_VECTOR, len(layout), len(layout))
        for index, offset in enumerate(layout):
            block = BLOCKS + 0xC0 * index
            self.put(BLOCK_VECTOR + index * 8, "Q", block)
            label, _ = self.labels.get((owner, offset), (0, 0))
            self.put(block + 0x70, "Q", label)
        never_written = 0xA5A5A5A5
        missing = PRIMARY + 0x10
        self.put(ORDINAL_OUTPUT, "Q", never_written)
        assert self.invoke(FIND_FUNCTION, BC, missing, ORDINAL_OUTPUT) == 0
        assert self.get(ORDINAL_OUTPUT, "Q") == (never_written,)
        self.check_admission(missing, REJECTED)
        ordinals = {}
        for offset, symbol in ((0, PRIMARY), *sorted(entries.items())):
            self.put(ORDINAL_OUTPUT, "Q", never_written)
            resolved = self.invoke(FIND_FUNCTION, BC, symbol, ORDINAL_OUTPUT)
            assert resolved == owner and not self.locked
            ordinals[offset], = self.get(ORDINAL_OUTPUT, "Q")
            self.check_admission(symbol, ACCEPTED if offset == 0 else REJECTED)
        return ordinals

    def check_admission(self, symbol, expected):
        self.put(ARG, "Q", BC)
        for reg, value in ((x86.UC_X86_REG_RSP, ENTRY_SP - 8), (x86.UC_X86_REG_R15, ARG), (x86.UC_X86_REG_RAX, symbol)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(ADMISSION, expected, count=12_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == expected and not self.locked


def compare(image):
    probe, totals, witnesses, digest = EntryOrdinalProbe(image), Counter(), [], hashlib.sha256()
    layouts = ((), (0, 4, 7), (0, 7, 4), (4,), (7,), (0,))
    registrations = ((), (4,), OFFSETS, OFFSETS[::-1])
    for start, registration in product((NORMAL, FRAGMENT), registrations):
        owner, entries = probe.get_entries(start, registration)
        totals.update(setups=1, native_secondary_entries=len(entries))
        for layout in layouts:
            in_cfg = tuple(offset for offset in layout if offset in entries)
            by_address = tuple(sorted(entries))
            expected = {0: 0, **{offset: (in_cfg if offset in in_cfg else by_address).index(offset) + 1 for offset in by_address}}
            result = probe.query(owner, entries, layout)
            assert result == expected, (start, registration, layout, result)
            totals.update(layouts=1, primary_queries=1, secondary_queries=len(entries), cfg_ordinals=len(in_cfg),
                          address_order_ordinals=len(entries) - len(in_cfg), unresolved_symbols=1,
                          passed_callee_entry_gates=1, rejected_callee_entry_gates=1 + len(entries))
            row = dict(function=start, registration_order=registration, block_order=layout, entry_ordinals=result)
            digest.update(repr(row).encode("ascii"))
            if start == NORMAL and registration == OFFSETS:
                witnesses.append(row)
        assert probe.lookup_count == 2 * len(layouts) * (len(entries) + 2)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["interprocedural-references.json", "false-dep-callee-admission.json"],
                  fixtures=["native queue produces the secondary entries and the symbol-to-function map",
                            "exact ordinal lookup and original callee admission through the entry gate",
                            "supplied primary symbol, ordered blocks, and uncontended shared-lock services"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
