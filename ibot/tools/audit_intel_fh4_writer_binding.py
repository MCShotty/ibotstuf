"""Carry native lifted FH4 data into writer symbol binding and block EH states."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_decoded_jump_labels import LOOKUP_LABEL, RANGES as LABEL_RANGES
from .audit_intel_fh4_header import FUNCTION, IMAGE, OUT, SP
from .audit_intel_fh4_lift import Catch, FH4LiftProbe, RETURN
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


BIND, SET_STATE, VTABLE = 0x123950, 0x123C00, 0x1EC7358
RANGES = {
    "bind_fh4_ip_and_catch_symbols": (BIND, 0x123B52),
    "assign_fh4_states_to_blocks": (SET_STATE, 0x123D16),
    "find_local_symbol": LABEL_RANGES["lookup_local_label"],
    "create_secondary_entry": (0x29CED0, 0x29D27E),
    "find_secondary_entry": (0x29C6B0, 0x29C71D),
    "associate_secondary_entry": (0x2AE7A0, 0x2AEA50),
    "resolve_catch_handler": (0x11E840, 0x11EA77),
}
WORK, WORK_SIZE = 0x5400000, 0x10000
WRITER, BC, OWNER, LABEL_TREE, FUNCTION_TREE, DATA_TREE, DENSE, HANDLE_MAP, BUCKETS, BLOCKS, POINTERS, LABELS, DATA = (
    WORK + offset for offset in (0, 0x100, 0x600, 0xB00, 0xF00, 0x1200, 0x1600, 0x1800, 0x1A00, 0x2000, 0x4000, 0x4300, 0x6000)
)
HANDLER = 0x1700
CAPACITY = 32
EMPTY = 0xFFFFFFFFFFFFF000


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    locator, _, bind, assign = struct.unpack("<4Q", read_rva(image, VTABLE - 8, 32))
    descriptor, = struct.unpack("<I", read_rva(image, locator - base + 12, 4))
    assert image.get_string_at_rva(descriptor + 16) == b".?AVFH4Writer@EH@@"
    assert (bind - base, assign - base) == (BIND, SET_STATE)
    for site, operands in (
        (0x1239B0, "r12d, dword ptr [r14]"), (0x1239C0, hex(LOOKUP_LABEL)), (0x123A50, "0x11e840"),
        (0x123ABE, "0x29ced0"), (0x123AF8, hex(LOOKUP_LABEL)), (0x29D21C, "qword ptr [rcx + 8], r12"),
        (0x29D26E, "qword ptr [rcx + 0x18], r15"), (0x123C7B, "dword ptr [r10 + 0xb4], r9d"),
        (0x123CA9, "r11, qword ptr [r8 + 0x18]"),
    ):
        assert instructions[site].op_str == operands, hex(site)
    return ranges


class FH4BindingProbe(FH4LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(WORK, WORK_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    def seed_associations(self, offsets, function, seeded):
        self.machine.mem_write(WORK, bytes(WORK_SIZE))
        self.put(WRITER, "Q24xQQ", VTABLE, BC, 0)
        self.put(WRITER + 0x30, "Q", IMAGE)
        self.put(BC + 0xB0, "Q", FUNCTION_TREE)
        self.put(BC + 0x2D8, "Q", DATA_TREE)
        self.put(OWNER + 0x60, "2Q", IMAGE + function, 0x600)
        self.put(OWNER + 0xA0, "Q", BC)
        self.put(OWNER + 0x2E0, "2Q", LABEL_TREE, len(offsets))
        labels = {offset: LABELS + 0x40 * i for i, offset in enumerate(sorted(offsets))}
        aliases = {offset: labels[offset] + 0x20 for offset in offsets}
        put_address_tree(self, LABEL_TREE, labels.items())
        put_address_tree(self, FUNCTION_TREE, ((IMAGE + HANDLER, 0),))
        for offset, symbol in aliases.items():
            entry = DATA + 0x40 * ((labels[offset] - LABELS) // 0x40)
            self.put(entry + 0x10, "Q", entry + 0x30)
            self.put(entry + 0x30, "Q", symbol)
        put_address_tree(self, DATA_TREE, ((IMAGE + function + offset, DATA + labels[offset] - LABELS) for offset in offsets))
        self.put(BC + 0x2E8, "f4x7Q", 1.0, HANDLE_MAP, 0, BUCKETS, BUCKETS + 0x100, BUCKETS + 0x100, 15, 16)
        self.put(HANDLE_MAP, "2Q", HANDLE_MAP, HANDLE_MAP)
        self.put(BUCKETS, "32Q", *([HANDLE_MAP] * 32))
        rows = [(EMPTY, 0)] * CAPACITY
        for offset in sorted(seeded):
            label, alias = labels[offset], aliases[offset]
            slot = ((label ^ (label >> 5)) >> 4) & (CAPACITY - 1)
            step = 1
            while rows[slot][0] != EMPTY:
                slot = (slot + step) & (CAPACITY - 1)
                step += 1
            rows[slot] = label, alias
        self.put(DENSE, f"{2 * CAPACITY}Q", *(word for row in rows for word in row))
        self.put(OWNER + 0xE0, "Q3I", DENSE, len(seeded), 0, CAPACITY)
        return labels, aliases

    def bind_and_assign(self, function, ip_offsets, ips, catches, try_rows, layouts, seeded):
        encoded = tuple((offset - (ip_offsets[i - 1] if i else 0), state) for i, (offset, state) in enumerate(zip(ip_offsets, ips, strict=True)))
        self.replay(None, try_rows, encoded, split=function != FUNCTION, gs=False, function=function)
        obj, control = self.read(OUT, "2Q")
        normalized = tuple(tuple(target - function if row.flags & 8 else target for target in row.continuations) for row in catches)
        targets = {target for row in normalized for target in row}
        offsets = targets | set(ip_offsets) | {offset for row in layouts for offset in row}
        labels, aliases = self.seed_associations(offsets, function, seeded)
        self.put(SP, "Q", RETURN)
        assert not self.run(BIND, RETURN, WRITER, OWNER, OUT, 0)
        assert self.read(control + 8, "2I") == (1, 1)
        ip_records = self.vector(obj + 0x70, 16, set())
        assert tuple(self.read(row + 8, "Q")[0] for row in ip_records) == tuple(labels[offset] for offset in ip_offsets)
        try_record, = self.vector(obj + 0x58, 40, set())
        catch_records = self.vector(try_record + 0x10, 80, set())
        assert len(catch_records) == len(catches)
        continued = []
        for record, offsets in zip(catch_records, normalized, strict=True):
            result = tuple(self.read(record + 0x38, "2Q"))
            assert result == tuple(labels[target] for target in offsets) + (0,) * (2 - len(offsets))
            assert self.read(record + 0x28, "2Q") == (0, 0) and self.read(record + 0x48, "Q") == (0,)
            continued.append(offsets)
        association_addresses = set()
        node, = self.read(HANDLE_MAP, "Q")
        while node != HANDLE_MAP:
            assert len(association_addresses) < len(targets)
            node, _, alias, owner = self.read(node, "4Q")
            assert owner == OWNER and alias not in association_addresses
            association_addresses.add(alias)
        assert association_addresses == {aliases[target] for target in targets - seeded}
        dense = dict(self.read(DENSE + 16 * i, "2Q") for i in range(CAPACITY))
        assert self.read(OWNER + 0xE8, "I") == (len(targets),)
        for offset in targets:
            assert dense[labels[offset]] == aliases[offset]

        states = []
        for layout in layouts:
            blocks = tuple(BLOCKS + i * 0xD0 for i in range(len(layout)))
            self.put(POINTERS, f"{len(blocks)}Q", *blocks)
            self.put(OWNER + 0x410, "QI", POINTERS, len(blocks))
            for block, offset in zip(blocks, layout, strict=True):
                self.put(block + 0x70, "Q", labels[offset])
                self.put(block + 0xB4, "i", -7)
            assert not self.run(SET_STATE, RETURN, WRITER, OWNER, OUT, 0)
            assert self.read(control + 8, "2I") == (1, 1)
            actual = tuple(self.read(block + 0xB4, "i")[0] for block in blocks)
            cursor, current, want = 0, -1, []
            for offset in layout:
                while cursor < len(ip_offsets) and ip_offsets[cursor] == offset:
                    current = ips[cursor]
                    cursor += 1
                want.append(current)
            assert actual == tuple(want), (layout, ip_offsets, ips, actual)
            states.append(actual)
        return tuple(continued), tuple(states), len(association_addresses)


def compare(image):
    probe, totals, witnesses, digest = FH4BindingProbe(image), Counter(), [], hashlib.sha256()
    layouts = ((), (3, 7, 12, 18, 32, 70, 90), (12, 3, 7, 70, 90), (70, 7, 12, 18), (7, 90, 12, 70))
    for function, offsets, states, seeded in product(
        (FUNCTION, 0x350), ((), (7, 12, 12, 70), (7, 12, 70, 70)), ((-1, 1, 2, 0), (2, -1, 4, -1)),
        (set(), {7}, {7, 18, 32}),
    ):
        catches = (Catch(0x22, HANDLER, type_rva=0x4800, continuations=(7, 32)),
                   Catch(0x1A, HANDLER, type_rva=0x4800, continuations=(function + 18,)),
                   Catch(0x20, HANDLER, continuations=(18, 7)), Catch(0, HANDLER))
        try_rows = ((0, 3, 7, catches),)
        continuations, assigned, inserted = probe.bind_and_assign(function, offsets, states[:len(offsets)], catches, try_rows, layouts, seeded)
        totals.update(lifts=1, bound_ip_records=len(offsets), continuation_symbols=sum(map(len, continuations)),
                      added_entries=inserted, reused_entries=len(seeded), layouts=len(layouts), blocks=sum(map(len, layouts)))
        result = dict(function=function, source_ip_offsets=offsets, source_states=states[:len(offsets)],
                      already_registered=sorted(seeded), continuations=continuations, block_states=assigned)
        digest.update(repr(result).encode("ascii"))
        if function == FUNCTION and len(seeded) == 1:
            witnesses.append(result)
    return dict(totals=dict(totals), witnesses=witnesses, layouts=layouts, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-lift.json"],
                  fixtures=["native lifted and refcounted FH4 object, preexisting local labels and data aliases",
                            "exact handler-function entry, secondary-entry association, and supplied block orders"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
