"""Verify native SEH assignment of protected blocks and landing-pad membership."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_fh3_lift import DROP, vtable_entries
from .audit_intel_fh4_header import FUNCTION, OUT, SP
from .audit_intel_fh4_lift import RETURN
from .audit_intel_fh4_writer_binding import BLOCKS, OWNER, POINTERS, WORK, WRITER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_seh_lift import SEH_WRITER
from .audit_intel_seh_writer_binding import SEHBindingProbe
from .audit_intel_x86_shortening import map_ranges


ASSIGN, NORMALIZE, SORT = 0x11FA30, 0x11FCC8, 0x1204C0
RANGES = {
    "assign_seh_scope_members_and_normalize": (ASSIGN, 0x1202E0),
    "sort_scope_member_pointer_vector": (SORT, 0x120AA9),
}
# Leave room for sixteen block vectors before the writer's result area at 0x8800.
HANDLER_INDEX, MEMBERS, HANDLERS = (WORK + offset for offset in (0x6000, 0x7200, 0x6500))
NO_LABEL = 0xFFFFFFFFFFFFF000


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_entries(image, SEH_WRITER + 16, 1) == (ASSIGN,)
    for site, operands in (
        (0x11FB3D, "rax, qword ptr [rdx + r8 + 0x18]"), (0x11FBB2, "r13, qword ptr [rdx + r8 + 8]"),
        (0x11FC09, "qword ptr [rcx + rax*8], r13"), (0x11FC1F, "qword ptr [rcx + rax*8], rsi"),
        (0x11FC2C, "qword ptr [rsi + 0x70], r12"), (0x11FD1E, hex(SORT)), (0x11FF21, hex(SORT)),
        (0x11FCD5, "byte ptr [r14 + 0xb8], 1"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class SEHScopeProbe(SEHBindingProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.capture_memberships, begin=NORMALIZE, end=NORMALIZE)
        self.machine.hook_add(UC_HOOK_CODE, self.count_collision, begin=0x11FC96, end=0x11FC96)

    def memberships(self, field):
        rows = {}
        for offset, block in self.blocks.items():
            first, size, capacity = self.read(block + field, "QII")
            if size:
                assert size <= capacity
                rows[offset] = tuple(self.by_pointer[value] for value in self.read(first, f"{size}Q"))
        return rows

    def capture_memberships(self, _vm, _address, _size, _data):
        self.before = (self.memberships(0x58), self.memberships(0x48))

    def count_collision(self, _vm, _address, _size, _data):
        self.collisions += 1

    def assign(self, scopes, instructions, order, physical_order, *, gs, capacity, retain=False):
        obj, control, labels, _, failure = self.load_bound_scopes(scopes, instructions, gs=gs, start=FUNCTION, size=64)
        assert not failure
        self.blocks = {offset: BLOCKS + index * 0xD0 for index, offset in enumerate(physical_order)}
        self.by_pointer = {block: offset for offset, block in self.blocks.items()}
        for index, (offset, block) in enumerate(self.blocks.items()):
            self.put(block + 0x48, "QIIQIIQ", MEMBERS + index * 0x100, 0, 32, HANDLERS + index * 0x80, 0, 16, 0)
            self.put(block + 0x70, "Q", labels[offset])
        self.put(POINTERS, f"{len(order)}Q", *(self.blocks[offset] for offset in order))
        self.put(OWNER + 0x410, "QI", POINTERS, len(order))

        dense = [(NO_LABEL, 0)] * capacity
        for offset, label in labels.items():
            index = ((label >> 4) ^ (label >> 9)) & (capacity - 1)
            step = 1
            while dense[index][0] != NO_LABEL:
                index = (index + step) & (capacity - 1)
                step += 1
            dense[index] = (label, self.blocks[offset])
        self.put(HANDLER_INDEX, f"{2 * capacity}Q", *(word for row in dense for word in row))
        self.put(OWNER + 0x2A8, "Q3I", HANDLER_INDEX, len(labels), 0, capacity)
        self.before, self.collisions = None, 0
        self.put(SP, "Q", RETURN)
        assert not self.run(ASSIGN, RETURN, WRITER, OWNER, OUT, 0, instruction_limit=70_000)
        assert self.read(control + 8, "2I") == (1, 1)

        by_block, by_pad = {}, {}
        for index, block_end in enumerate(order):
            for begin, end, _, pad in scopes:
                boundary = min(offset for offset in instructions if offset >= end)
                if block_end != boundary:
                    continue
                handler = pad or boundary
                for offset in reversed(order[:index]):
                    by_block.setdefault(offset, []).append(handler)
                    by_pad.setdefault(handler, []).append(offset)
                    if offset == begin:
                        break
        assert self.before == tuple({offset: tuple(values) for offset, values in rows.items()} for rows in (by_block, by_pad))
        normalized = tuple({offset: tuple(sorted(set(values), key=self.blocks.__getitem__)) for offset, values in rows.items()}
                           for rows in (by_block, by_pad))
        assert (self.memberships(0x58), self.memberships(0x48)) == normalized
        assert all(self.read(block + 0xB8, "B") == (int(offset in order),) for offset, block in self.blocks.items())
        assert len(self.vector(obj + 0x28, 48, set())) == len(scopes)
        if not retain:
            self.put(SP, "Q", RETURN)
            assert not self.run(DROP, RETURN, control, 0, 0, 0)
            assert not self.allocations
        return self.before, normalized, self.collisions


def compare(image):
    probe, totals, witnesses, digest = SEHScopeProbe(image), Counter(), [], hashlib.sha256()
    offsets = (0, 7, 12, 25, 32, 40, 48, 55, 63)
    orderings = (offsets, offsets[::-1], (0, 7, 32, 12, 25, 40, 63, 55, 48), (0, 7, 12, 48, 55, 63))
    scopes = ((0, 60, 0, 0), (7, 31, 1, 48), (12, 59, 0x1800, 0), (12, 40, 0x2900, 55), (32, 55, 0x3800, 0))
    for gs, order, physical, records, capacity in product(
        (False, True), orderings, (offsets, offsets[::-1]), (scopes[:1], scopes, scopes[::-1]), (16, 32),
    ):
        before, after, collisions = probe.assign(records, offsets, order, physical, gs=gs, capacity=capacity)
        raw = sum(map(len, before[0].values()))
        kept = sum(map(len, after[0].values()))
        totals.update(replays=1, scopes=len(records), blocks=len(order), generated_memberships=raw,
                      remaining_memberships=kept, duplicate_memberships=raw - kept, table_collisions=collisions)
        witness = dict(gs=gs, scopes=records, block_order=order, physical_order=physical, capacity=capacity,
                       before=before, normalized=after, collision_lookups=collisions)
        digest.update(repr(witness).encode("ascii"))
        if gs and records == scopes and physical != offsets and capacity == 16:
            witnesses.append(witness)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["seh-writer-binding.json"],
                  fixtures=["native bound scopes, supplied block orders and landing-pad lookup table",
                            "preallocated per-block relationship vectors"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
