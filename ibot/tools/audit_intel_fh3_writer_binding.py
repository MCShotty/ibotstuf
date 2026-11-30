"""Replay FH3 IP label lookup, preceding-byte recovery, and state assignment."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_decoded_jump_labels import LOOKUP_LABEL, RANGES as LABEL_RANGES
from .audit_intel_fh3_lift import DROP, MAGIC, WRITER_VTABLE, FH3LiftProbe, vtable_entries
from .audit_intel_fh4_header import FUNCTION, IMAGE, OUT, SP
from .audit_intel_fh4_lift import RETURN
from .audit_intel_fh4_writer_binding import BC, BLOCKS, FUNCTION_TREE, HANDLER, LABEL_TREE, LABELS, OWNER, POINTERS, WORK, WORK_SIZE, WRITER
from .audit_intel_fh4_writer_binding import RANGES as FH4_BINDING_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


BIND, ASSIGN, FIND_INSTRUCTION = 0x127E50, 0x128270, 0x29BD10
RANGES = {
    "bind_fh3_ip_and_catch_symbols": (BIND, 0x128086),
    "assign_fh3_exception_states": (ASSIGN, 0x128386),
    "find_instruction_by_offset": (FIND_INSTRUCTION, 0x29BD72),
    "lookup_local_label": LABEL_RANGES["lookup_local_label"],
    "resolve_catch_handler": FH4_BINDING_RANGES["resolve_catch_handler"],
}
INSTRUCTIONS = WORK + 0x5000


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_entries(image, WRITER_VTABLE + 8, 2) == (BIND, ASSIGN)
    for site, operands in (
        (0x127EE9, "qword ptr [r15 + 0x68], r13"), (0x127EF5, hex(FIND_INSTRUCTION)), (0x127F03, "r13d"),
        (0x127F0C, hex(FIND_INSTRUCTION)), (0x127FCD, hex(LOOKUP_LABEL)), (0x127FD3, "qword ptr [rsi + 8], rax"),
        (0x128076, "0x11e840"), (0x128308, "r11, qword ptr [r8 + 8]"), (0x1282EB, "dword ptr [r10 + 0xb4], r9d"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class FH3BindingProbe(FH3LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(WORK, WORK_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    def bind_and_assign(self, ip_rows, instruction_offsets, order, length, *, gs):
        start = FUNCTION
        ips = tuple((start + offset, state) for offset, state in ip_rows)
        handlers = ((7, 0x4800, -32, HANDLER, 0x40), (0, 0, 0, HANDLER, -8))
        self.prepare_fh3(MAGIC, (), ((0, 2, 3, handlers),), ips, (start, start + 0x40))
        obj, control = self.read_fh3(gs=gs, flags=0)
        self.put(OUT, "2Q", obj, control)

        self.machine.mem_write(WORK, bytes(WORK_SIZE))
        self.put(WRITER, "Q24xQQQ", WRITER_VTABLE, BC, 0, IMAGE)
        self.put(BC + 0xB0, "Q", FUNCTION_TREE)
        self.put(OWNER + 0x2B, "B", 1)
        self.put(OWNER + 0x60, "2Q", IMAGE + start, length)
        self.put(OWNER + 0xA0, "Q", BC)
        labels = {offset: LABELS + i * 0x40 for i, offset in enumerate(instruction_offsets)}
        put_address_tree(self, LABEL_TREE, labels.items())
        put_address_tree(self, INSTRUCTIONS, ((offset, 0) for offset in instruction_offsets))
        put_address_tree(self, FUNCTION_TREE, ((IMAGE + HANDLER, 0),))
        self.put(OWNER + 0x2E0, "4Q", LABEL_TREE, len(labels), INSTRUCTIONS, len(instruction_offsets))

        self.put(SP, "Q", RETURN)
        assert not self.run(BIND, RETURN, WRITER, OWNER, OUT, 0)
        assert self.read(control + 8, "2I") == (1, 1)
        expected_offsets = tuple(None if offset >= length else offset if offset in labels else offset - 1 for offset, _ in ip_rows)
        ip = self.vector(obj + 0x80, 16, set())
        assert tuple(self.read(row, "IiQ") for row in ip) == tuple(
            (original, state, labels[bound] if bound is not None else 0)
            for (original, state), bound in zip(ips, expected_offsets, strict=True)
        )
        try_row, = self.vector(obj + 0x68, 48, set())
        assert tuple(self.read(row + 0x18, "4Q") for row in self.vector(try_row + 0x18, 56, set())) == ((0, 0, 0, 0),) * 2

        blocks = tuple(BLOCKS + i * 0xD0 for i in range(len(order)))
        self.put(POINTERS, f"{len(blocks)}Q", *blocks)
        self.put(OWNER + 0x410, "QI", POINTERS, len(blocks))
        for block, offset in zip(blocks, order, strict=True):
            self.put(block + 0x70, "Q", labels[offset])
            self.put(block + 0xB4, "i", -99)
        self.put(SP, "Q", RETURN)
        assert not self.run(ASSIGN, RETURN, WRITER, OWNER, OUT, 0)
        assert self.read(control + 8, "2I") == (1, 1)
        states, current, cursor = [], -1, 0
        for offset in order:
            while cursor < len(ip_rows) and expected_offsets[cursor] == offset:
                current = ip_rows[cursor][1]
                cursor += 1
            states.append(current)
        assert tuple(self.read(block + 0xB4, "i")[0] for block in blocks) == tuple(states)
        self.put(SP, "Q", RETURN)
        assert not self.run(DROP, RETURN, control, 0, 0, 0)
        assert not self.allocations
        return expected_offsets, tuple(states)


def compare(image):
    probe, totals, witnesses, digest = FH3BindingProbe(image), Counter(), [], hashlib.sha256()
    ip_rows = ((0, -1), (7, 1), (8, 2), (10, 4), (11, 2), (16, -1), (32, 3), (49, 4))
    offsets = (0, 7, 10, 15, 32, 48)
    orders = (offsets, (0, 10, 15, 32, 48), (0, 10, 7, 15, 32, 48), (0, 7, 10, 15, 32), ())
    for gs, length, ip, order in product((False, True), (7, 16, 32, 0x40), ((), ip_rows[:4], ip_rows), orders):
        bound, states = probe.bind_and_assign(ip, offsets, order, length, gs=gs)
        fallback = sum(restored is not None and restored != offset for (offset, _), restored in zip(ip, bound, strict=True))
        totals.update(replays=1, ip_rows=len(ip), preceding_byte_matches=fallback, out_of_range=sum(value is None for value in bound),
                      assignments=len(states))
        witness = dict(gs=gs, owner_length=length, ip_rows=ip, block_order=order, labels=bound, states=states)
        digest.update(repr(witness).encode("ascii"))
        if length in (16, 0x40) and gs and ip == ip_rows:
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh3-lift.json"],
                  fixtures=["native lifted source IP rows and supplied decoded-instruction and label trees",
                            "supplied original function size, exact catch handler entry and block order"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
