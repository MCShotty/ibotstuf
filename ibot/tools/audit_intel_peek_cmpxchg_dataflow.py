"""Replay native register dataflow after PeekCmpxchg has selected a loop."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_RBP, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_icp_live_transfer import REGISTER_COUNT, WORD_COUNT, words
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_peek_cmpxchg_candidates import compare_exchange, inst
from .audit_intel_peek_cmpxchg_loops import DELETED, EMPTY, GRAPHS, GROUPED, comparison_input
from .audit_intel_peek_cmpxchg_profile_gate import MAX_ITERATIONS, PeekCmpxchgProfileProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, MC_INFO, OPCODE_COUNT, VTABLE, map_ranges


ANALYZED, VISITING = 0x34F3CF, 0x350F39
ALIASES = 0x7500000
METHODS = {
    0x4D8: 0x39F390, 0x668: 0x3A01C0, 0x280: 0x39D400, 0x708: 0x3A2DC0, 0x530: 0x3A0FA0,
    0x638: 0x39FCE0, 0x640: 0x39FFC0, 0x608: 0x30EF10, 0x538: 0x3A1050, 0x540: 0x3A1060,
}
RANGES = {
    "allocate_and_run_the_selected_function_analysis": (GROUPED, ANALYZED),
    "seed_and_solve_profiled_dataflow": (0x350D00, 0x3512AF),
    "seed_reachable_instruction_states": (0x3506E0, 0x350CF6),
    "join_predecessor_register_states": (0x854BB0, 0x854D0C),
    "apply_native_x86_register_transfer": (0x854D10, 0x8551D6),
}
CODE = ((0x30D000, 0x30F000), (0x34D000, 0x353000), (0x39D000, 0x39E000),
        (0x39F000, 0x3A3000), (0x854000, 0x856000))
DATA_PAGES = (0x1758000, 0x1759000, 0x1809000, 0x188F000, 0x18A3000, 0x1B6E000)
ROOT_NAMES = ("RAX", "RBP", "RBX", "RCX", "RDI", "RDX", "RSI", "RSP", *(f"R{i}" for i in range(8, 16)),
              *(f"ZMM{i}" for i in range(16)))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for offset, method in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + offset, 8)) == (base + method,)
    for site, mnemonic, operands in (
        (0x34F3CA, "call", "0x350d00"), (0x350D9B, "call", "0x3506e0"),
        (VISITING, "call", "0x854bb0"), (0x350F63, "call", "0x854d10"),
        (0x854F8D, "mov", "byte ptr [r8 + 0x10], 1"), (0x35126D, "mov", "byte ptr [r14 + 4], al"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    code = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in CODE}
    return dict(ranges=ranges, code_sha256=code, fixtures=["decoded x86 and reciprocal CFG edges",
                                                        "x86 register aliases from the reference image",
                                                        "runtime allocation, byte copying and filling"])


class PeekCmpxchgDataflowProbe(PeekCmpxchgProfileProbe):
    heap_size = 0x40000
    max_allocation_size = 0x6000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in DATA_PAGES),
                   UC_PROT_READ, reuse_pages=True)
        for offset, method in METHODS.items():
            self.put(VTABLE + offset, "Q", method)
        self.put(BUILDER + 0x58, "Q", MC_INFO)
        self.machine.mem_map(ALIASES, 0x30000, UC_PROT_READ | UC_PROT_WRITE)
        self.names, uses, defines = decode_aliases(image)
        self.register_ids = {name: i for i, name in enumerate(self.names)}
        for j, (offset, aliases) in enumerate(((0x1A8, uses), (0x1C0, defines))):
            base = ALIASES + 0x18000 * j
            self.put(BUILDER + offset, "Q", base)
            for register, members in aliases.items():
                row, mask = base + 72 * register, base + 0x8000 + 64 * register
                self.put(row, "Q2I", mask, WORD_COUNT, WORD_COUNT)
                self.put(row + 0x40, "I", REGISTER_COUNT)
                self.put(mask, f"{WORD_COUNT}Q", *words(members))
        self.opcodes.update({name: opcode for opcode in range(OPCODE_COUNT)
                             if (name := self.opcode_name(opcode)) in ("MOV64rr", "XOR32rr")})
        self.machine.hook_add(UC_HOOK_CODE, self.note_visit, begin=VISITING, end=VISITING)

    def position(self, block, instruction):
        label = self.blocks.index(block)
        if not instruction:
            return label, None
        begin, end = self.get(block, "2Q")
        assert begin <= instruction < end and (instruction - begin) % 32 == 0
        return label, (instruction - begin) // 32

    def note_visit(self, uc, address, size, data):
        frame = uc.reg_read(UC_X86_REG_RBP)
        self.visits.append(self.position(*self.get(frame - 0x10, "2Q")))

    def read_values(self, position):
        start, count, deleted, capacity = self.get(position + 0x10, "Q3I")
        assert deleted == 0
        rows = (self.get(slot, "H6xQB") for slot in range(start, start + 24 * capacity, 24))
        values = {self.names[register]: (value, known) for register, value, known in rows if register < 0xFFFE}
        assert len(values) == count and set(values) == set(ROOT_NAMES)
        assert all(known in (0, 1) for _, known in values.values())
        return {name: value for name, (value, known) in values.items() if known}

    def solve(self, links, layout, body, budget):
        profile = comparison_input(links, layout, ("nominal", 1000, 1.0))
        _, _, selected, _ = self.group(links, layout, body, profile)
        site, = (i for i, row in enumerate(body[1]) if row.opcode in ("CMPXCHG32rm", "CMPXCHG64rm"))
        assert selected == {1: (1, site)}
        state = self.machine.reg_read(UC_X86_REG_R12)
        context, = self.get(self.function + 0xA0, "Q")
        registers = self.reserve(0x100)
        self.put(context + 0x3C8, "Q", MC_INFO)
        self.put(context + 0x3F0, "Q", registers)
        self.put(BUILDER + 0x60, "Q", registers)
        self.put(registers + 8, "I", REGISTER_COUNT)
        self.put(registers + 0x18, "Q", REG_CLASS_TABLE)
        self.put(MAX_ITERATIONS, "I", budget)
        self.visits = []
        self.machine.ctl_flush_tb()
        self.machine.emu_start(GROUPED, ANALYZED, count=800_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == ANALYZED
        analysis, = self.get(state + 0x30, "Q")
        iterations, complete = self.get(analysis, "IB")
        assert self.get(analysis + 8, "Q") == (self.function,)
        assert iterations == len(self.visits) and complete in (0, 1)
        storage, count, deleted, capacity = self.get(analysis + 0x20, "Q3I")
        assert deleted == 0 and capacity >= count
        facts = {}
        for row in range(storage, storage + 40 * capacity, 40):
            block, instruction = self.get(row, "2Q")
            if block not in (EMPTY, DELETED):
                facts[self.position(block, instruction)] = self.read_values(row)
        assert len(facts) == count
        return tuple(self.visits), complete, facts


def compare(image):
    probe = PeekCmpxchgDataflowProbe(image)
    links = GRAPHS["self_loop"]
    layout = tuple(range(len(links)))
    lock = inst("LOCK_PREFIX")
    ids = probe.register_ids
    move = inst("MOV64rr", ((REGISTER, ids["RAX"]), (REGISTER, ids["RDX"])))
    xor = inst("XOR32rr", ((REGISTER, ids["EAX"]),) * 3)
    short_order = ((1, None), (1, 0), (1, 1), (2, None))
    witnesses = []
    for width, extra, budget in product((32, 64), (False, True), (0, 1, 3, 4, 5, 6, 7, 1 << 24)):
        source = ids["EDX" if width == 32 else "RDX"]
        exchange = compare_exchange(width, ids["RCX"], 0, 1, (IMMEDIATE, 0), 0, source)
        body = ((move,) if extra else (), (lock, exchange), (xor,) if extra else ())
        order = ((0, 0), *short_order, (2, 0)) if extra else short_order
        visits, complete, facts = probe.solve(links, layout, body, budget)
        assert visits == order[:budget] and complete == (budget >= len(order))
        assert set(facts) == {(0, None), *order}
        expected = {position: {"RAX": 0} if position == (2, 0) and complete else {} for position in facts}
        assert facts == expected, (body, budget, facts)
        witnesses.append(dict(width=width, move_and_zero=extra, limit=budget, complete=bool(complete),
                              visit_order=visits, positions=len(facts), known_zero=bool(facts.get((2, 0)))))
    return dict(cases=len(witnesses), completed=sum(row["complete"] for row in witnesses),
                registers_per_position=len(ROOT_NAMES), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
