"""Replay Intel's TPAUSE worker and encode the resulting PAUSE."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.wait_instructions import replace_first_tpause
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_aggressive_index import ADD64rr, EAX, ECX, RAX, RCX, RDX
from .audit_intel_icp_index_fetch import IndexFetchProbe, RANGES as VECTOR_RANGES
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, MARKER, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


PASS, WORKER = 0x3975C0, 0x3977A0
IS_TPAUSE, BUILD_PAUSE = 0x39E220, 0x3AE4A0
PASS_VTABLE, CALLBACK_VTABLE = 0x1EC8388, 0x1B6EE60
FUNCTION, CONTEXT, CALLBACK, STATS, BLOCKS, BLOCK_LIST = (
    0x5000000 + offset for offset in (0, 0x500, 0xD00, 0xD40, 0x1000, 0x3000)
)
OPCODES = {"TPAUSE": 0x1333, "PAUSE": 0xBF1, "UMWAIT": 0x136D, "ADD64rr": ADD64rr,
           "NOOP": 0xB04, "CFI_INSTRUCTION": 3}
RANGES = {
    "dispatch_tpause_pass": (0x1771BD, 0x177212),
    "schedule_tpause_worker": (PASS, 0x397775),
    "tpause_pass_name": (0x1797E0, 0x1797E8),
    "rewrite_first_tpause_per_block": (WORKER, 0x39791F),
    "is_tpause": (IS_TPAUSE, 0x39E22A),
    "build_pause": (BUILD_PAUSE, 0x3AE4AE),
    **{name: VECTOR_RANGES[name] for name in
       ("update_instruction_count", "move_remaining_instructions", "insert_instruction")},
}


def install_wait_worker(probe, image):
    ranges = [RANGES[name] for name in ("rewrite_first_tpause_per_block", "is_tpause", "build_pause")]
    ranges.extend(VECTOR_RANGES[name] for name in ("update_instruction_count", "move_remaining_instructions",
                                                   "insert_instruction", "copy_instruction", "move_instruction"))
    map_ranges(probe.machine, image, ranges, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    probe.put(VTABLE + 0x3E0, "Q", IS_TPAUSE)
    probe.put(VTABLE + 0x78, "Q", BUILD_PAUSE)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, PASS_VTABLE) == ".?AVAngelFireTPause@bolt@llvm@@"
    base = image.OPTIONAL_HEADER.ImageBase
    for table, offset, rva in ((PASS_VTABLE, 0x20, PASS), (CALLBACK_VTABLE, 0x10, WORKER),
                               (VTABLE, 0x3E0, IS_TPAUSE), (VTABLE, 0x78, BUILD_PAUSE)):
        assert struct.unpack("<Q", read_rva(image, table + offset, 8)) == (base + rva,)
    assert rip_target(instructions[0x1771ED], 1) == PASS_VTABLE
    assert rip_target(instructions[0x3975EE], 1) == CALLBACK_VTABLE
    assert image.get_string_at_rva(rip_target(instructions[0x1797E0], 1)) == b"angel-fire-opt-tpause"
    for site, mnemonic, operands in (
        (0x17720D, "call", "0x3975c0"), (0x3976A6, "mov", "edx, 2"), (0x3976AE, "call", "0x3208d0"),
        (0x397831, "call", "qword ptr [rax + 0x3e0]"), (0x397848, "inc", "dword ptr [r12 + 0x10]"),
        (0x39787F, "add", "qword ptr [r15 + 8], -0x20"), (0x3978AE, "call", "qword ptr [rax + 0x78]"),
        (0x3978D4, "call", "0x11a7d0"), (0x3978E6, "je", "0x3978ed"),
        (0x39E220, "cmp", "dword ptr [rdx], 0x1333"), (0x3AE4A7, "mov", "dword ptr [rdx], 0xbf1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["function block list and decoded MCInst records",
                                                 "initial per-pass counter and runtime allocation"])


class TPauseProbe(IndexFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        native = ("rewrite_first_tpause_per_block", "is_tpause")
        map_ranges(self.machine, image, tuple(RANGES[name] for name in native), UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(BUILD_PAUSE, read_rva(image, BUILD_PAUSE, 0xE))
        self.machine.mem_map(FUNCTION, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x3E0, "Q", IS_TPAUSE)
        self.put(VTABLE + 0x78, "Q", BUILD_PAUSE)
        self.put(FUNCTION + 0x3E0, "Q", BLOCK_LIST)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(CALLBACK + 8, "Q", STATS)
        for name, opcode in OPCODES.items():
            assert self.opcode_name(opcode) == name

    def prepare(self, blocks, spare, start_count):
        self.heap_cursor, self.allocations = HEAP, {}
        self.put(STATS + 0x10, "I", start_count)
        self.put(FUNCTION + 0x3E8, "I", len(blocks))
        pseudo_counts = []
        operand_storage = tuple(tuple(self.reserve(16 * len(inst.operands)) if inst.operands else 0
                                      for inst in instructions) for instructions in blocks)
        for index, (instructions, operands) in enumerate(zip(blocks, operand_storage, strict=True)):
            block = BLOCKS + index * 0xC0
            self.put(BLOCK_LIST + index * 8, "Q", block)
            self.put(block + 0x68, "Q", FUNCTION)
            pseudos = sum(inst.opcode == "CFI_INSTRUCTION" for inst in instructions)
            self.put(block + 0xA8, "I", pseudos)
            pseudo_counts.append(pseudos)
            capacity = len(instructions) + spare
            buffer = self.reserve(32 * capacity) if capacity else 0
            self.put(block, "3Q", buffer, buffer + 32 * len(instructions), buffer + 32 * capacity)
            for i, (inst, storage) in enumerate(zip(instructions, operands, strict=True)):
                address = buffer + 32 * i
                self.put_instruction(address, storage or address + 32, OPCODES[inst.opcode], inst.flags,
                                     inst.location, inst.operands)
        self.pseudo_counts = tuple(pseudo_counts)

    def rewrite_waits(self, count):
        self.call(WORKER, ((UC_X86_REG_RCX, CALLBACK), (UC_X86_REG_RDX, FUNCTION)), count=60_000)
        blocks, owned = [], set()
        for index in range(count):
            block = BLOCKS + index * 0xC0
            assert self.get(block + 0xA8, "I") == (self.pseudo_counts[index],)
            begin, end, limit = self.get(block, "3Q")
            assert begin <= end <= limit and (end - begin) % 32 == 0
            if begin:
                owned.add(begin)
            rows = []
            for address in range(begin, end, 32):
                row = Instruction(*self.instruction(address))
                pointer, _, capacity = self.get(address + 0x10, "QII")
                if pointer != address + 32:
                    assert capacity and pointer not in owned
                    owned.add(pointer)
                rows.append(row)
            blocks.append(tuple(rows))
        assert self.allocations.keys() == owned, (self.allocations, owned, blocks)
        return tuple(blocks), self.get(STATS + 0x10, "I")[0]


def instruction_block(pattern, offset):
    forms = {
        "T": ("TPAUSE", ((REGISTER, ECX), (MARKER, 0), (IMMEDIATE, 0x44 << 56))),
        "t": ("TPAUSE", ((REGISTER, EAX),)),
        "p": ("PAUSE", ()),
        "N": ("NOOP", ()),
        "U": ("UMWAIT", ((REGISTER, ECX),)),
        "A": ("ADD64rr", ((REGISTER, RAX), (REGISTER, RCX), (REGISTER, RDX))),
        "C": ("CFI_INSTRUCTION", ((IMMEDIATE, 12),)),
    }
    return tuple(Instruction(forms[token][0], 0x20 + index, offset + index * 5, forms[token][1])
                 for index, token in enumerate(pattern))


def compare(image):
    probe = TPauseProbe(image)
    encoder = EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    digest = hashlib.sha256()
    totals = dict(functions=0, worker_calls=0, blocks=0, rewrites=0, tpause_instructions_retained=0,
                  preserved_instructions=0, checked_encoded_pairs=0, bytes_removed=0)
    fixed = ((), ("",), ("AUCpN", ""), ("T",), ("tAp", "ATCT", "U"),
             ("TCTtT", "pATp", "ACT", "", "TTN"))
    rng = random.Random(0x3977A0)
    generated = tuple(tuple("".join(rng.choices("TTtApNUC", k=rng.randrange(13)))
                            for _ in range(rng.randrange(1, 11))) for _ in range(64))
    for patterns, spare, repeats in product((*fixed, *generated), (0, 4), (1, 3)):
        blocks = tuple(instruction_block(pattern, 0x1000 + 0x100 * i) for i, pattern in enumerate(patterns))
        count = 0xFFFFFFFD if repeats == 3 else 0
        probe.prepare(blocks, spare, count)
        totals["functions"] += 1
        for _ in range(repeats):
            expected = tuple(replace_first_tpause(block) for block in blocks)
            actual, counter = probe.rewrite_waits(len(patterns))
            assert actual == expected, (patterns, blocks, actual, expected)
            changed = 0
            for prior, following in zip(blocks, actual, strict=True):
                totals["blocks"] += 1
                totals["tpause_instructions_retained"] += sum(inst.opcode == "TPAUSE" for inst in following)
                totals["preserved_instructions"] += sum(row == result for row, result in zip(prior, following, strict=True))
                for source, target in zip(prior, following, strict=True):
                    if source == target:
                        continue
                    changed += 1
                    encoder.set_instruction(OPCODES[source.opcode], source.operands[:1])
                    before, fixup = encoder.encode()
                    assert fixup is None and len(before) == 4
                    assert tuple(inst.mnemonic for inst in decoder.disasm(before, 0)) == ("tpause",)
                    encoder.set_instruction(OPCODES[target.opcode], target.operands)
                    after, fixup = encoder.encode()
                    assert after == b"\xf3\x90" and fixup is None
                    assert tuple(inst.mnemonic for inst in decoder.disasm(after, 0)) == ("pause",)
                    digest.update(before + after)
                    totals["checked_encoded_pairs"] += 1
                    totals["bytes_removed"] += len(before) - len(after)
            count = (count + changed) & 0xFFFFFFFF
            assert counter == count
            digest.update(struct.pack("<2I", count, changed))
            blocks = actual
            totals["worker_calls"] += 1
            totals["rewrites"] += changed
    return dict(**totals, result_sha256=digest.hexdigest())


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
