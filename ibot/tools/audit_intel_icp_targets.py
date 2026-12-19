"""Compare offline promotion thresholds with the official Intel target selector."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R13,
    UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
    UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import (
    TargetPrefix, TargetProfile, block_admits_promotion, frequency_prefix,
    mispredict_prefix, trial_target_count,
)
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)


# Option spelling, name reference, default store, value address, value and width.
OPTIONS = (
    ("execution-count-threshold-for-icp", 0x2119FB, 0x211A3B, 0x2207EB0, 100, 4),
    ("indirect-call-promotion-topn", 0x210AAB, 0x210AE3, 0x2207F90, 3, 4),
    ("indirect-call-promotion-calls-topn", 0x210C9B, 0x210CD3, 0x2208500, 0, 4),
    ("indirect-call-promotion-jump-tables-topn", 0x210E8B, 0x210EC3, 0x22078E8, 0, 4),
    ("icp-calls-total-percent-threshold", 0x2105BB, 0x2105FB, 0x2208940, 30, 4),
    ("icp-calls-remaining-percent-threshold", 0x21049B, 0x2104DB, 0x22085E0, 50, 4),
    ("icp-jt-total-percent-threshold", 0x21037B, 0x2103BB, 0x2208420, 5, 4),
    ("icp-jt-remaining-percent-threshold", 0x21025B, 0x21029B, 0x2208260, 30, 4),
    ("indirect-call-promotion-mispredict-threshold", 0x2106DB, 0x210713, 0x22080F8, 0, 4),
    ("indirect-call-promotion-use-mispredicts", 0x2108C8, 0x210858, 0x2207728, 0, 1),
    ("icp-jump-tables-targets", 0x2114D8, 0x211518, 0x2208340, 1, 1),
    ("icp-inline", 0x2116D8, 0x211668, 0x2207808, 0, 1),
)

LOGIC = {
    "block_count_gate": (0x3533D9, 0x353410),
    "record_count_words": (0x353200, 0x35321B),
    "trial_count": (0x35342A, 0x3534A7),
    "miss_mode_gate": (0x3534E7, 0x35350C),
    "miss_prefix": (0x35350C, 0x353690),
    "load_percentages": (0x35391A, 0x353949),
    "frequency_prefix": (0x353A96, 0x353B42),
    "index_prefix": (0x353E33, 0x353EA3),
    "frequency_miss_gate": (0x3540ED, 0x35417F),
    "site_count_sum": (0x35A7C2, 0x35A7E1),
    "selector_call": (0x35B432, 0x35B454),
}


def observe_options(path, image):
    ranges = dict(LOGIC)
    for name, lea, store, _, _, width in OPTIONS:
        start, end = min(lea, store), max(lea + 17, store + 6 + width)
        ranges[f"default_{name}"] = (start, end)
    indexed, evidence = observe_instruction_ranges(path, image, ranges)

    def expect(address, mnemonic, operands=None):
        inst = indexed[address]
        assert inst.mnemonic == mnemonic, (hex(address), inst.mnemonic)
        if operands is not None:
            assert inst.op_str == operands, (hex(address), inst.op_str)
        return inst

    defaults = {}
    for name, lea, store, where, value, width in OPTIONS:
        spelling = name.encode("ascii") + b"\0"
        assert read_rva(image, rip_target(expect(lea, "lea"), 1), len(spelling)) == spelling
        expect(lea + 12, "call", "0x312030")
        inst = expect(store, "mov")
        assert rip_target(inst, 0) == where and inst.operands[1].imm == value
        assert inst.operands[0].size == width
        defaults[name] = dict(value=value, value_rva=where)

    for address, mnemonic, operand, option_index in (
        (0x3533FE, "mov", 1, 0), (0x353459, "mov", 1, 1),
        (0x35346B, "mov", 1, 2), (0x353460, "mov", 1, 3),
        (0x353926, "mov", 1, 4), (0x353939, "mov", 1, 5),
        (0x35392F, "cmovne", 1, 6), (0x35393F, "cmovne", 1, 7),
        (0x35350C, "mov", 1, 8), (0x3534E7, "cmp", 0, 9),
        (0x3534FF, "cmp", 0, 10),
    ):
        assert rip_target(expect(address, mnemonic), operand) == OPTIONS[option_index][3]
    expect(0x3533D9, "mov", "rax, qword ptr [rdx + 0x98]")
    expect(0x3533E3, "cmp", "rax, -1")
    expect(0x35340A, "jb", "0x35463f")
    expect(0x35320B, "mov", "qword ptr [rdx + 0x20], r10")
    expect(0x353213, "mov", "qword ptr [rdx + 0x28], r11")
    expect(0x35A7D0, "add", "rdx, qword ptr [rax + 0x28]")
    expect(0x35A7D4, "add", "rax, 0x48")
    expect(0x35A7DD, "mov", "qword ptr [rbp + 0x28], rdx")
    expect(0x35B43B, "mov", "qword ptr [rsp + 0x28], rdx")
    expect(0x35B44F, "call", "0x3533a0")

    expect(0x353AD7, "imul", "rdx, r8, 0x64")
    expect(0x353ADE, "jb", "0x353e9f")
    expect(0x353AF2, "jb", "0x353ea3")
    expect(0x353B18, "sub", "r12, r8")
    expect(0x353E3E, "cmp", "rax, 8")
    expect(0x353E42, "jne", "0x353e9c")
    expect(0x353E7E, "inc", "qword ptr [rbp - 0x50]")
    assert rip_target(expect(0x353516, "movsd"), 1) == 0x1753F88
    assert struct.unpack("<d", read_rva(image, 0x1753F88, 8)) == (100.0,)
    expect(0x3535B2, "subsd", "xmm2, xmm0")
    expect(0x353679, "je", "0x353690")
    expect(0x35368A, "jbe", "0x354396")
    expect(0x3540FE, "je", "0x35440f")
    expect(0x354179, "jbe", "0x35438a")
    return defaults, evidence


DATA = 0x1000000
TARGETS = DATA + 0x100
VECTOR = DATA + 0x500
BLOCK = DATA + 0x600
PASS_STATS = DATA + 0x800
RBP = DATA + 0x1900
RSP = DATA + 0x2408


class TargetSelectorProbe:
    """Run the selector with synthetic target vectors and a blank stats object."""

    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        self.machine.mem_map(DATA, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(0x353000, 0x2000)
        for start, end in LOGIC.values():
            if 0x353000 <= start < 0x355000:
                self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_protect(0x353000, 0x2000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_map(0x2207000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(0x1753000, 0x1000)
        self.machine.mem_write(0x1753F88, read_rva(image, 0x1753F88, 8))
        self.machine.mem_protect(0x1753000, 0x1000, UC_PROT_READ)
        for _, _, _, where, value, width in OPTIONS:
            self.put(where, "B" if width == 1 else "I", value)

    def put(self, address, fmt, *values):
        self.machine.mem_write(address, struct.pack("<" + fmt, *values))

    def word(self, address):
        return struct.unpack("<Q", self.machine.mem_read(address, 8))[0]

    def run(self, start, exits, registers=()):
        machine = self.machine
        for register, value in ((UC_X86_REG_RBP, RBP), (UC_X86_REG_RSP, RSP), (UC_X86_REG_R15, 0), *registers):
            machine.reg_write(register, value)
        if len(exits) == 1:
            machine.emu_start(start, exits[0], count=4096)
        else:
            def stop_at_exit(uc, address, size, data):
                if address in exits:
                    uc.emu_stop()
            hook = machine.hook_add(UC_HOOK_CODE, stop_at_exit)
            try:
                machine.emu_start(start, 0, count=4096)
            finally:
                machine.hook_del(hook)
        end = machine.reg_read(UC_X86_REG_RIP)
        assert end in exits, (hex(start), hex(end))
        return end

    def seed_targets(self, targets, site_count, trial):
        for index, profile in enumerate(targets):
            record = TARGETS + 0x48 * index
            self.put(record + 0x20, "QQQQ", profile.misses, profile.count, 0, profile.indices * 8)
        self.put(VECTOR, "QQ", TARGETS, TARGETS + 0x48 * len(targets))
        self.put(RBP + 0xE0, "QQ", VECTOR, site_count)
        self.put(RBP + 0xC0, "Q", PASS_STATS)
        self.put(RBP - 0x58, "QQ", trial, 0)
        self.put(RSP + 0x48, "QQ", 0, 0)

    def frequency(self, targets, site_count, trial, total, remaining, by_target):
        self.seed_targets(targets, site_count, trial)
        self.put(RBP - 0x60, "II", total, remaining)
        self.put(RSP + 0x34, "I", int(by_target))
        self.run(0x353A96, (0x353E9F, 0x353EA3), [
            (UC_X86_REG_R12, site_count), (UC_X86_REG_RBX, int(by_target)),
            (UC_X86_REG_R14, int(not by_target)),
        ])
        length = self.word(RBP - 0x50)
        assert self.machine.reg_read(UC_X86_REG_RDI) == length
        return TargetPrefix(length, self.word(RSP + 0x50))

    def mispredict(self, targets, site_count, trial, threshold):
        self.seed_targets(targets, site_count, trial)
        self.put(0x22080F8, "I", threshold)
        self.run(0x35350C, (0x35361F,), [
            (UC_X86_REG_R8, 0), (UC_X86_REG_R13, trial),
            (UC_X86_REG_RSI, site_count), (UC_X86_REG_RDI, 0),
        ])
        prefix = TargetPrefix(
            self.machine.reg_read(UC_X86_REG_RDI), self.machine.reg_read(UC_X86_REG_R8),
        )
        end = self.run(0x35361F, (0x353690, 0x354396))
        return prefix if end == 0x354396 else TargetPrefix(0, 0)


def compare(image):
    probe = TargetSelectorProbe(image)
    counts = dict(block_gates=0, trial_limits=0, miss_mode_gates=0, frequency_prefixes=0, miss_prefixes=0)
    for minimum, block_count in product((0, 100), (0, 1, 99, 100, 101, 1 << 63, UNKNOWN_COUNT)):
        probe.put(0x2207EB0, "I", minimum)
        probe.put(BLOCK + 0x98, "Q", block_count)
        end = probe.run(0x3533D9, (0x353410, 0x35463F), [
            (UC_X86_REG_RDX, BLOCK), (UC_X86_REG_R13, DATA),
        ])
        assert (end == 0x353410) == block_admits_promotion(block_count, minimum)
        counts["block_gates"] += 1

    for available, limit, override, jump_table in product(range(1, 6), (0, 3), (0, 2, 7), (0, 1)):
        probe.put(0x2207F90, "I", limit)
        probe.put(0x2208500, "I", override if not jump_table else 9)
        probe.put(0x22078E8, "I", override if jump_table else 9)
        probe.put(VECTOR, "QQ", TARGETS, TARGETS + available * 0x48)
        probe.put(RBP + 0xE0, "QQ", VECTOR, 100)
        probe.run(0x35342A, (0x3534A7,), [(UC_X86_REG_RAX, jump_table)])
        assert probe.machine.reg_read(UC_X86_REG_R13) == trial_target_count(available, limit, override)
        counts["trial_limits"] += 1

    for enabled, jump_table, table_by_target in product((0, 1), repeat=3):
        probe.put(0x2207728, "B", enabled)
        probe.put(0x2208340, "B", table_by_target)
        end = probe.run(0x3534E7, (0x35350C, 0x35391A), [(UC_X86_REG_R9, jump_table)])
        assert (end == 0x35350C) == bool(enabled and (not jump_table or table_by_target))
        counts["miss_mode_gates"] += 1

    frequency_cases = []
    for length in range(1, 5):
        for words in product((0, 5, 20, 30, 50, 70), repeat=length):
            if not sum(words):
                continue
            targets = tuple(TargetProfile(word, index + 1, 1 + (index == 2)) for index, word in enumerate(words))
            frequency_cases.append((targets, sum(words), min(length, 3)))
    frequency_cases.append(((TargetProfile(1 << 63, 7, 1), TargetProfile(1, 2, 1)), (1 << 63) + 1, 2))
    for targets, site_count, trial in frequency_cases:
        for total, remaining, by_target in ((30, 50, True), (5, 30, True), (5, 30, False)):
            actual = probe.frequency(targets, site_count, trial, total, remaining, by_target)
            expected = frequency_prefix(targets, site_count, trial, total, remaining, by_target=by_target)
            assert actual == expected, (targets, total, remaining, by_target, actual, expected)
            counts["frequency_prefixes"] += 1

    for words in product((0, 1, 5, 10, 20, 1 << 63), repeat=3):
        targets = tuple(TargetProfile(1, misses) for misses in words)
        for threshold in (0, 5, 10, 20):
            actual = probe.mispredict(targets, 100, 3, threshold)
            expected = mispredict_prefix(targets, 100, 3, threshold)
            assert actual == expected, (words, threshold, actual, expected)
            counts["miss_prefixes"] += 1
    return counts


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
    defaults, ranges = observe_options(args.dll, image)
    result = dict(sha256=digest, ranges=ranges, defaults=defaults, comparisons=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
