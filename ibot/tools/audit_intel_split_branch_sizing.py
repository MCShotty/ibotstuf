"""Replay x86 fallthrough repair and branch sizing inside Intel's split decision."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RSP

from ibot.reference.function_splitting import cold_split_size_improves
from ibot.reference.x86_relaxation import fixup_needs_relaxation
from .audit_intel_branch_fixup import RANGES as FIXUP_RANGES
from .audit_intel_icp_callee_liveness import RANGES as SYMBOL_RANGES
from .audit_intel_icp_index_fetch import RANGES as VECTOR_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_source_rewrite import RANGES as REWRITE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS, ASSEMBLER, STREAM_VTABLE
from .audit_intel_split_pipeline import CONTEXT, FUNCTION, SECTIONS, WRITER, WRITER_VTABLE, SplitMeasurementProbe, expected_measurement
from .audit_intel_x86_emission import BACKEND, BACKEND_VTABLE, EMIT_CONTEXT
from .audit_intel_x86_shortening import MC_INFO, VTABLE, map_ranges


RANGES = {
    "resolve_branch_target": SYMBOL_RANGES["read_plain_symbol_reference"],
    "find_cfg_successor": (0x2C42C0, 0x2C42FF),
    "append_terminator": (0x2C4380, 0x2C447C),
    "build_short_jump": (0x3ADE10, 0x3ADE81),
    "make_symbol_reference": (0x2B8F50, 0x2B9038),
    "update_pseudo_count": VECTOR_RANGES["update_instruction_count"],
    "move_remaining_instructions": VECTOR_RANGES["move_remaining_instructions"],
    "copy_inline_jump_operands": REWRITE_RANGES["swap_instruction_operands"],
    "elf_stream_relaxable_instruction": (0x7CE420, 0x7CE52B),
    "stream_relaxable_instruction": (0xB92A60, 0xB92BFF),
    "check_elf_symbol_expression": (0x7CE830, 0x7CE8DF),
    "bind_label_in_elf_fragment": (0x7CD290, 0x7CD2DE),
    "bind_label_at_offset": (0xB91F40, 0xB91F96),
    "register_referenced_label": (0xB91E40, 0xB91E4C),
    "relax_encoded_instruction": (0x30AE40, 0x30B19A),
    "evaluate_encoded_fixup": (0x30B870, 0x30BBC4),
    "classify_unpadded_branch": (0x76D3B0, 0x76D461),
    "backend_relax_fixup": (0x307190, 0x3071AD),
    "get_x86_fixup_kind": FIXUP_RANGES["get_fixup_kind"],
    "should_force_relocation": FIXUP_RANGES["should_force_relocation"],
    **{name: FIXUP_RANGES[name] for name in ("evaluate_assembler_expression", "evaluate_expression_for_fixup",
       "combine_symbol_arithmetic", "try_to_fold_symbol_difference", "check_symbol_definition", "get_symbol_fragment")},
}
DATA = ((0x1D2B4A0, 0x1D2B578), (0x1902D30, 0x1902E20))
METHODS = {
    VTABLE: {0x800: 0x3ADE10, 0x5D8: 0x3A2B20},
    STREAM_VTABLE: {0x38: 0xB91E40, 0x520: 0x7CD290, 0x528: 0x7CE420},
    BACKEND_VTABLE: {0x38: 0x76F860, 0x40: 0x76F890, 0x60: 0x274520},
}
LOCK, UNLOCK = 0x3B5EB0, 0x3B5EC0
ARENA = 0x57A0000
ASM_INFO, EXPRESSIONS, RESOLVE, RELOCATE = (ARENA + offset for offset in (0, 0x1000, 0x100, 0x200))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slots in METHODS.items():
        for slot, target in slots.items():
            assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x2C43E7, "call", "qword ptr [rax + 0x800]"), (0x3ADE19, "mov", "dword ptr [rdx], 0x7ab"),
        (0x7CE42B, "call", "0xb92a60"), (0x30AFD6, "call", "qword ptr [rax + 0x20]"),
        (0x30B142, "call", "qword ptr [rax + 0x78]"), (0x30BB6C, "call", "qword ptr [rax + 0x18]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, methods=METHODS, native_pipeline="split-pipeline.json",
                synthetic_inputs=["decoded x86 functions and profile counts", "local object-writer resolution",
                                  "relocation sink", "uncontended locks and runtime services"])


class BranchSplitProbe(SplitMeasurementProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x3000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        for table, slots in METHODS.items():
            for slot, target in slots.items():
                self.put(table + slot, "Q", target)
        self.put(CONTEXT + 0x360, "Q", EMIT_CONTEXT)
        self.put(EMIT_CONTEXT + 0xB8, "Q", ASM_INFO)
        self.put(WRITER_VTABLE + 0x18, "2Q", RELOCATE, RESOLVE)
        for address, callback in ((RESOLVE, self.resolve), (RELOCATE, self.relocate),
                                  (LOCK, self.lock), (UNLOCK, self.unlock)):
            if address in (LOCK, UNLOCK):
                map_ranges(self.machine, image, ((address, address + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def measure(self, uc, address, size, data):
        first = not self.measurements
        super().measure(uc, address, size, data)
        if first:
            self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x2000)
            self.locked = False
            self.branches = []
            blocks, count = self.get(FUNCTION + 0x3E0, "QI")
            self.blocks = self.get(blocks, f"{count}Q")
            for source, destination in self.edges:
                targets = self.reserve(8)
                self.put(targets, "Q", self.blocks[destination])
                self.put(self.blocks[source] + 0x28, "QI", targets, 1)
        self.relocations = []

    def create_streamer(self, uc, address, size, data):
        super().create_streamer(uc, address, size, data)
        self.put(BACKEND + 0x18, "Q", MC_INFO)

    def resolve(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == WRITER
        symbol, source = uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9)
        target, = self.get(symbol, "Q")
        local = bool(target and self.get(source + 8, "Q") == self.get(target + 8, "Q"))
        uc.reg_write(UC_X86_REG_RAX, int(local))

    def relocate(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == WRITER
        fragment, fixup = uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9)
        offset, kind = self.get(fixup + 8, "QI")
        value_slot, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x30, "Q")
        self.relocations.append((fragment, kind, offset))
        self.put(value_slot, "q", -4)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x368
        self.locked = True
        uc.reg_write(UC_X86_REG_RAX, 0)

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x368
        self.locked = False

    def record_measurement(self, uc, address, size, data):
        super().record_measurement(uc, address, size, data)
        assert not self.locked
        triples = []
        count, = self.get(ASSEMBLER + 0x30, "I")
        for section_index, section in enumerate(self.get(SECTIONS, f"{count}Q")):
            chain, = self.get(section + 8, "Q")
            fragment, = self.get(chain, "Q")
            while fragment:
                kind, = self.get(fragment + 0x1C, "B")
                if kind == 5:
                    storage, length = self.get(fragment + 0x30, "2Q")
                    data = bytes(self.machine.mem_read(storage, length)).hex()
                    offset, = self.get(fragment + 0x10, "Q")
                    relocation = tuple((fixup_kind, field) for pointer, fixup_kind, field in self.relocations
                                       if pointer == fragment)
                    triples.append((section_index, offset, data, relocation))
                fragment, = self.get(fragment, "Q")
        self.branches.append(tuple(triples))


def expected_branch_measurement(fragments, lengths, source, target):
    widths = list(lengths)
    cross_section = fragments[source] != fragments[target]
    if target == source + 1 and not cross_section:
        return expected_measurement(fragments, [(n, 1, 0, 0) for n in widths], False), ()
    if target > source:
        short_distance = sum(widths[source + 1:target])
    else:
        short_distance = -sum(widths[target:source + 1]) - 2
    near = fixup_needs_relaxation(short_distance, resolved=not cross_section)
    width = 5 if near else 2
    widths[source] += width
    measurement = expected_measurement(fragments, [(n, 1, 0, 0) for n in widths], False)
    ranges = measurement[2]
    branch_offset = ranges[source][1] - width
    delta = -4 if cross_section else ranges[target][0] - ranges[source][1]
    encoded = (b"\xe9" if near else b"\xeb") + delta.to_bytes(width - 1, "little", signed=True)
    relocation = ((136, 1),) if cross_section else ()
    return measurement, ((fragments[source], branch_offset, encoded.hex(), relocation),)


def compare(image):
    probe = BranchSplitProbe(image)
    probe.put(ALIGN_BLOCKS, "B", 0)
    rax = REGISTER, probe.registers["RAX"]
    wide = ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)))
    nop, ret = ("NOOP", ()), ("RET64", ())
    cases = []
    for cold_length in (1, 2, 5, 6, 7, 16):
        cases.append(((80, 0), (3, cold_length), 0, 1, (0, 1)))
    for distance in (1, 2, 62, 126, 127, 128, 129, 161):
        cases.append(((80, 0, 40, 0), (3, distance, 1, 12), 0, 2, (0, 0, 0, 1)))
        cases.append(((80, 40, 0), (1, distance + 1, 3), 1, 0, (0, 0, 1)))
    for short_distance in (-129, -128, -127, -4):
        cases.append(((80, 0), (1, -short_distance - 3), 1, 0, (0, 1)))
    totals = Counter(cases=0, retained=0, reverted=0, original_fallthroughs=0, cross_section_branches=0,
                     short_branches=0, widened_branches=0, rollback_preserves_decoded_jump=0, repaired_fallthroughs=0)
    digest = hashlib.sha256()
    for (number, (counts, lengths, source, target, trial)), (align, threshold) in product(
        enumerate(cases), ((2, 0), (2, 2), (8, 0)),
    ):
        initial = (0,) * len(counts)
        rows = []
        for i, length in enumerate(lengths):
            fixed = int(i != source)
            wide_count, nop_count = divmod(length - fixed, 10)
            instructions = (wide,) * wide_count + (nop,) * nop_count
            rows.append((1, 0, 0, instructions + (ret,) * fixed))
        probe.rows = tuple(rows)
        probe.edges = ((source, target),)
        actual = probe.split(counts, (True,) * len(counts), initial, 80, 1.0, None, align, threshold)
        first, old_branches = expected_branch_measurement(initial, lengths, source, target)
        second, new_branches = expected_branch_measurement(trial, lengths, source, target)
        assert probe.emitted == [first, second], (number, probe.emitted, first, second)
        assert probe.branches == [old_branches, new_branches], (number, probe.branches, old_branches, new_branches)
        retained = cold_split_size_improves(first[1][0], second[1][0], align, threshold)
        expected = (trial, 2, second[1]) if retained else (initial, 2, (0, 0))
        assert actual == expected, (number, align, threshold, actual, expected)
        end, = probe.get(probe.blocks[source] + 8, "Q")
        jump, = probe.get(end - 32, "I")
        assert (jump == 0x7AB) == bool(new_branches)
        totals["cases"] += 1
        totals["retained"] += retained
        totals["reverted"] += not retained
        totals["original_fallthroughs"] += not old_branches
        totals["cross_section_branches"] += sum(bool(relocation) for _, _, _, relocation in old_branches + new_branches)
        totals["short_branches"] += sum(code.startswith("eb") for _, _, code, _ in old_branches + new_branches)
        totals["widened_branches"] += sum(code.startswith("e9") for _, _, code, _ in old_branches + new_branches)
        totals["rollback_preserves_decoded_jump"] += not retained and jump == 0x7AB
        probe.call(0x2A71B0, ((UC_X86_REG_RCX, FUNCTION),), count=30_000)
        end, = probe.get(probe.blocks[source] + 8, "Q")
        repaired, = probe.get(end - 32, "I")
        assert (repaired == 0x7AB) == bool(new_branches if retained else old_branches)
        totals["repaired_fallthroughs"] += jump == 0x7AB and repaired != jump
        digest.update(json.dumps((number, align, threshold, actual, probe.emitted, probe.branches, jump, repaired)).encode())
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
