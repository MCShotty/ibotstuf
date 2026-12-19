"""Replay the forward vectorizer's register assignment through the lowering driver return."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN, VectorizerLoweringBodyProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges


RANGES = {
    "rewrite_registers_after_body_construction": (0x346C9F, 0x346CDC),
    "recompute_liveness_and_assign_registers": (0x344E81, 0x344E99),
    "construct_register_save_or_restore_block": (0x345001, 0x34502B),
}
CODE = (
    (0x16D000, 0x16F000), (0x1ED000, 0x1EE000), (0x2F2000, 0x2F3000), (0x2F7000, 0x2F8000),
    (0x2F9000, 0x2FA000), (0x302000, 0x303000), (0x345000, 0x346000), (0x38E000, 0x38F000),
    (0x39F000, 0x3A0000), (0x3B9000, 0x3BA000), (0x696000, 0x697000),
    (0x82B000, 0x82D000), (0x84B000, 0x855000),
)
DATA = ((0x1902F90, 0x1902FA0), (0x21D5B28, 0x21D5B29))
EXTENDED_CLASSES = (0x1759280, 0x1759880)
METHODS = {
    0x17533D8: 0x274340, 0x17535A0: 0x2796A0, 0x17535B8: 0x278B90,
    0x1B6E798: 0x278470, 0x1B6E7C8: 0x278590, 0x1B6E818: 0x278590, 0x1B6E838: 0x278140,
    0x1BA4F80: 0x3A5150, 0x1BA4F88: 0x3A52F0, 0x1BA5060: 0x3A7070,
    0x1BA5068: 0x3A70D0, 0x1BA5078: 0x3A70E0, 0x1BA5098: 0x3A7160,
    0x1BA52E8: 0x3A1090, 0x1BA52F0: 0x3A10A0, 0x1BA53C8: 0x39FCE0, 0x1BA5508: 0x3A3130,
    0x1D9EE90: 0x278B90, 0x1D9EEA0: 0x279E70, 0x1D9EEB8: 0x278B90, 0x1D9EEC8: 0x847490, 0x1D9EEE0: 0x27A8D0,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x346CD7, 0x344B00), (0x344E88, 0x84B1E0), (0x344E94, 0x84E110), (0x345026, 0x34C230)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    for slot, rva in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + rva,)
    return dict(ranges=ranges, builder_methods=METHODS, additional_register_classes=EXTENDED_CLASSES,
                support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                         for start, end in (*CODE, *DATA)},
                fixtures=["same supplied register count as in the rounding and body replays",
                          "stop at the original per-loop lowering driver's return"])


class VectorizerLoweringRegisterProbe(VectorizerLoweringBodyProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for slot, rva in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", rva)
        for rva, begin, end, _, _ in register_classes(image):
            if rva in EXTENDED_CLASSES:
                data = read_rva(image, rva, 32)
                mask = unpack("<Q", data[8:16])[0] - image.OPTIONAL_HEADER.ImageBase
                length, = unpack("<H", data[22:24])
                map_ranges(self.machine, image, ((rva, rva + 32), (begin, end), (mask, mask + length)),
                           UC_PROT_READ, reuse_pages=True)
                self.put(rva, "2Q", begin, mask)

    def compare_operands(self, old_rows, new_rows, remapped, assignments):
        for old, new in zip(old_rows, new_rows, strict=True):
            assert (old.opcode, old.location, old.flags) == (new.opcode, new.location, new.flags)
            for (kind, previous), (new_kind, current) in zip(old.operands, new.operands, strict=True):
                assert kind == new_kind
                if kind == REGISTER and previous >= REGISTER_COUNT:
                    assert 0 < current < REGISTER_COUNT and self.names[current]
                    assignments.setdefault(previous, set()).add(current)
                else:
                    assert current == (remapped[previous] if kind == SYMBOL else previous)

    def check_registers(self, load, size, step, taken_exit):
        _, witness = self.check_body(load, size, step, taken_exit)
        initial = self.pointer_vector(self.function + 0x3E0)
        before = witness["graph"]
        self.machine.ctl_flush_tb()
        self.machine.emu_start(SCAFFOLD_RETURN, RETURN, count=4_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) & 255 == 1
        blocks = self.pointer_vector(self.function + 0x3E0)
        assert self.pointer_vector(self.function + 0x410) == blocks and len(blocks) == len(initial) + 2 and not self.locked
        graph = self.describe_graph(blocks, ())
        join, bypass, setup, vector = range(len(blocks) - 4, len(blocks))
        first, restored_exit, original_exit = join - 2, join - 1, join - 3
        remapped = (*range(first + 1), join, setup, vector)
        assert tuple(blocks[i] for i in remapped) == initial
        count = before[0][0]
        saved_names = ("RCX", "RDI", "RDX", "RSI") if load == "VMOVSSrm" else ("RCX", "RDI", "RSI")
        saves = tuple(self.row("PUSH64r", 0, name) for name in saved_names)
        restores = tuple(self.row("POP64r", 0, name) for name in reversed(saved_names))
        assert graph[restored_exit] == (MASK64, restores, ((original_exit, 0, 0),), (first,))
        assert graph[bypass] == (MASK64, saves, ((join, 0, 0),), (0,))
        assert graph[join] == (count, restores, ((1, count, 0),), (first, bypass))
        assert graph[setup][1][:len(saves)] == saves and graph[setup][2:] == (((vector, 0, 0),), (0,))
        assert graph[0][2] == ((bypass, 0, 0), (setup, 0, 0))
        assert graph[first][2:] == (((restored_exit, 0, 0), (join, count, 0)), (vector,))
        assert graph[original_exit][3] == tuple(restored_exit if predecessor == first else predecessor
                                               for predecessor in before[original_exit][3])
        assert graph[vector][2:] == (((first, count, 0), (vector, 0, 0)), (setup, vector))

        assignments = {}
        for i, (old, j) in enumerate(zip(before, remapped, strict=True)):
            assert graph[j][0] == old[0]
            if j == join:
                assert not old[1]
                continue
            rows = graph[j][1][len(saves):] if j == setup else graph[j][1]
            self.compare_operands(old[1], rows, remapped, assignments)
        expected_assignments = 7 if load == "VMOVSSrm" else 6
        assert len(assignments) == expected_assignments
        mismatches = tuple((i, target) for i, (_, rows, edges, _) in enumerate(graph)
                           for row in rows if row.opcode == "JCC_1"
                           for kind, target in row.operands if kind == SYMBOL and target not in {edge[0] for edge in edges})
        assert mismatches == ((0, join), (first, original_exit)) and graph[0][1][-2].operands[0] == (REGISTER, 0)
        names = {register: [self.names[physical] for physical in sorted(values)] for register, values in sorted(assignments.items())}
        totals = dict(cases=1, native_returns=1, spill_blocks=2, saved_registers=len(saves),
                      assigned_virtual_registers=len(assignments), unrepaired_branches=len(mismatches))
        return totals, dict(load=load, loop_blocks=size, step=step, taken_exit=taken_exit, graph=graph,
                            register_assignments=names, saved=saved_names, mismatched_branch_targets=mismatches)


def compare(probe):
    totals, witnesses = Counter(), []
    for load, size, step, taken_exit in product(("MOV64rm", "VMOVSSrm"), (1, 2), (-3, 3), (False, True)):
        counts, witness = probe.check_registers(load, size, step, taken_exit)
        totals.update(counts)
        if (size, step, taken_exit) == (1, -3, False):
            witnesses.append(witness)
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringRegisterProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
