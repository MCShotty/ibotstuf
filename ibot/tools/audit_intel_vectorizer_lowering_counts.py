"""Replay the 64-bit recurrence arithmetic used by the vectorizer's exit analysis."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_recurrences import VectorizerLoweringRecurrenceProbe
from .audit_intel_x86_shortening import MASK64, map_ranges


SOLVE, GET_RECURRENCE = 0x8342D0, 0x836080
RANGES = {
    "solve_recurrence_against_zero": (SOLVE, 0x8345FE),
    "factor_even_step_and_compute_modular_quotient": (0x8364B0, 0x8366BD),
    "build_uniform_count_record": (0x4FBD10, 0x4FBD45),
}
CODE = (
    (0x453000, 0x454000), (0x456000, 0x457000), (0x458000, 0x459000), (0x45A000, 0x45B000),
    (0x481000, 0x482000), (0x486000, 0x487000), (0x488000, 0x489000), (0x48D000, 0x48F000),
    (0x497000, 0x498000), (0x4C1000, 0x4C2000), (0x4F1000, 0x4F7000), (0x4F8000, 0x4F9000),
    (0x4FB000, 0x4FC000), (0x506000, 0x508000), (0x51F000, 0x520000), (0x546000, 0x548000),
    (0x550000, 0x551000), (0x834000, 0x835000), (0xAC4000, 0xAC5000), (0xAC6000, 0xAC8000),
    (0x170B000, 0x170C000),
)
DATA = ((0x18EF468, 0x18EF46C),)
ZERO_DATA = 0x22138B8
INITIALS = (-16, -7, -3, 0, 3, 7, 16)
STEPS = (-8, -7, -6, -4, -3, -2, -1, 1, 2, 3, 4, 6, 7, 8)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x83435A, "cmp", "cx, 8"), (0x83436E, "cmp", "qword ptr [rax + 0x30], r9"),
        (0x834378, "cmp", "qword ptr [rax + 0x28], 2"), (0x834482, "call", "0x8364b0"),
        (0x8345C6, "call", "0x4fbd10"), (0x8364FD, "bsf", "rax, rax"),
        (0x83654B, "shr", "rax, cl"), (0x83656D, "call", "0x455ea0"),
        (0x836589, "call", "0x458920"), (0x836598, "call", "0x456300"),
        (0x83664E, "call", "0x4f3b30"), (0x836671, "call", "0x4f5bb0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    section = image.get_section_by_rva(ZERO_DATA)
    offset = ZERO_DATA - section.VirtualAddress
    assert section.SizeOfRawData <= offset and offset + 4 <= section.Misc_VirtualSize
    return dict(ranges=ranges, support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                       for start, end in (*CODE, *DATA)},
                zero_initialized_data=ZERO_DATA,
                fixtures=["original lifted recurrence from decoded instructions",
                          "native expression construction from its initializer and update",
                          "supply the recurrence owner, a different loop, or a constant to the arithmetic helper",
                          "observe three count expressions before the exit-analysis caller consumes them"])


def count_bits(start, step):
    bits = step & MASK64
    zeros = (bits & -bits).bit_length() - 1
    inverse = pow(bits >> zeros, -1, 1 << (64 - zeros))
    return ((-start * inverse) & MASK64) >> zeros


class VectorizerLoweringCountProbe(VectorizerLoweringRecurrenceProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        page = ZERO_DATA & -4096
        if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 4096, UC_PROT_READ)
        self.put(ZERO_DATA, "I", 0)
        for site in self.service_hooks:
            if any(start <= site < end for start, end in CODE):
                self.machine.mem_write(site, b"\xc3")

    def read_count(self, expression):
        kind, = self.get(expression + 0x18, "H")
        if kind == 16:
            return None
        assert kind == 0
        constant, = self.get(expression + 0x20, "Q")
        assert self.get(constant, "B") == (0x11,)
        bits, width = self.get(constant + 0x18, "QI")
        assert width == 64
        return bits

    def solve(self, backend, result, expression, loop):
        self.put(self.stack_pointer + 0x28, "2Q", 0, 0)
        assert self.call(SOLVE, ((UC_X86_REG_RCX, backend), (UC_X86_REG_RDX, result),
                                 (UC_X86_REG_R8, expression), (UC_X86_REG_R9, loop)), count=400_000) == result
        assert self.get(result + 0x18, "B") == (0,)
        counts = tuple(self.read_count(value) for value in self.get(result, "3Q"))
        assert counts[0] == counts[2]
        return counts

    def check_counts(self, start, step, size):
        _, loop, state, phi, _, _ = self.prepare_recurrence("xor", "add", step, size, False, initial_addend=start)
        backend, = self.get(state + 0x88, "Q")
        expression = self.call(GET_RECURRENCE, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, phi)), count=400_000)
        assert self.get(expression + 0x18, "H") == (8,)
        terms, length, owner = self.get(expression + 0x20, "3Q")
        assert length == 2 and owner == loop
        initial, increment = self.get(terms, "2Q")
        assert (self.read_count(initial), self.read_count(increment)) == (start & MASK64, step & MASK64)
        result, other_loop = self.reserve(0x68), self.reserve(0xA0)
        count, _, _ = actual = self.solve(backend, result, expression, loop)
        expected = count_bits(start, step)
        assert actual == (expected, MASK64, expected), (start, step, size, actual, expected)
        assert self.solve(backend, result, expression, other_loop) == (None, None, None)
        assert self.solve(backend, result, initial, loop) == ((None,) * 3 if start else (0,) * 3)
        reaches_zero = ((start + count * step) & MASK64) == 0
        assert reaches_zero == (start % (step & -step) == 0)
        return count, reaches_zero


def compare(probe):
    totals, witnesses = Counter(), []
    for start, step, size in product(INITIALS, STEPS, (1, 2)):
        count, reaches_zero = probe.check_counts(start, step, size)
        totals.update(recurrences=1, mismatched_loops=1, constant_inputs=1,
                      counts_reaching_zero=reaches_zero, counts_with_nonzero_residue=not reaches_zero,
                      counts_with_top_bit_set=bool(count >> 63))
        if size == 1 and start in (-3, 0, 3) and step in (-6, -1, 1, 2, 3, 6):
            witnesses.append(dict(initial=start, step=step, count=f"{count:#018x}", reaches_zero=reaches_zero))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringCountProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
