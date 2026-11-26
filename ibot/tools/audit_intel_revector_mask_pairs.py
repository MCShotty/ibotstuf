"""Replay Intel's removal of inverse vector and mask conversions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_alternate_summary import COLLECT_REGISTERS, COLLECT_SLOT, RANGES as REGISTER_RANGES
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import LiveTransferProbe, WORD_COUNT
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_admission import RANGES as ADMISSION_RANGES
from .audit_intel_revector_lanes import LaneInitializationProbe
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, INST, OPCODE_COUNT, OPERANDS, VTABLE, map_ranges


PRUNE, COPY_REGISTERS = 0x395CF0, 0x3A7980
DEFINED_ALIASES, DEFINED_MASKS = 0x5E20000, 0x5E27000
RANGES = {
    **{name: ADMISSION_RANGES[name] for name in ("remove_redundant_register_copies", "read_copy_registers")},
    **{name: REGISTER_RANGES[name] for name in ("collect_register_operands_and_implicit_reads",)},
}
FORMS = {f"VPMOV{direction}Z{width}rr" for direction in ("D2M", "M2D") for width in ("128", "256", "")}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + COLLECT_SLOT, 8))[0] == image.OPTIONAL_HEADER.ImageBase + COLLECT_REGISTERS
    for site, mnemonic, operands in (
        (0x395E56, "cmp", "word ptr [rsp + 0x28], r15w"), (0x395E5E, "cmp", "word ptr [rbp - 0x7f], bx"),
        (0x395ECC, "call", "qword ptr [rax + 0x698]"), (0x395EE4, "bt", "rax, rdx"),
        (0x395EEC, "cmovb", "r14d, r13d"), (0x395F5B, "call", "0x2af220"),
        (0x395F9A, "call", "0x2af220"), (0x395FCB, "inc", "r13d"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    table = read_rva(image, 0x3A79CC, 47)
    assert table == struct.pack("<2I", 0x3A79AB, 0x3A79C2) + bytes(3) + bytes((1,)) * 33 + bytes(3)
    return dict(ranges=ranges, opcode_selector_sha256=hashlib.sha256(table).hexdigest(),
                fixtures=["decoded blocks with terminal branch", "register metadata and allocation"])


class MaskPairProbe(LaneInitializationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["collect_register_operands_and_implicit_reads"],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + COLLECT_SLOT, "Q", COLLECT_REGISTERS)
        self.machine.mem_map(DEFINED_ALIASES, 0xD000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(BUILDER + 0x1C0, "Q", DEFINED_ALIASES)
        _, _, self.defined_aliases = decode_aliases(image)
        for register, aliases in self.defined_aliases.items():
            LiveTransferProbe.put_mask(self, DEFINED_ALIASES + 72 * register,
                                       DEFINED_MASKS + WORD_COUNT * 8 * register, aliases)

    def classify(self):
        lhs, rhs = self.register("K1"), self.register("YMM0")
        result = self.heap_base
        for opcode, index in self.opcodes.items():
            self.put_instruction(INST, OPERANDS, index, 0, 0x4100, (lhs, rhs))
            assert self.call(COPY_REGISTERS, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, result),
                                             (UC_X86_REG_R8, INST)), count=80) == result
            expected = (rhs[1], lhs[1]) if opcode in FORMS else (0, 0)
            assert self.get(result, "2H") == expected, opcode
        assert len(self.opcodes) == OPCODE_COUNT

    def prune(self, rows, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        context, owner, block = (self.reserve(size) for size in (0x480, 0x500, 0xD0))
        self.put(context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        self.put(owner + 0xA0, "Q", context)
        self.put(block + 0x68, "Q", owner)
        self.write_block_code(block, rows, spare)
        self.call(PRUNE, ((UC_X86_REG_RCX, block), (UC_X86_REG_RDX, context)), count=100_000)
        return self.read_block_code(block)


def prune_model(rows, defined_aliases):
    body = list(rows)
    index = 0
    while index < len(body):
        row = body[index]
        if row.opcode in FORMS:
            dest, source = row.operands
            selected = None
            for other_index in range(index + 1, len(body)):
                other = body[other_index]
                if other.opcode in FORMS and other.operands == (source, dest):
                    selected = other_index
                elif any(kind == REGISTER and dest[1] in defined_aliases[reg] for kind, reg in other.operands):
                    selected = None
            if selected is not None:
                del body[selected]
                del body[index]
        index += 1
    return tuple(body)


def compare(image):
    probe = MaskPairProbe(image)
    probe.classify()
    totals, samples = Counter(checked_opcodes=OPCODE_COUNT, recognized_forms=len(FORMS)), {}
    nop = Row("NOOP", 0)
    tail = Row("JMP_1", 0, ((SYMBOL, EXPRESSION),))
    for (width, vector_prefix), first_is_mask, register_index, spare in product(
        (("128", "XMM"), ("256", "YMM"), ("", "ZMM")), (False, True), (0, 7), (0, 8),
    ):
        vec = probe.register(f"{vector_prefix}{register_index}")
        other_vec = probe.register(f"{vector_prefix}{register_index + 1}")
        k1, k2 = map(probe.register, ("K1", "K2"))
        d2m = Row(f"VPMOVD2MZ{width}rr", 0, (k1, vec))
        m2d = Row(f"VPMOVM2DZ{width}rr", 0, (vec, k1))
        first, reverse = (d2m, m2d) if first_is_mask else (m2d, d2m)
        dest = first.operands[0]
        wrong_dest = other_vec if first_is_mask else k2
        almost_inverse = reverse._replace(operands=(wrong_dest, dest))
        second_d2m, second_m2d = d2m._replace(operands=(k2, other_vec)), m2d._replace(operands=(other_vec, k2))
        alias_witnesses = tuple(
            Row(opcode, 0, (probe.register(f"{prefix}15"), probe.register(f"{prefix}{register_index}"),
                           probe.register(f"{prefix}15")))
            for opcode, prefix in (("VADDPSrr", "XMM"), ("VADDPSYrr", "YMM"), ("VADDPSZrr", "ZMM"))
        )
        after_k_use = Row("KMOVWkk", 0, (k2, k1))
        after_k_def = Row("KMOVWkk", 0, (k1, k2))
        matching_use = after_k_use if first_is_mask else alias_witnesses[("XMM", "YMM", "ZMM").index(vector_prefix)]
        cases = {
            "adjacent": (first, reverse), "separated": (first, nop, reverse),
            "use_before_inverse": (first, matching_use, reverse), "use_after_inverse": (first, reverse, matching_use),
            "two_inverses": (first, reverse, reverse), "wrong_inverse": (first, almost_inverse),
            "later_inverse_reselects": (first, reverse, matching_use, reverse),
            "two_disjoint_pairs": (first, reverse, second_d2m, second_m2d),
            "definition_after_inverse": (first, reverse, after_k_def),
        }
        for prefix, other in zip(("XMM", "YMM", "ZMM"), alias_witnesses, strict=True):
            cases[f"{prefix.lower()}_after_inverse"] = (first, reverse, other)
        for name, code in cases.items():
            rows = tuple(row._replace(location=0x4100 + index) for index, row in enumerate((*code, tail)))
            expected = prune_model(rows, probe.defined_aliases)
            output = probe.prune(rows, spare)
            assert output == expected, (name, rows, output, expected)
            totals.update(blocks=1, deleted_instructions=len(rows) - len(output), preserved=len(rows) == len(output))
            if width == "256" and register_index == 0 and spare == 0:
                samples[f"{'mask' if first_is_mask else 'vector'}/{name}"] = [
                    (row.opcode, row.location - 0x4100) for row in output]
    return dict(totals=dict(totals), removed_conversion_forms=sorted(FORMS), samples=samples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
