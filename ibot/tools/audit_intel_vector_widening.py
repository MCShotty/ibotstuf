"""Replay Intel's vector width maps and native lane-insertion and stride recipes."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_ntstore import COMPARE, RANGES as NT_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vector_pairs import REGISTER_INFO, VectorPairProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, INST, OPCODE_COUNT, RETURN, VTABLE, map_ranges


WIDEN, REWRITE_STRIDE, MATCHED, ABSENT, EXCLUDED = 0x3A7B70, 0x3A809D, 0x3A81BA, 0x3A8E14, 0x3A8E7E
WIDTHS = REGISTER_INFO + 0x100
TABLES = ((0x1B6F4E0, 324), (0x1B6EEF0, 377))
RANGES = {
    "widen_instruction_and_insert_high_lane": (WIDEN, 0x3A8F21),
    "revector_instruction_dispatch": (0x395B93, 0x395BC0),
    "skip_compare_or_test": NT_RANGES["skip_compare_or_test"],
}


def read_tables(image):
    mappings = []
    for rva, count in TABLES:
        data = read_rva(image, rva, count * 4)
        pairs = tuple(struct.iter_unpack("<2H", data))
        assert tuple(source for source, _ in pairs) == tuple(sorted({source for source, _ in pairs}))
        mappings.append(pairs)
    return tuple(mappings)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x358, 8))[0] == image.OPTIONAL_HEADER.ImageBase + WIDEN
    assert rip_target(instructions[0x3A8103], 1) == TABLES[0][0] and rip_target(instructions[0x3A813E], 1) == TABLES[1][0]
    for site, mnemonic, operands in (
        (0x395BB5, "mov", "byte ptr [rsp + 0x20], 0"), (0x395BBA, "call", "qword ptr [rax + 0x358]"),
        (0x3A7BAA, "cmp", "byte ptr [rbp + 0xe0], r15b"), (0x3A7BC6, "mov", "rax, qword ptr [r14 + 0x1d8]"),
        (0x3A7BD1, "cmp", "dl, 0x10"), (0x3A7EC8, "cmp", "dl, 0x20"),
        (0x3A80A5, "add", "rax, rax"), (0x3A811F, "cmp", "eax, esi"), (0x3A815F, "cmp", "eax, esi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, width_tables=[dict(rva=rva, entries=count,
                                                 sha256=hashlib.sha256(read_rva(image, rva, count * 4)).hexdigest())
                                             for rva, count in TABLES],
                fixtures=["decoded x86 instructions and native register-width cache", "instruction and operand allocation"])


class VectorWideningProbe(VectorPairProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((rva, rva + count * 4) for rva, count in TABLES), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x160, "Q", COMPARE)
        self.put(VTABLE + 0x358, "Q", WIDEN)
        widths = bytearray(len(self.registers))
        for _, _, _, width, registers in register_classes(image):
            for register in registers:
                widths[register] = width & 0xFF
        self.machine.mem_write(WIDTHS, bytes(widths))
        self.put(BUILDER + 0x1D8, "Q", WIDTHS)
        for site in (REWRITE_STRIDE, MATCHED, ABSENT, EXCLUDED):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=site, end=site)
        self.stop_at_selection = False

    def stop_at_end(self, uc, address, size, data):
        if address in (REWRITE_STRIDE, MATCHED, ABSENT, EXCLUDED) and self.stop_at_selection:
            uc.emu_stop()
        else:
            super().stop_at_end(uc, address, size, data)

    def compare_catalogue(self):
        first, second = (dict(rows) for rows in read_tables(self.image))
        totals = Counter()
        self.stop_at_selection = True
        for opcode in range(OPCODE_COUNT):
            name = self.opcode_name(opcode)
            self.put(INST, "IIQQII", opcode, 0, 0, INST + 32, 0, 0)
            for reg, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, BUILDER),
                               (UC_X86_REG_RDX, 0), (UC_X86_REG_R8, INST)):
                self.machine.reg_write(reg, value)
            self.put(self.stack_pointer, "Q", RETURN)
            self.put(self.stack_pointer + 0x28, "2Q", 0, 0)
            self.machine.emu_start(WIDEN, RETURN, count=2048)
            pc = self.machine.reg_read(UC_X86_REG_RIP)
            flags, = self.get(DESCRIPTORS - 32 * opcode + 0x10, "I")
            excluded = bool(flags & 0x400) or 0x4E6 <= opcode < 0x50A or 0x130B <= opcode < 0x131F
            if excluded:
                expected = EXCLUDED
                totals["excluded"] += 1
            elif name == "ADD64ri8":
                expected = REWRITE_STRIDE
                totals["stride_recipe"] += 1
            elif opcode in first or opcode in second:
                expected = MATCHED
                target = self.machine.reg_read(UC_X86_REG_RCX) & 0xFFFF
                assert target == (first[opcode] if opcode in first else second[opcode]), name
                totals["map_256_to_512" if opcode in first else "map_128_to_256"] += 1
            else:
                expected = ABSENT
                totals["no_width_mapping"] += 1
            assert pc == expected, (name, hex(pc), hex(expected))
        self.stop_at_selection = False
        assert sum(totals.values()) == OPCODE_COUNT
        return dict(totals)

    def rewrite_one(self, source, expand_lanes, stride=0):
        self.heap_cursor, self.allocations = self.heap_base, {}
        result, original = self.reserve(24), self.reserve(0xD0)
        first = self.write_block_code(original, (source,), 0)
        self.put(self.stack_pointer + 0x28, "Qq", int(expand_lanes), stride)
        returned = self.call(WIDEN, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, first)), count=30_000)
        assert returned == result
        output = self.read_block_code(result)
        return output, self.read_block_code(original)[0]


def compare(image):
    probe = VectorWideningProbe(image)
    catalogue = probe.compare_catalogue()
    encoder = EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    totals, samples = Counter(), {}

    def encode(row):
        encoder.set_instruction(probe.opcodes[row.opcode], row.operands)
        data, fixup = encoder.encode()
        assert fixup is None
        decoded, = decoder.disasm(data, 0)
        assert decoded.size == len(data)
        return data, decoded

    for prefix in ("XMM", "YMM", "ZMM", "RAX"):
        for index in (0, 7, 15) if prefix != "RAX" else (None,):
            register_name = f"{prefix}{index}" if index is not None else prefix
            register = probe.registers.index(register_name)
            operand = (REGISTER, register)
            input_opcode = {"XMM": "VADDPSrr", "YMM": "VADDPSYrr", "ZMM": "VADDPSZrr", "RAX": "MOV64rr"}[prefix]
            source = Row(input_opcode, 0x4000, (operand,) * (2 if prefix == "RAX" else 3))
            output, original = probe.rewrite_one(source, True)
            assert original == source
            opcodes = {"XMM": ("VINSERTI128rr", "VINSERTI32x8Zrr"), "YMM": ("VINSERTI32x8Zrr",)}.get(prefix, ())
            expected = tuple(Row(name, 0, (operand, operand, operand, (IMMEDIATE, 1))) for name in opcodes)
            assert output == expected, (register_name, output)
            widths = {"VINSERTI128rr": ("ymm", "xmm"), "VINSERTI32x8Zrr": ("zmm", "ymm")}
            observed = []
            for row in output:
                raw, decoded = encode(row)
                wide, narrow = widths[row.opcode]
                names = tuple(decoded.reg_name(item.reg) for item in decoded.operands[:3])
                assert names == (f"{wide}{index}", f"{wide}{index}", f"{narrow}{index}") and decoded.operands[3].imm == 1
                assert decoded.mnemonic == ("vinserti128" if row.opcode == "VINSERTI128rr" else "vinserti32x8")
                observed.append((decoded.mnemonic, decoded.op_str, raw.hex()))
            totals.update(lane_inputs=1, generated_inserts=len(output))
            if index in (None, 0):
                samples[register_name] = observed

    stride_cases = []
    base = probe.registers.index("RAX")
    for stride in range(-128, 128):
        source = Row("ADD64ri8", 0x4000, ((REGISTER, base), (REGISTER, base), (IMMEDIATE, stride)))
        output, updated = probe.rewrite_one(source, False)
        expected = source._replace(operands=(*source.operands[:2], (IMMEDIATE, stride * 2)))
        assert output == (expected,) and updated == expected
        raw, decoded = encode(output[0])
        encoded = (stride * 2 + 128) % 256 - 128
        assert decoded.mnemonic == "add" and decoded.operands[1].imm == encoded
        totals.update(stride_inputs=1, stride_immediates_outside_encoding=encoded != stride * 2)
        if stride in (-128, -65, -64, 63, 64, 127):
            stride_cases.append(dict(source=stride, rewritten=stride * 2, decoded=encoded, emitted=raw.hex()))
    tables = [[(probe.opcode_name(source), probe.opcode_name(target)) for source, target in entries]
              for entries in read_tables(image)]
    return dict(catalogue=catalogue, output_comparison=dict(totals), lane_samples=samples, stride_samples=stride_cases,
                opcode_maps={"256_to_512": tables[0], "128_to_256": tables[1]})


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
