"""Replay the default memory address sanitization in Intel's misprediction pass."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.mispredict import AddressComputation, MemoryAddress, sanitize_memory_address, walk_region
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_region_entry import block, node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_mispredict_simple_moves import OPCODES as STAGED_OPCODES, SimpleMovesProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, DESCRIPTORS, MC_ANALYSIS, MC_INFO, OPCODE_COUNT, VTABLE, map_ranges


SANITIZE, WALK, BLOCK_WORKER, SCRATCH = 0x85E0B0, 0x860E50, 0x85E180, 0x8591A0
USE_GEP, OPTION_INIT, OPTION_DEFAULT = 0x222A2E8, 0x233640, 0x233708
FOLD_QUERY, FOLD_SEARCH, FOLD_INIT = 0x2DF7B0, 0x777030, 0x7773A0
GEP_VTABLE, COPIED_VTABLE = 0x1D9F068, 0x1D9F048
REMAP, TOP, TLS, FOLD_RESULT = (REGION + offset for offset in (0x1600, 0x1700, 0x1800, 0x1C00))
FOLD_VECTOR = 0x5400000
FOLD_TABLES = (
    (0x1D53D40, 0x1D54DC0, 0x60), (0x1D54DC0, 0x1D55888, 0), (0x1D55890, 0x1D59430, 0x21),
    (0x1D59430, 0x1D5F49C, 0x22), (0x1D5F4A0, 0x1D63FF4, 0x23), (0x1D64000, 0x1D674D4, 0x24),
    (0x1D674E0, 0x1D68290, 0x21), (0x1D68290, 0x1D6A198, 0x22), (0x1D6A1A0, 0x1D6CB10, 0x23),
    (0x1D6CB10, 0x1D6EFAC, 0x24),
)
EXTRA_FOLDS = (0x1D6F238, 0x1D6F268)
MEMORY_OPCODES = {
    "MOV64rm": 0x9F0, "MOV64mr": 0x9E9, "MOV32rm": 0x9DF, "MOV32mr": 0x9D7, "ADD64rm": 0x26F,
    "ADD64mr": 0x260, "CMP64rm": 0x4FE, "CMP64mr": 0x4FB, "MOV64mi32": 0x9E8, "PREFETCHT0": 0xCEB,
    "LEA64r": 0x82F,
}
MEMORY_FLAG = 0x180000
RANGES = {
    "sanitize_load_store_stage": (SANITIZE, 0x85E0F0),
    "walk_region_for_memory_pass": (WALK, 0x8613A8),
    "rewrite_block_memory_instructions": (BLOCK_WORKER, 0x85EC79),
    "scratch_register_boundary": (SCRATCH, 0x8591A7),
    "select_default_gep_mode": (OPTION_INIT, 0x23374B),
    "resolve_memory_fold_metadata": (FOLD_QUERY, 0x2DF81D),
    "lookup_memory_fold_row": (FOLD_SEARCH, 0x777115),
    "initialize_memory_fold_rows": (FOLD_INIT, 0x777817),
    "decode_x86_memory_operand": (0x39F590, 0x39F6EA),
    "rewrite_x86_address_values": (0x39F6F0, 0x39F7EE),
    "ensure_top_remap_slot": (0x85DA80, 0x85DB09),
}


def fold_rows(image):
    rows = []
    for start, end, bits in FOLD_TABLES:
        rows.extend((memory, register, flags | bits) for register, memory, flags in struct.iter_unpack(
            "<IIH2x", read_rva(image, start, end - start),
        ) if not flags & 8)
    start, end = EXTRA_FOLDS
    rows.extend(struct.iter_unpack("<IIH2x", read_rva(image, start, end - start)))
    assert len(rows) == len({row[0] for row in rows})
    return dict((memory, (register, flags)) for memory, register, flags in sorted(rows))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in (
        (VTABLE, 0x4F0, 0x39F590), (VTABLE, 0x4F8, 0x39F6F0), (ANALYSIS_VTABLE, 0x98, FOLD_QUERY),
        (0x1D9F0A8, 16, SANITIZE),
    ):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    assert rip_target(instructions[OPTION_DEFAULT], 0) == USE_GEP
    assert image.get_string_at_rva(rip_target(instructions[0x2336C8], 1)) == b"ibt-mispredict-opt-use-gep"
    assert rip_target(instructions[0x85E342], 1) == GEP_VTABLE
    assert rip_target(instructions[0x85E42B], 1) == COPIED_VTABLE
    for site, mnemonic, operands in (
        (0x85E0E5, "call", "0x860e50"), (0x861127, "call", "0x85e180"), (0x86112E, "je", "0x861370"),
        (0x85E237, "test", "rax, 0x180000"), (0x85E2BE, "call", "0x8591a0"), (0x85E313, "call", "qword ptr [rax + 0x98]"),
        (0x85E31D, "je", "0x85ec42"), (0x85E400, "call", "qword ptr [rax + 0x4f8]"),
        (0x85E420, "mov", "dword ptr [rax + 0x20], 1"), (0x85E354, "mov", "dword ptr [rax + 0x20], 4"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    data = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
            for start, end, *_ in (*FOLD_TABLES, EXTRA_FOLDS)}
    return dict(ranges=ranges, source_table_sha256=data, option=dict(name="ibt-mispredict-opt-use-gep", default=True),
                synthetic_inputs=["decoded code and region inputs", "preinitialized TLS and sorted original fold rows",
                                  "scratch register results, initialized remap state and runtime allocation"])


class MemoryGepProbe(SimpleMovesProbe):
    opcodes = {**STAGED_OPCODES, **MEMORY_OPCODES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for page in (0x2219000, 0x2222000, USE_GEP & -0x1000):
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(FOLD_VECTOR, 0x1A000, UC_PROT_READ)
        table = fold_rows(image)
        payload = b"".join(struct.pack("<IIH2x", memory, register, flags)
                           for memory, (register, flags) in table.items())
        self.machine.mem_write(FOLD_VECTOR, payload)
        self.put(0x2222770, "2Q", FOLD_VECTOR, FOLD_VECTOR + len(payload))
        self.put(0x2222788, "i", 0)
        self.put(0x22191F0, "I", 0)
        self.put(TLS + 0x58, "Q", TLS + 0x100)
        self.put(TLS + 0x100, "Q", TLS + 0x200)
        self.put(TLS + 0x204, "I", 0)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)
        self.put(ANALYSIS_VTABLE + 0x98, "Q", FOLD_QUERY)
        self.put(VTABLE + 0x4F0, "Q", 0x39F590)
        self.put(VTABLE + 0x4F8, "Q", 0x39F6F0)
        self.put(CONTEXT + 0x3C8, "Q", MC_INFO)
        self.put(CONTEXT + 0x3E0, "Q", MC_ANALYSIS)
        self.put(USE_GEP, "B", 0)
        self.machine.emu_start(OPTION_DEFAULT, OPTION_DEFAULT + 7, count=2)
        assert self.get(USE_GEP, "B") == (1,)
        self.machine.mem_write(SCRATCH, b"\xc3")
        self.scratch_hook = self.machine.hook_add(UC_HOOK_CODE, self.choose_register, begin=SCRATCH, end=SCRATCH)

    def choose_register(self, uc, address, size, data):
        region, result, owner, inst = self.arguments()
        candidates, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q")
        assert region == REGION and self.get(candidates, "Q3I") == (0, 0, 0, 0)
        label, index = self.move_ids[inst]
        assert owner == node(label)
        self.scratch_lookups.append((label, index))
        value = self.fixtures.get((label, index))
        self.put(result, "HB", value or 0xFFFF, value is not None)

    def fold_info(self, opcode):
        self.put(FOLD_RESULT, "4I", 0, 0, 0, 0)
        result = self.call(FOLD_QUERY, ((UC_X86_REG_RCX, MC_ANALYSIS), (UC_X86_REG_RDX, FOLD_RESULT),
                                        (UC_X86_REG_R8, opcode)), count=400)
        assert result == FOLD_RESULT
        register, operand, load, store, found = self.get(FOLD_RESULT, "IIBB2xB")
        return (register, operand, load, store) if found else None

    def read_record(self, address, kind, table, label):
        if kind == 4:
            assert table == GEP_VTABLE and self.allocations[address] == 0x70
            register, = self.get(address + 0x30, "H")
            mem = MemoryAddress(*self.get(address + 0x38, "I4xQI4xqI4xQ"))
            assert self.get(address + 0x68, "H") == (1,)
            return AddressComputation(register, mem)
        if kind == 1:
            assert table == COPIED_VTABLE and self.allocations[address] == 0x50
            return Instruction(*self.instruction(address + 0x30))
        return super().read_record(address, kind, table, label)

    def sanitize(self, blocks, fixtures):
        self.fixtures = fixtures
        self.scratch_lookups = []
        self.put(REGION + 0x70, "Q", REMAP)
        self.put(REMAP, "Q", TOP)
        result = self.call(SANITIZE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=90_000) & 255
        assert result in (0, 1)
        return bool(result), self.read_blocks(blocks), tuple(self.scratch_lookups)


def compare(image):
    probe = MemoryGepProbe(image)
    catalog = fold_rows(image)
    digest = hashlib.sha256()
    totals = dict(opcodes=0, fold_rows=0, rejected_folds=0, regions=0, completed=0, scratch_rejections=0,
                  missing_fold_rejections=0, gep_records=0, rewritten_instructions=0, symbolic_addresses=0)
    for opcode in range(OPCODE_COUNT):
        row = catalog.get(opcode)
        expected = None
        if row is not None:
            register, flags = row
            expected = register, flags & 7, flags >> 5 & 1, flags >> 6 & 1
        assert probe.fold_info(opcode) == expected, (opcode, expected)
        if expected is not None:
            digest.update(json.dumps((opcode, expected)).encode())
        totals["opcodes"] += 1
        totals["fold_rows" if row is not None else "rejected_folds"] += 1

    dst, src = (REGISTER, 50), (REGISTER, 52)
    patterns = {
        "MOV64rm": ((dst,), ()), "MOV64mr": ((), (src,)), "MOV32rm": ((dst,), ()), "MOV32mr": ((), (src,)),
        "ADD64rm": ((dst, dst), ()), "ADD64mr": ((), (src,)), "CMP64rm": ((dst,), ()), "CMP64mr": ((), (src,)),
        "MOV64mi32": ((), ((IMMEDIATE, -33),)), "PREFETCHT0": ((), ()), "LEA64r": ((dst,), ()),
    }
    markers = ((MARKER, 0), (IMMEDIATE, 0x14), (IMMEDIATE, 0x17))
    graphs = ((((1, 2), (3,), (3,), ()), {0: 3}), (((1, 2), (2,), ()), {0: 2}))
    for (adjacency, postdom), reverse, (opcode, (leading, trailing)), symbol, scratch_ok, annotated in product(
        graphs, (False, True), patterns.items(), (False, True), (False, True), (False, True),
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        exit_block = postdom[0]
        probe.prepare_nested(graph, postdom, {0: 3}, frozenset())
        regions = probe.nested()
        assert regions.admitted
        members = (0, *dict(regions.members)[0], exit_block)
        probe.prepare_ordering(0, exit_block, members, False)
        assert probe.synthesize()[0]
        offset = (SYMBOL, 0x687A8) if symbol else (IMMEDIATE, -0x6F4)
        address = ((REGISTER, 42), (IMMEDIATE, 4), (REGISTER, 49), offset, (REGISTER, 19))
        register_case = Instruction("MOV64rr", 0, 0x88, (dst, src))
        normal_load = Instruction("MOV64rm", 0, 0x89, (dst, *address))
        selected = Instruction(opcode, 0x40, 0x129, (*leading, *address, *trailing, *(markers if annotated else ())))
        blocks = {label: (register_case, normal_load) for label in graph}
        blocks[1] = register_case, normal_load, selected, register_case
        probe.stage_blocks(blocks)
        original, _ = probe.convert(blocks, exit_block, False)
        expected = {label: tuple(row for _, row in entries) for label, entries in original.items()}
        fixture_registers = {(label, 1): 57 for label in graph}
        fixture_registers[1, 2] = 59 if scratch_ok else None
        lookups = []
        admitted = True
        for label in walk_region(0, exit_block, regions.links):
            if label in (0, exit_block):
                continue
            replacement = []
            for index, row in enumerate(expected[label]):
                if not isinstance(row, Instruction):
                    replacement.append(row)
                    continue
                raw_opcode = probe.opcodes[row.opcode]
                flags, = struct.unpack("<I", read_rva(image, DESCRIPTORS - 32 * raw_opcode + 16, 4))
                if not flags & MEMORY_FLAG:
                    replacement.append(row)
                    continue
                lookups.append((label, index))
                scratch = fixture_registers[label, index]
                if scratch is None or raw_opcode not in catalog:
                    totals["scratch_rejections" if scratch is None else "missing_fold_rejections"] += 1
                    admitted = False
                    replacement.extend(expected[label][index:])
                    break
                start = len(leading) if (label, index) == (1, 2) else 1
                computation, copied = sanitize_memory_address(row, start, scratch)
                replacement.extend((computation, copied))
                totals["gep_records"] += 1
                totals["rewritten_instructions"] += 1
                totals["symbolic_addresses"] += bool(computation.address.expression)
            expected[label] = tuple(replacement)
            if not admitted:
                break
        actual, records, actual_lookups = probe.sanitize(blocks, fixture_registers)
        normalized = {label: tuple(row for _, row in rows) for label, rows in records.items()}
        assert (actual, normalized, actual_lookups) == (admitted, expected, tuple(lookups)), (
            opcode, graph, symbol, annotated, actual, normalized, expected, actual_lookups, lookups,
        )
        for label, rows in blocks.items():
            start, = probe.get(block(label), "Q")
            assert tuple(Instruction(*probe.instruction(start + 32 * i)) for i in range(len(rows))) == rows
        digest.update(json.dumps((actual, normalized, actual_lookups)).encode())
        totals["regions"] += 1
        totals["completed"] += actual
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
