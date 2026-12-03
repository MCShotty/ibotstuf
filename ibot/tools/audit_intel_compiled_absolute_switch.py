"""Discover a raw absolute switch in compiler-generated x64 PE code using the original Intel front end."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from capstone.x86_const import X86_OP_MEM
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import CONTEXT, EXPRESSIONS, IMMEDIATE, OPERANDS
from .audit_intel_icp_jump_annotations import JMP64m
from .audit_intel_icp_jump_registry import DATA_SYMBOL, FINISHED, LOOKUP, REGISTERED
from .audit_intel_icp_jump_validation import ASM, BC, DATA, DATA_TREE, FUNCTION_TREE, SECTION, SECTION_TREE
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_pic_classification import ANALYZE, EVAL_MEMORY, RANGES as X86_CLASSIFIER
from .audit_intel_packaged_unknown_jumps import CASES, CLONE, DESTROY, DISPOSITION, ITERATOR, NEXT, WALK, WALK_FRAME, WALK_SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_intel_x86_shortening import BUILDER, map_ranges


SOURCE = """unsigned choose(unsigned index, unsigned value) {
    switch (index) {
    case 0: return value + 11;
    case 1: return value * 7;
    case 2: return value ^ 0x81;
    case 3: return value >> 5;
    case 4: return value - 13;
    case 5: return value | 0x410;
    case 6: return value * value;
    case 7: return ~value;
    default: return 0;
    }
}
"""
CFLAGS = ("-O2", "-mabi=ms", "-fno-pie", "-fno-ident", "-fno-asynchronous-unwind-tables", "-fno-reorder-blocks-and-partition")
REGISTER_INFO, UNKNOWN, INSTRUCTION_TREE = 0x5510000, 0x5511000, 0x5512000
RANGES = {
    "disassembler_indirect_branch": (WALK, NEXT),
    "dispatch_result": (0x2A3820, 0x2A3871),
    "jump_table_mode": (0x2A3892, 0x2A38B4),
    "return_to_disassembler": (0x2A3982, 0x2A3990),
    "discover_register_and_annotate_jump": (0x297350, 0x298483),
    "x86_classifier": X86_CLASSIFIER["indirect_branch_classifier"],
    "x86_memory_operand": X86_CLASSIFIER["decode_memory_operand"],
    "clone_iterator": (CLONE, 0x290EB6), "destroy_iterator": (DESTROY, 0x290F2B),
    "default_table_mode": (0x208F57, 0x208F5E),
}


def build(directory, base, *, source_text=SOURCE):
    (directory / "select.c").write_text(source_text)
    subprocess.run(["gcc", *CFLAGS, "-c", "select.c", "-o", "select.o"], cwd=directory, check=True)
    subprocess.run(["ld", "-m", "i386pep", "--no-insert-timestamp", "--build-id=none", "--image-base", hex(base),
                    "--subsystem", "console", "-e", "choose", "-o", "select.pe", "select.o"], cwd=directory, check=True)
    names = subprocess.check_output(["nm", "-S", "--defined-only", "select.o"], cwd=directory, text=True)
    symbol, = (line.split() for line in names.splitlines() if line.endswith(" T choose"))
    path = directory / "select.pe"
    image = pefile.PE(str(path))
    assert image.OPTIONAL_HEADER.ImageBase == base and image.FILE_HEADER.Machine == 0x8664
    start = image.OPTIONAL_HEADER.AddressOfEntryPoint
    size = int(symbol[1], 16)
    source, ranges = observe_instruction_ranges(path, image, {"choose": (start, start + size)})
    jump, = (row for row in source.values() if row.mnemonic == "jmp" and row.operands[0].type == X86_OP_MEM)
    mem = jump.operands[0].mem
    assert not mem.base and jump.reg_name(mem.index) == "rcx" and mem.scale == 8
    table = mem.disp - base
    section = image.get_section_by_rva(table)
    assert table == section.VirtualAddress and not section.IMAGE_SCN_MEM_EXECUTE and section.Misc_VirtualSize == 64
    payload = image.get_data(table, section.Misc_VirtualSize)
    targets = struct.unpack("<8Q", payload)
    assert len(set(targets)) == 8 and all(target - base in source for target in targets)
    reloc = [(r.type, r.rva) for block in image.DIRECTORY_ENTRY_BASERELOC for r in block.entries if r.type]
    assert reloc == [(10, table + offset) for offset in range(0, len(payload), 8)]
    facts = dict(base=base, sha256=hashlib.sha256(path.read_bytes()).hexdigest(), ranges=ranges, jump_rva=jump.address,
                 jump_bytes=bytes(jump.bytes).hex(), table_rva=table, targets=targets, source_dir64_rvas=[pc for _, pc in reloc])
    return image, source, facts


def decode_jump(intel, source, facts):
    base = facts["base"]
    row = source[facts["jump_rva"]]
    intel.decoder.load(bytes(row.bytes))
    status, decoded = intel.decoder.decode(0, row.size, base + row.address, include_memory=True)
    assert status == 0 and (decoded.opcode, decoded.kind) == (386, 12)
    ((kind, mem, width),) = decoded.operands
    assert (kind, width, mem.base, mem.segment, mem.scale) == (6, 64, None, None, 8)
    raw = (intel.register(mem.base), (IMMEDIATE, mem.scale), intel.register(mem.index),
           (IMMEDIATE, mem.displacement), intel.register(mem.segment))
    assert intel.encode(JMP64m, raw) == row.bytes and mem.displacement == base + facts["table_rva"]
    return raw


def execute_source(image, facts, *, entry_rva=None):
    base = facts["base"]
    start_rva, end_rva = (facts["ranges"]["choose"][k] for k in ("start_rva", "end_rva"))
    start, length = base + start_rva, end_rva - start_rva
    table = base + facts["table_rva"]
    entry = start if entry_rva is None else base + entry_rva
    dispatch = entry + (facts["jump_rva"] - start_rva)
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    visits, reads = [], []
    for address in dict.fromkeys((start, entry)):
        assert (address & 4095) + length <= 4096
        vm.mem_map(address & -4096, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(address, image.get_data(address - base, length))
        vm.hook_add(UC_HOOK_CODE, lambda machine, pc, size, data: visits.append(pc), begin=address, end=address + length - 1)
    vm.mem_map(table & -4096, 4096, UC_PROT_READ)
    vm.mem_write(table, image.get_data(facts["table_rva"], 64))
    stack, done = 0x7400000, 0x7402000
    vm.mem_map(stack, 4096, UC_PROT_READ | UC_PROT_WRITE)
    sp = stack + 0x808
    vm.mem_write(sp, struct.pack("<Q", done))
    vm.hook_add(UC_HOOK_MEM_READ, lambda machine, access, address, size, value, data: reads.append((address, size)), begin=table, end=table + 63)
    runs = 0
    for index in (*range(10), 0xFFFFFFFF):
        for value in (0, 1, 0x1234567, 0x80000000, 0xFFFFFFFF):
            results = (value + 11, value * 7, value ^ 0x81, value >> 5, value - 13, value | 0x410, value * value, ~value)
            expected = results[index] & 0xFFFFFFFF if index < 8 else 0
            visits.clear()
            reads.clear()
            for reg, n in ((x86.UC_X86_REG_RSP, sp), (x86.UC_X86_REG_ECX, index), (x86.UC_X86_REG_EDX, value)):
                vm.reg_write(reg, n)
            vm.emu_start(entry, done, count=64)
            assert (vm.reg_read(x86.UC_X86_REG_RIP), vm.reg_read(x86.UC_X86_REG_RSP), vm.reg_read(x86.UC_X86_REG_EAX)) == (done, sp + 8, expected)
            if index < 8:
                pos = visits.index(dispatch)
                assert reads == [(table + index * 8, 8)] and visits[pos + 1] == facts["targets"][index]
            else:
                assert not reads and dispatch not in visits
            runs += 1
    return runs


class CompiledAbsoluteSwitch(DecodedJumpLabels):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((ITERATOR, ITERATOR + 0x30), (CASES, CASES + 12)), UC_PROT_READ, reuse_pages=True)
        for slot, target in ((ITERATOR, CLONE), (ITERATOR + 0x28, DESTROY), (VTABLE + 0x7A0, ANALYZE), (VTABLE + 0x4F0, EVAL_MEMORY)):
            assert image.get_qword_at_rva(slot) == image.OPTIONAL_HEADER.ImageBase + target
            self.put(slot, "Q", target)
        self.machine.mem_map(REGISTER_INFO, 0x5000, UC_PROT_READ | UC_PROT_WRITE)
        for pc in (0x297579, 0x29759C, 0x298170, 0x298181, REGISTERED, FINISHED, DISPOSITION):
            self.machine.hook_add(UC_HOOK_CODE, self.record_result, begin=pc, end=pc)

    def end_driver(self, machine, pc, size, data):
        # This replay follows the ordinary return into the outer disassembler.
        pass

    def record_result(self, machine, pc, size, data):
        self.events[pc] += 1
        if pc == 0x297579:
            frame = machine.reg_read(x86.UC_X86_REG_RBP)
            assert machine.reg_read(x86.UC_X86_REG_AL) == 0 and self.get(frame - 0x70, "Q") == (WALK_SP + 0x40,)
            assert self.get(frame - 0x78, "I") == (self.index,)
        elif pc == 0x298170:
            assert self.get(machine.reg_read(x86.UC_X86_REG_RSP) + 0x70, "Q") == (self.table_va,)
        elif pc == 0x298181:
            assert machine.reg_read(x86.UC_X86_REG_AL) == 1
        elif pc in (FINISHED, DISPOSITION):
            assert machine.reg_read(x86.UC_X86_REG_AL) == 2

    def bind_cases(self, table, function_va, source_offset, entries):
        # Supply the ordinary local symbols while preserving the mode set by Intel's constructor.
        symbols = {address - function_va: self.reserve(0x28) for address in sorted(set(entries))}
        root = self.reserve(NODE_SIZE * (1 + len(symbols)))
        put_address_tree(self, root, symbols.items())
        self.put(self.owner + 0x2E0, "Q", root)
        vector = self.owner + 0x2C0
        self.put(vector, "Q2I", vector + 0x10, 0, 0)
        self.notifications, self.lookups = [], []
        self.bind()
        assert self.get(JUMP_TABLES, "B") == (1,) and not self.notifications
        assert self.lookups == list(entries)
        start, end, capacity = self.get(table + 0x88, "3Q")
        assert end == start + 8 * len(entries) <= capacity
        labels = self.get(start, f"{len(entries)}Q")
        assert labels == tuple(symbols[address - function_va] for address in entries)
        data, count, capacity = self.get(vector, "Q2I")
        assert count == len(entries) <= capacity
        edges = tuple(self.get(data + 8 * i, "2I") for i in range(count))
        assert edges == tuple((source_offset, address - function_va) for address in entries)
        return labels, edges

    def check(self, image, source, facts, record, mode, relocations):
        base, jump = facts["base"], facts["jump_rva"]
        start, end = (facts["ranges"]["choose"][k] for k in ("start_rva", "end_rva"))
        self.table_va = base + facts["table_rva"]
        raw = image.get_data(facts["table_rva"], 64)
        self.setup(raw, data_name=b"switch_data", section_prefix=0)
        self.section_start = self.table_va
        self.put(SECTION + 0x48, "Q", self.table_va)
        put_address_tree(self, SECTION_TREE, ((self.table_va, SECTION),))
        put_address_tree(self, DATA_TREE, ((self.table_va, DATA),))
        self.put(DATA + 0x30, "2Q", self.table_va, len(raw))
        self.put(BC + 0x421, "B", int(relocations))
        self.seed_relocations([base + pc for pc in facts["source_dir64_rvas"]] if relocations else (), ())
        owner = put_address_tree(self, FUNCTION_TREE, ((base + start, 0),), stride=0x500)[base + start]
        assert owner == self.owner
        self.put(owner + 0x60, "2Q", base + start, end - start)
        self.put(owner + 0xA0, "Q", BC)
        self.put(owner + 0xF8, "B", 1)
        previous = [(pc - start, 0) for pc in source if pc < jump]
        put_address_tree(self, INSTRUCTION_TREE, previous, stride=0x50)
        self.put(owner + 0x2F0, "2Q", INSTRUCTION_TREE, len(previous))
        put_address_tree(self, UNKNOWN, ())
        self.put(owner + 0xD0, "2Q", UNKNOWN, 0)
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(BC + 0x3F0, "Q", REGISTER_INFO)
        self.put(BUILDER + 0x60, "Q", REGISTER_INFO)
        self.put(REGISTER_INFO + 0x10, "I", 58)
        self.put(BC + 0x360, "Q", CONTEXT)
        self.put(CONTEXT + 0xB8, "Q", ASM)
        self.put(CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x800)
        vector = owner + 0x3B8
        self.put(vector, "Q2I", vector + 0x10, 0, 1)
        self.put(JUMP_TABLES, "B", 0xA5)
        self.machine.emu_start(0x208F57, 0x208F5E, count=1)
        assert self.get(JUMP_TABLES, "B") == (1,)
        if mode == "disabled":
            self.put(JUMP_TABLES, "B", 0)
        inst = WALK_SP + 0x40
        self.index = record[2][1]
        self.put_instruction(inst, OPERANDS, JMP64m, 0, 0, record)
        self.put(inst + 0x1C, "I", 12)
        self.put(WALK_FRAME + 0x110, "2Q", jump - start, source[jump].size)
        assert self.instruction(inst)[3][3] == (IMMEDIATE, self.table_va)
        assert not self.invoke(LOOKUP, BC, self.table_va)
        self.events = Counter()
        for reg, value in ((x86.UC_X86_REG_RSP, WALK_SP), (x86.UC_X86_REG_RBP, WALK_FRAME), (x86.UC_X86_REG_RCX, BUILDER),
                           (x86.UC_X86_REG_RDX, inst), (x86.UC_X86_REG_R8, VTABLE), (x86.UC_X86_REG_R13, owner)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(WALK, NEXT, count=200_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT and self.machine.reg_read(x86.UC_X86_REG_RSP) == WALK_SP
        assert self.events == Counter((0x297579, 0x29759C, 0x298170, 0x298181, REGISTERED, FINISHED, DISPOSITION))
        table = self.invoke(LOOKUP, BC, self.table_va)
        assert table and self.get(BC + 0xF0, "Q") == self.get(owner + 0x3B0, "Q") == (1,)
        assert self.get(table + 0x70, "QQB") == (8, 8, 0) and self.get(owner + 0xD8, "Q") == (0,)
        assert self.get(vector, "Q2I2Q") == (vector + 0x10, 1, 1, jump - start, self.table_va)
        edited = self.instruction(inst)[3]
        assert edited[:3] == record[:3] and self.symbol(edited[3]) == DATA_SYMBOL and edited[4] == record[4]
        assert self.annotation_values(edited, b"JTIndexReg", "H") == (self.index,)
        assert self.annotation_values(edited, b"JumpTableAddress", "Q") == (self.table_va,)
        assert (IMMEDIATE, (3 << 56) | self.table_va) in edited and self.scans == [(1, 0), (0, 0)]
        admitted, = self.get(owner + 0xF8, "B")
        assert admitted == int(mode == "constructor default")
        full = [(pc - start, 0) for pc in source]
        put_address_tree(self, INSTRUCTION_TREE, full, stride=0x50)
        self.put(owner + 0x2F8, "Q", len(full))
        self.put(owner + 0x2B, "B", 1)
        entries, queued = self.populate(table, bool(admitted))
        wanted = tuple(facts["targets"]) if admitted else ()
        assert entries == wanted and queued == tuple(sorted(pc - (base + start) for pc in wanted))
        assert self.get(table + 0x30, "Q") == (self.table_va,)
        labels, edges = self.bind_cases(table, base + start, jump - start, entries) if admitted else ((), ())
        return dict(image_base=base, mode=mode, relocation_lookup=relocations, raw_classifier_kind=0,
                    classifier_identified_jump_operand=True, native_table_kind=1, disassembler_result=2, registries=[1, 1],
                    normalized_displacement_symbol=True, index_register=self.index, eligibility=bool(admitted),
                    populated=entries, queued=queued, bound_symbols=len(labels), cfg_edges=edges)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    original = pefile.PE(str(dll), fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, original, RANGES)
    assert rip_target(instructions[0x208F57], 0) == JUMP_TABLES and instructions[0x208F57].operands[1].imm == 1
    assert original.get_dword_at_rva(CASES + 8) == 0x2A3892
    probe, intel = CompiledAbsoluteSwitch(original), DecodedJumpTables(original)
    builds, results = [], []
    with TemporaryDirectory() as temp:
        for base in (0x400000, 0x60000000):
            image, source, facts = build(Path(temp), base)
            facts["completed_source_calls"] = execute_source(image, facts)
            raw = decode_jump(intel, source, facts)
            builds.append(facts)
            for mode in ("constructor default", "disabled"):
                for relocations in (False, True):
                    results.append(probe.check(image, source, facts, raw, mode, relocations))
    return dict(sha256=digest, ranges=ranges, source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(), compiler_flags=CFLAGS,
                builds=builds, registrations=len(results), results=results,
                fixtures=["eight-way unsigned C switch compiled with GCC for the Microsoft x64 calling convention and linked to PE64 twice",
                          "each independently linked input executed at its own preferred base; no instruction displacement relocation assumed",
                          "raw decoded jump record with a numeric displacement, a private data symbol, ordinary section and function metadata",
                          "original indirect-branch detection, result dispatch, data scan, registration, annotations and population with private storage",
                          "native local-label lookup and control-flow edge binding with supplied case-label identities"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
