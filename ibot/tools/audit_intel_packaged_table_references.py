"""Follow the packaged absolute switches' RIP-relative address loads into native symbol resolution."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import CONTEXT, EXPRESSIONS, OPERANDS, SYMBOL
from .audit_intel_icp_jump_annotations import JumpAnnotationProbe
from .audit_intel_icp_jump_registry import DATA_SYMBOL, LOOKUP
from .audit_intel_icp_jump_validation import ASM, BC, DATA, DATA_TREE, FUNCTION_TREE, SECTION, SECTION_TREE, STACK
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_pic_classification import EVAL_MEMORY
from .audit_intel_packaged_absolute_tables import RELOCATION_TREE, ROUTINES, SECOND_BASE, source_tables
from .audit_intel_packaged_switch_discovery import absolute_jump_record
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_reference_table_resolution import RESOLVE, ReferenceTableProbe
from .audit_intel_x86_shortening import BUILDER, map_ranges


CHECK_RIP, HAS_RIP, EVALUATE, REWRITE = 0x2A2560, 0x39F180, 0x39F7F0, 0x290CF0
EVALUATED, RESOLVED, LEA_RETURN, NO_RIP = 0x2A3247, 0x2A330F, 0x2A25AD, 0x2A25CD
WALK_SP, WALK_FRAME = STACK + 0x1800, STACK + 0x1A00
RANGES = {
    "check_instruction_for_rip_operand": (CHECK_RIP, LEA_RETURN),
    "evaluate_reference_for_function": (0x2A2E80, 0x2A2EEA),
    "check_evaluated_address": (EVALUATED, 0x2A3251),
    "resolve_and_rewrite_reference": (0x2A32F3, 0x2A335A),
    "x86_has_rip_operand": (HAS_RIP, 0x39F1AD),
    "x86_evaluate_reference_address": (EVALUATE, 0x39F871),
    "x86_evaluate_memory": (EVAL_MEMORY, 0x39F6EA),
}


def observe(dll, image):
    source, ranges = observe_instruction_ranges(dll, image, RANGES)
    for pc, mnemonic, operand in ((0x2A257A, "call", "qword ptr [rax + 0x4c8]"), (0x2A2582, "je", hex(NO_RIP)),
                                  (0x2A25A8, "call", "0x2a2e80"), (0x2A2ECF, "mov", "r10, qword ptr [rax + 0x500]"),
                                  (0x2A330A, "call", hex(RESOLVE)), (0x2A3333, "call", hex(REWRITE)),
                                  (0x39F80B, "call", "qword ptr [rax + 0x4f0]"), (0x39F854, "mov", "qword ptr [rbx], rax")):
        assert (source[pc].mnemonic, source[pc].op_str) == (mnemonic, operand)
    return ranges


def section_input(image, tables, loaded):
    section, = (s for s in image.sections if s.Name.rstrip(b"\0") == b"_RDATA")
    start, size = section.VirtualAddress, section.Misc_VirtualSize
    data = bytearray(image.get_data(start, size))
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    slots = sorted(e.rva - start for block in image.DIRECTORY_ENTRY_BASERELOC for e in block.entries
                   if e.type == 10 and start <= e.rva < start + size)
    delta = loaded - image.OPTIONAL_HEADER.ImageBase
    for off in slots:
        value, = struct.unpack_from("<Q", data, off)
        struct.pack_into("<Q", data, off, value + delta)
    table_slots = set()
    for table in tables:
        first = table.start - start
        words = table.words(loaded)
        assert data[first:first + len(words)] == words
        table_slots.update(range(first, first + len(words), 8))
    assert table_slots <= set(slots)
    return start, bytes(data), slots


class PackagedReferenceProbe(ReferenceTableProbe, JumpAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(RELOCATION_TREE, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        for slot, target in ((0x4C8, HAS_RIP), (0x4F0, EVAL_MEMORY), (0x500, EVALUATE)):
            assert image.get_qword_at_rva(VTABLE + slot) == image.OPTIONAL_HEADER.ImageBase + target
            self.put(VTABLE + slot, "Q", target)
        for pc in (HAS_RIP, EVALUATE, EVALUATED, RESOLVE, RESOLVED, REWRITE):
            self.machine.hook_add(UC_HOOK_CODE, self.watch, begin=pc, end=pc)

    def watch(self, machine, pc, size, data):
        self.visits[pc] += 1
        if pc == EVALUATED:
            self.effective, = self.get(machine.reg_read(x86.UC_X86_REG_RBP) - 0x41, "Q")
        elif pc == RESOLVE:
            assert machine.reg_read(x86.UC_X86_REG_R8) == self.effective and machine.reg_read(x86.UC_X86_REG_R9) == self.owner
        elif pc == RESOLVED:
            self.resolution = self.get(machine.reg_read(x86.UC_X86_REG_RAX), "2Q")

    def prepare_source(self, base, section, table, relocations, section_symbol):
        section_rva, payload, slots = section
        self.setup(payload, data_name=b"switch_data", section_prefix=0)
        return self.prepare_reference(base, section_rva, len(payload), table.start, 8 * len(table.targets),
                                      ROUTINES[table.owner], section_symbol, slots=slots if relocations else None)

    def prepare_reference(self, base, section_rva, section_size, target_rva, target_size, owner_extent,
                          section_symbol, *, slots=None):
        self.section_start = base + section_rva
        self.put(SECTION + 0x48, "2Q", self.section_start, section_size)
        put_address_tree(self, SECTION_TREE, ((self.section_start, SECTION),))
        self.put(SECTION + 0x70, "Q", RELOCATION_TREE)
        put_address_tree(self, RELOCATION_TREE, ((off, 0) for off in slots) if slots is not None else ())
        address = base + target_rva
        symbol_address, extent = (self.section_start, section_size) if section_symbol else (address, target_size)
        put_address_tree(self, DATA_TREE, ((symbol_address, DATA),))
        self.put(DATA + 0x30, "2Q", symbol_address, extent)
        start, end = owner_extent
        current = put_address_tree(self, FUNCTION_TREE, ((base + start, 0),), stride=0x500)[base + start]
        assert current == self.owner
        self.put(current + 0x60, "2Q", base + start, end - start)
        self.put(current + 0xA0, "Q", BC)
        self.put(current + 0xF8, "B", 1)
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(BC + 0x360, "Q", CONTEXT)
        self.put(CONTEXT + 0xB8, "Q", ASM)
        self.put(CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x800)
        self.initialize_flags()
        if slots is not None:
            self.put(BC + 0x421, "B", 1)
        self.classifications = []
        return address - symbol_address

    def process(self, row, record, has_rip):
        opcode, operands = record
        inst = WALK_SP + 0x40
        self.put_instruction(inst, OPERANDS, opcode, 0, 0, operands)
        self.put(WALK_SP + 0x60, "Q", row.address)
        self.put(WALK_FRAME + 0x118, "Q", row.size)
        self.put(WALK_FRAME + 0x70, "Q", 0xA5A5A5A5)
        self.visits = Counter()
        self.effective, self.resolution = None, None
        for reg, value in ((x86.UC_X86_REG_RSP, WALK_SP), (x86.UC_X86_REG_RBP, WALK_FRAME),
                           (x86.UC_X86_REG_R12, BC), (x86.UC_X86_REG_R13, self.owner)):
            self.machine.reg_write(reg, value)
        stop = LEA_RETURN if has_rip else NO_RIP
        self.machine.emu_start(CHECK_RIP, stop, count=2_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == stop and self.machine.reg_read(x86.UC_X86_REG_RSP) == WALK_SP
        checked = Counter({HAS_RIP: 1})
        if has_rip:
            checked.update((EVALUATE, EVALUATED, RESOLVE, RESOLVED, REWRITE))
            assert self.get(WALK_FRAME + 0x70, "Q") == (0,)
        assert self.visits == checked
        name, flags, location, result = self.instruction(inst)
        assert (name, flags, location) == (self.opcode_name(opcode), 0, 0)
        return result

    def expression_offset(self, operand):
        kind, pointer = operand
        assert kind == SYMBOL
        if self.get(pointer, "B") == (2,):
            assert self.symbol(operand) == DATA_SYMBOL
            return 0
        form, operation, location, left, right = self.get(pointer, "B3xI3Q")
        assert (form, operation & 0xFFFFFF, location) == (0, 0, 0) and self.symbol((SYMBOL, left)) == DATA_SYMBOL
        kind, _, location, value = self.get(right, "B3xIQq")
        assert (kind, location) == (1, 0)
        return value

    def check(self, base, section, table, lea, jump, relocations, section_symbol):
        delta = self.prepare_source(base, section, table, relocations, section_symbol)
        lea_row, lea_inst = lea
        jump_row, jump_inst = jump
        result = self.process(lea_row, lea_inst, True)
        assert result[:4] == lea_inst[1][:4] and result[5:] == lea_inst[1][5:]
        addend = self.expression_offset(result[4])
        address = base + table.start
        assert self.effective == address and self.resolution == (DATA_SYMBOL, delta) and addend == delta
        reads = len(self.reads)
        assert self.process(jump_row, jump_inst, False) == jump_inst[1]
        assert self.effective is None and self.resolution is None and len(self.reads) == reads
        assert self.scans == ([(1, 0), (0, 0)] if relocations else []) and self.classifications == ([1] if relocations else [])
        assert self.invoke(LOOKUP, BC, address) == 0 and not self.allocations
        assert self.get(BC + 0xF0, "Q") == self.get(self.owner + 0x3B0, "Q") == (0,)
        return dict(base=base, lea_rva=lea_row.address - base, jump_rva=jump_row.address - base, table_rva=table.start,
                    symbol_extent="section" if section_symbol else "table", relocation_lookup=relocations, data_addend=addend,
                    classifier_kinds=self.classifications, data_reads=reads, table_registrations=0)


def decoded(image, source, intel, base, pc, is_lea):
    raw = image.get_data(pc, source[pc].size)
    intel.decoder.load(raw)
    status, row = intel.decoder.decode(0, len(raw), base + pc, include_memory=True)
    assert status == 0 and (row.address, row.size) == (base + pc, len(raw))
    rec = intel.ir(row) if is_lea else absolute_jump_record(intel, row)
    assert intel.encode(*rec) == raw
    return row, rec


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    ranges = observe(dll, image)
    source, _, tables, _ = source_tables(dll, image)
    intel, probe = DecodedJumpTables(image), PackagedReferenceProbe(image)
    results, sections = [], []
    for base in (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE):
        section = section_input(image, tables, base)
        sections.append(dict(base=base, rva=section[0], size=len(section[1]), dir64_locations=len(section[2]),
                             loaded_bytes_sha256=hashlib.sha256(section[1]).hexdigest()))
        for table in tables:
            for lea_pc, jump_pc in table.references:
                assert rip_target(source[lea_pc], 1) == table.start
                lea, jump = decoded(image, source, intel, base, lea_pc, True), decoded(image, source, intel, base, jump_pc, False)
                for enabled in (False, True):
                    for section_symbol in (False, True):
                        results.append(probe.check(base, section, table, lea, jump, enabled, section_symbol))
    return dict(sha256=digest, ranges=ranges, original_sections=sections, checked_pairs=len(results), results=results,
                fixtures=["complete packaged read-only section at two bases with the PE's own absolute relocation locations and words",
                          "real decoded LEA and JMP operands re-encoded to source bytes before each instruction pair was replayed",
                          "private compiler function and symbol objects, section-wide or separate table-sized data object",
                          "original RIP predicate, effective address arithmetic, resolver, and expression writer through return to the disassembler"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
