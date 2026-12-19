"""Replay Intel's indirect-jump admission decision on switches from the packaged PE."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_aggressive_index import OPERANDS
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_icp_pic_classification import ANALYZE, BEGIN, BUILDER, CALLBACK_PAGE, END, FRAME, INSTRUCTIONS, SP
from .audit_intel_packaged_absolute_tables import ROUTINES, SECOND_BASE, dispatch_sites
from .audit_intel_packaged_switch_tables import RANGES as SOURCE_SWITCHES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


CALL_CLASSIFIER, CLASSIFIED, CONTINUE, RETURN_FALSE = 0x297519, 0x297579, 0x29759C, 0x29779F
COMPARE_BASE, ZERO_KIND = 0x3A945E, 0x3A954B
GATES = {
    "call_classifier_and_check_result": (CALL_CLASSIFIER, CONTINUE),
    "return_false": (0x29779D, 0x2977A4),
    "compare_decoded_memory_base": (0x3A93ED, 0x3A9466),
    "release_iterators_and_return_zero": (0x3A94FE, 0x3A9561),
}


class CallerAdmission:
    def __init__(self, probe, image):
        self.probe = probe
        self.machine = probe.machine
        map_ranges(self.machine, image, ((CALL_CLASSIFIER, CONTINUE + 1), GATES["return_false"]),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for pc in (CLASSIFIED, COMPARE_BASE, ZERO_KIND, CONTINUE, RETURN_FALSE, CALLBACK_PAGE + 0x18):
            self.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)
        self.machine.hook_add(UC_HOOK_MEM_READ, self.observe_read, begin=INSTRUCTIONS, end=OPERANDS + 0x7FF)

    def observe(self, machine, pc, size, data):
        if pc in (CONTINUE, RETURN_FALSE):
            machine.emu_stop()
        elif pc == CLASSIFIED:
            self.kind = machine.reg_read(x86.UC_X86_REG_AL)
            self.memory_record, = self.probe.get(FRAME - 0x70, "Q")
            self.memory_index, = self.probe.get(FRAME - 0x78, "I")
        elif pc == COMPARE_BASE:
            self.comparisons.append((machine.reg_read(x86.UC_X86_REG_ECX), machine.reg_read(x86.UC_X86_REG_ESI)))
        elif pc == ZERO_KIND:
            self.zero_returns += 1
        else:
            self.dereferences.append(self.probe.iterators[machine.reg_read(x86.UC_X86_REG_RCX)])

    def observe_read(self, machine, access, address, size, value, data):
        for start, stride in ((INSTRUCTIONS, 32), (OPERANDS, 0x80)):
            end = start + self.transfer * stride
            if address < end and address + size > start:
                first = (max(address, start) - start) // stride
                last = (min(address + size, end) - 1 - start) // stride
                self.prefix_reads.update(range(first, last + 1))

    def run(self, records, locations):
        self.transfer = len(records) - 1
        assert INSTRUCTIONS + len(records) * 32 <= OPERANDS and len(records) * 0x80 <= 0x800
        self.prefix_reads, self.dereferences, self.comparisons = set(), [], []
        self.kind = self.memory_record = self.memory_index = None
        self.zero_returns = 0
        probe = self.probe
        probe.prepare_range(records, self.transfer, locations=locations)
        probe.put(FRAME - 0x60, "Q", probe.get(END, "Q")[0])
        probe.put(FRAME - 0x70, "Q", 0xABCDE)
        probe.put(FRAME + 0xC0, "I", 8)
        for reg, value in ((x86.UC_X86_REG_RBP, FRAME), (x86.UC_X86_REG_RSP, SP),
                           (x86.UC_X86_REG_RAX, probe.get(BEGIN, "Q")[0]),
                           (x86.UC_X86_REG_R12, INSTRUCTIONS + 32 * self.transfer), (x86.UC_X86_REG_RDI, BUILDER),
                           (x86.UC_X86_REG_R15, ANALYZE), (x86.UC_X86_REG_RBX, 0)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(CALL_CLASSIFIER, 0, count=25_000)
        final = self.machine.reg_read(x86.UC_X86_REG_RIP)
        assert final in (CONTINUE, RETURN_FALSE) and not probe.iterators and not probe.allocations
        assert self.kind is not None and probe.get(FRAME + 0xC0, "B") == (self.kind,)
        assert not self.memory_record or self.memory_record in range(INSTRUCTIONS, INSTRUCTIONS + len(records) * 32, 32)
        if final == RETURN_FALSE:
            assert self.machine.reg_read(x86.UC_X86_REG_AL) == 0
        return dict(classifier_kind=self.kind, index_register=self.memory_index,
                    memory_record_index=(self.memory_record - INSTRUCTIONS) // 32 if self.memory_record else None,
                    base_comparisons=self.comparisons, classifier_zero_path=self.zero_returns,
                    dereferenced_positions=self.dereferences, preceding_records_read=sorted(self.prefix_reads), caller_rva=final)


def absolute_jump_record(intel, row):
    ((tag, memory, width),) = row.operands
    assert (row.kind, row.opcode, tag, width) == (12, 386, 6, 64)
    assert memory.base in ("r10", "r11") and memory.index and (memory.scale, memory.displacement, memory.segment) == (8, 0, None)
    operands = (intel.register(memory.base), (IMMEDIATE, memory.scale), intel.register(memory.index),
                (IMMEDIATE, memory.displacement), intel.register(memory.segment))
    return intel.opcodes["JMP64m"], operands


def replay(source, intel, caller, instructions, base, first, jump, owner_start, absolute):
    end = jump + instructions[jump].size
    raw = source.get_data(first, end - first)
    intel.decoder.load(raw)
    pc, records, locations = first, [], []
    while pc < end:
        offset = pc - first
        status, row = intel.decoder.decode(offset, end - pc, base + first, include_memory=True)
        assert status == 0 and (row.address, row.size) == (base + pc, instructions[pc].size)
        if absolute and pc == jump:
            memory = row.operands[0][1]
            record = absolute_jump_record(intel, row)
        elif pc in (first, jump) or not absolute:
            record = intel.ir(row)
            if row.opcode == 10 and instructions[pc].opcode[0] == 0x03:
                record = intel.opcodes["ADD64rr_REV"], record[1]
        else:
            # Both the record and its operand storage have read hooks.
            records.append((0, ()))
            locations.append(pc - owner_start)
            pc += row.size
            continue
        assert intel.encode(*record) == raw[offset:offset + row.size], hex(pc)
        records.append(record)
        locations.append(pc - owner_start)
        pc += row.size
    assert pc == end
    decision = caller.run(records, locations)
    rip = intel.register("rip")[1]
    if absolute:
        register = intel.register(memory.base)[1]
        assert decision["base_comparisons"] == [(register, rip)] and decision["index_register"] == intel.register(memory.index)[1]
        assert (decision["caller_rva"], decision["classifier_kind"], decision["memory_record_index"],
                decision["classifier_zero_path"]) == (RETURN_FALSE, 0, None, 1)
        assert not decision["dereferenced_positions"] and not decision["preceding_records_read"]
    else:
        assert decision["base_comparisons"] == [(rip, rip)] and len(records) == 4
        assert (decision["caller_rva"], decision["classifier_kind"], decision["memory_record_index"],
                decision["classifier_zero_path"]) == (CONTINUE, 3, 0, 0)
        assert decision["dereferenced_positions"] == [2, 1, 0] and decision["preceding_records_read"] == [0, 1, 2]
    return dict(image_base=base, source_instructions=len(records), **decision)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    source, ranges = observe_instruction_ranges(dll, image, ROUTINES | SOURCE_SWITCHES | GATES)
    for pc, mnemonic, operand in ((0x297576, "call", "r15"), (0x29758E, "je", "0x29779d"),
                                  (RETURN_FALSE, "jmp", "0x29846f"), (COMPARE_BASE, "cmp", "ecx, esi"),
                                  (0x3A9460, "jne", "0x3a94fe"), (ZERO_KIND, "xor", "al, al")):
        assert (source[pc].mnemonic, source[pc].op_str) == (mnemonic, operand)
    intel = DecodedJumpTables(image)
    caller = CallerAdmission(intel.classifier, image)
    bases = (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE)
    sites = dispatch_sites(source)
    assert len(sites) == 8 and sum(map(len, sites.values())) == 18
    absolute, relative = [], []
    for table, pairs in sorted(sites.items()):
        for lea, jump in pairs:
            owner, = (name for name, (a, b) in ROUTINES.items() if a <= lea < jump < b)
            assert rip_target(source[lea], 1) == table
            checks = [replay(image, intel, caller, source, base, lea, jump, ROUTINES[owner][0], True) for base in bases]
            absolute.append(dict(owner=owner, table_rva=table, lea_rva=lea, jump_rva=jump,
                                 jump_operand=source[jump].op_str, checks=checks))
    for name, (start, end) in SOURCE_SWITCHES.items():
        body = [source[pc] for pc in sorted(source) if start <= pc < end]
        lea, = (i.address for i in body if i.mnemonic == "lea")
        jump = body[-1].address
        checks = [replay(image, intel, caller, source, base, lea, jump, start, False) for base in bases]
        relative.append(dict(name=name, lea_rva=lea, jump_rva=jump, checks=checks))
    return dict(sha256=digest, ranges=ranges, absolute=absolute, relative_controls=relative,
                declined=sum(len(r["checks"]) for r in absolute), continued=sum(len(r["checks"]) for r in relative),
                fixtures=["all source instruction boundaries checked against the native decoder, Capstone and GNU objdump",
                          "byte-exact re-encoding of each source address load, indirect jump and all relative control instructions",
                          "opaque intervening records for the absolute jumps with read hooks covering their records and operands",
                          "native x86 evaluator, classifier and caller branch with private iterator and allocator storage"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
