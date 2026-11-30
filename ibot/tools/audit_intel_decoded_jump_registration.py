"""Carry decoded PIC switches through Intel's table registration and destination walk."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_decoded_jump_tables import compare as compare_discovery
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_annotations import BASE_SYMBOL, TAGS, JumpAnnotationProbe
from .audit_intel_icp_jump_registry import DATA_SYMBOL, DRIVER_FRAME, DRIVER_SP, FINISHED, INCOMPATIBLE, LOOKUP
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, FUNCTION, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_pic_classification import FRAME, INSTRUCTIONS, SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import BUILDER, map_ranges


POPULATE, POPULATED = 0x2FB6E0, 0x2FBCC9
RELOCATION_SWEEP = 0x2218260
RANGES = {
    "populate_registered_jump_tables": (POPULATE, POPULATED),
    "insert_indirect_target_offset": (0x16F160, 0x16F372),
}
OWNER_MASK = (1 << 56) - 1


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x2FB753, "cmp", "byte ptr [rax + 0xf8], 0"), (0x2FB76A, "jne", "0x2fbc6e"),
        (0x2FB7C9, "lea", "rsi, [r13 + 0xa0]"), (0x2FB7FB, "call", "0x2fafb0"),
        (0x2FB8D8, "mov", "rdx, qword ptr [r13 + 0xc0]"), (0x2FB97F, "call", "0x16f160"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return ranges


class DecodedJumpRegistration(JumpAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(RELOCATION_SWEEP, "B", 0)
        self.opcodes = {self.opcode_name(i): i for i in (0x82F, 0x9DF, 0xA77, 0x274, 0x7A7)}
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def copy_mc_instruction(self, classifier, original, base_expression=None):
        opcode, flags, offset, operands = classifier.instruction(original)
        data = list(operands)
        if base_expression is not None:
            assert opcode == "LEA64r" and data[4][0] == IMMEDIATE
            data[4] = SYMBOL, base_expression
        for i, (kind, value) in enumerate(data):
            if kind == IMMEDIATE and value >> 56 in TAGS.values():
                old_owner = value & OWNER_MASK
                owner = self.reserve(16)
                self.put(owner, "QB", *classifier.get(old_owner, "QB"))
                data[i] = kind, (value & ~OWNER_MASK) | owner
        storage, slots = self.reserve(32), self.reserve(12 * 16)
        self.put_instruction(storage, slots, self.opcodes[opcode], flags, offset, data)
        self.put(storage + 0x1C, "I", 12)
        return storage, tuple(data)

    def annotation_values(self, operands, name, storage):
        return tuple(self.annotation(operand, name, storage) for operand in operands
                     if operand[0] == IMMEDIATE and operand[1] >> 56 == TAGS[name])

    def register_decoded(self, classifier, classification, payload, boundaries, resolved_base, accepted):
        self.setup(payload, data_name=b"switch_table", disassembled=boundaries, section_prefix=0)
        self.put(BC + 0x3E8, "Q", BUILDER)
        table_address, = classifier.get(SP + 0x70, "Q")
        assert table_address == TABLE
        index, = classifier.get(FRAME - 0x78, "H")
        bias = table_address - resolved_base
        base_expression = self.build_base(bias, 0)
        lea, load = classification[0], classification[6]
        jump = INSTRUCTIONS + 32 * (classifier.instruction_count - 1)
        base_inst, original_base = self.copy_mc_instruction(classifier, lea, base_expression)
        load_inst, original_load = self.copy_mc_instruction(classifier, load)
        transfer, original_transfer = self.copy_mc_instruction(classifier, jump)
        location, = self.get(transfer + 8, "Q")
        self.put(DRIVER_FRAME - 0x78, "H", index)
        self.put(DRIVER_FRAME - 0x70, "Q", base_inst)
        self.put(DRIVER_FRAME + 0xC8, "Q", transfer)
        self.put(DRIVER_FRAME + 0xD8, "Q", location)
        self.put(DRIVER_SP + 0x78, "Q", load_inst)
        vector = self.owner + 0x3B8
        self.put(vector, "QII", vector + 0x10, 0, 1)
        lea_register = original_base[0][1]
        self.machine.reg_write(UC_X86_REG_RBX, 0)
        self.machine.reg_write(UC_X86_REG_R12, lea_register)
        stop, status = self.dispatch(pic=True, bias=bias)
        assert self.scans[0] == (1, bias)
        table = self.invoke(LOOKUP, BC, TABLE)
        if not accepted:
            assert stop == INCOMPATIBLE and not table
            assert not self.get(vector + 8, "I")[0]
            return None
        assert (stop, status & 0xFF) == (FINISHED, 3)
        self.check_new_registration(True, DATA_SYMBOL)
        assert self.get(table + 0x58, "qIB") == (bias, lea_register, 0)
        assert self.get(table + 0x68, "Q") == (BASE_SYMBOL if bias else 0,)
        assert self.get(vector, "QIIQQ") == (vector + 0x10, 1, 1, location, TABLE)
        after_base, after_load, after_jump = tuple(self.instruction(inst) for inst in (base_inst, load_inst, transfer))
        assert self.annotation_values(after_base[3], b"PICJumpTableLEA", "B") == (1,)
        assert self.annotation_values(after_load[3], b"PICJumpTableRelatedInstr", "B") == (1,)
        assert self.annotation_values(after_base[3], b"JumpTableAddress", "Q") == (TABLE + bias,)
        assert self.annotation_values(after_jump[3], b"JTIndexReg", "H") == (index,)
        assert (IMMEDIATE, (3 << 56) | TABLE) in after_jump[3]
        transfer_prefix = original_transfer if len(original_transfer) > 1 else (*original_transfer, (MARKER, 0))
        assert after_jump[3][:-2] == transfer_prefix
        if bias:
            assert after_base[3][:len(original_base)] == original_base
            assert after_load[0] == "MOVSX64rm32" and after_load[3][:4] == original_load[:4]
            kind, expression = after_load[3][4]
            assert kind == SYMBOL
            form, operation, _, label, original = self.get(expression, "B3xI3Q")
            assert (form, operation & 0xFFFFFF, original) == (0, 0x12, base_expression)
            assert self.symbol((SYMBOL, label)) == DATA_SYMBOL and after_load[3][5:8] == original_load[5:8]
            assert self.annotation_values(after_base[3], b"Mov32PICJumpTable", "B") == (1,)
            assert self.annotation_values(after_load[3], b"Mov32PICJumpTableMov", "B") == (1,)
        else:
            assert self.symbol(after_base[3][4]) == DATA_SYMBOL and after_load[3] == original_load
            assert not self.annotation_values(after_base[3], b"Mov32PICJumpTable", "B")
        return table, (after_base[0], after_load[0], after_jump[0]), index, bias, location, (base_inst, load_inst, transfer)

    def populate(self, table, disassembled):
        self.put(self.owner + 0xF8, "B", int(disassembled))
        head = self.reserve(0x28)
        put_address_tree(self, head, (), stride=0x28)
        self.put(self.owner + 0xC0, "QQ", head, 0)
        saved_scans = len(self.scans)
        for register, value in ((UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, BC)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(POPULATE, POPULATED, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == POPULATED
        assert len(self.scans) - saved_scans == int(disassembled)
        first, end, capacity = self.get(table + 0xA0, "3Q")
        assert first <= end <= capacity and (end - first) % 8 == 0
        destinations = self.get(first, f"{(end - first) // 8}Q") if first else ()
        assert self.get(table + 0x88, "3Q") == (0, 0, 0)
        assert self.get(table + 0x81, "B") == (0,)
        queued = set()
        nodes = [self.get(head + 8, "Q")[0]]
        while nodes:
            node = nodes.pop()
            if node != head:
                lhs, rhs = self.get(node, "Q8xQ")
                nodes.extend((lhs, rhs))
                offset, = self.get(node + 0x20, "Q")
                assert offset not in queued
                queued.add(offset)
        assert self.get(self.owner + 0xC8, "Q") == (len(queued),)
        return destinations, tuple(sorted(queued))

    def replay(self, classifier, classification, payload, boundaries, resolved_base, accepted, destinations, _code):
        result = self.register_decoded(classifier, classification, payload, boundaries, resolved_base, accepted)
        self.totals.update(registrations=bool(result), rejected_registrations=result is None)
        if result is None:
            return
        table, opcodes, index, bias, location, _ = result
        source_load = classifier.instruction(classification[6])[0]
        for available in (False, True):
            entries, queued = self.populate(table, available)
            assert entries == (destinations if available else ())
            assert queued == tuple(sorted({address - FUNCTION for address in entries}))
            self.totals.update(populated_tables=available, pending_owner_tables=not available, scanned_entries=len(entries),
                               unique_destinations=len(queued), rewritten_load_offsets=available and bool(bias),
                               widened_loads=available and bool(bias) and source_load == "MOV32rm")
            snapshot = dict(bias=bias, index=index, opcodes=opcodes, source_load=source_load, offset=location, source_data=payload.hex(),
                            available=available, entries=entries, queued_offsets=queued)
            self.digest.update(repr(snapshot).encode("ascii"))
            self.witnesses.setdefault(f"{bias}_{len(entries)}_{len(queued)}_{available}", snapshot)


def compare(image):
    registration = DecodedJumpRegistration(image)
    discovery = compare_discovery(image, on_discovery=registration.replay)["totals"]
    assert registration.totals["registrations"] == discovery["validated_tables"]
    assert registration.totals["rejected_registrations"] == discovery["rejected_tables"]
    return dict(totals=dict(registration.totals), witnesses=registration.witnesses, result_sha256=registration.digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["decoded-jump-tables.json", "icp-jump-registry.json", "icp-jump-annotations.json"],
                  fixtures=["native decoded and marked PIC instructions with a supplied base expression symbol",
                            "native registered table and decoded owner state with no relocation sweep",
                            "destination rescan and insertion through Intel's original registry loop"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
