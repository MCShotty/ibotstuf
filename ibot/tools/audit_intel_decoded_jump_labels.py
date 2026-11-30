"""Replay Intel's PIC jump-table label and CFG-edge materialization on decoded switches."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_decoded_jump_registration import DecodedJumpRegistration
from .audit_intel_decoded_jump_tables import compare as compare_discovery
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, FUNCTION, TABLE
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_inline_pass import RANGES as LOG_CODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_intel_x86_shortening import map_ranges


BIND, BOUND = 0x2A41A0, 0x2A4765
LOOKUP_LABEL = 0x296A50
FUNCTION_NAME = 0x29BF40
MODE_OBSERVER, NOTIFY = 0x2201F70, 0x4800000
MESSAGE, MESSAGE_SIZE, NAME = 0x1FC4FF0, 80, b"switch_fixture"
RANGES = {
    "populate_then_finalize_owner_tables": (0x16610D, 0x166190),
    "bind_registered_table_labels_and_edges": (BIND, BOUND),
    "lookup_local_label": (LOOKUP_LABEL, 0x296BC0),
    "append_symbol_with_vector_growth": (0x280930, 0x280A7C),
    "jump_table_mode_initializer": (0x208F0D, 0x208F5E),
}
SUPPORT = {**{key: LOG_CODE[key] for key in ("write_summary_text", "append_summary_data")},
           "short_string_cleanup": (0x273C50, 0x273CC1)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x208F57], 0) == rip_target(instructions[0x2A4206], 0) == JUMP_TABLES
    assert rip_target(instructions[0x2A421F], 0) == JUMP_TABLES
    assert [instructions[address].operands[1].imm for address in (0x208F57, 0x2A4206, 0x2A421F)] == [1, 1, 2]
    assert rip_target(instructions[0x2A426F], 1) == MESSAGE
    for site, mnemonic, operands in (
        (0x16611B, "call", "0x2fb6e0"), (0x16618B, "call", hex(BIND)),
        (0x2A4399, "mov", "r14, qword ptr [rbp + 0xa0]"), (0x2A4422, "call", hex(LOOKUP_LABEL)),
        (0x2A4464, "call", "0x280930"), (0x2A46AC, "mov", "dword ptr [rax + rcx*8], r14d"),
        (0x2A46B0, "mov", "dword ptr [rax + rcx*8 + 4], esi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return ranges


class DecodedJumpLabels(DecodedJumpRegistration):
    def __init__(self, image, on_binding=None):
        super().__init__(image)
        self.on_binding = on_binding
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.message = read_rva(image, MESSAGE, MESSAGE_SIZE)
        assert b"forcing -jump-tables=move as PIC jump table" in self.message
        map_ranges(self.machine, image, ((MESSAGE, MESSAGE + MESSAGE_SIZE),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(JUMP_TABLES & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(NOTIFY, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((FUNCTION_NAME, FUNCTION_NAME + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for address, callback in ((NOTIFY, self.notify), (FUNCTION_NAME, self.function_name)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.note_local_label, begin=LOOKUP_LABEL, end=LOOKUP_LABEL)

    def notify(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.observer
        level, = self.get(uc.reg_read(UC_X86_REG_RDX), "B")
        assert self.get(JUMP_TABLES, "B") == (level,)
        self.notifications.append(level)

    def function_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.owner
        result = uc.reg_read(UC_X86_REG_RDX)
        self.put(result, "16sQQ", NAME, len(NAME), 15)
        uc.reg_write(UC_X86_REG_RAX, result)

    def note_local_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.owner
        self.lookups.append(uc.reg_read(UC_X86_REG_RDX))

    def setup_labels(self, entries):
        symbols = {address - FUNCTION: self.reserve(0x28) for address in sorted(set(entries))}
        root = self.reserve(NODE_SIZE * (1 + len(symbols)))
        put_address_tree(self, root, symbols.items())
        self.put(self.owner + 0x2E0, "Q", root)
        stream, buffer = self.reserve(0x50), self.reserve(0x100)
        self.put(BC + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x100, buffer)
        self.observer, vtable = self.reserve(8), self.reserve(0x18)
        self.put(MODE_OBSERVER, "Q", self.observer)
        self.put(self.observer, "Q", vtable)
        self.put(vtable + 0x10, "Q", NOTIFY)
        self.put(JUMP_TABLES, "B", 1)
        edge_vector = self.owner + 0x2C0
        self.put(edge_vector, "Q2I", edge_vector + 0x10, 0, 0)
        return symbols, stream, buffer, edge_vector

    def bind(self):
        for register, value in ((UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, self.owner)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(BIND, BOUND, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == BOUND

    def replay(self, classifier, classification, payload, boundaries, resolved_base, accepted, destinations, code):
        if not accepted:
            return
        table, _, index, bias, source_offset, (base_inst, load_inst, transfer) = self.register_decoded(
            classifier, classification, payload, boundaries, resolved_base, accepted,
        )
        entries, queued = self.populate(table, True)
        assert entries == destinations and self.get(table + 0x30, "Q") == (TABLE,)
        symbols, stream, buffer, vector = self.setup_labels(entries)
        expected_labels = tuple(symbols[address - FUNCTION] for address in entries)
        expected_edges = tuple((source_offset, address - FUNCTION) for address in entries)
        self.totals["tables"] += 1
        for already_bound in (False, True):
            self.notifications, self.lookups = [], []
            self.put(vector + 8, "I", 0)
            self.put(stream + 0x20, "Q", buffer)
            self.bind()
            assert self.get(JUMP_TABLES, "B") == (2,)
            assert self.lookups == ([] if already_bound else list(entries))
            assert self.notifications == ([] if already_bound else [2])
            end, = self.get(stream + 0x20, "Q")
            output = bytes(self.machine.mem_read(buffer, end - buffer))
            assert output == (b"" if already_bound else self.message + NAME + b"\n")
            start, end, limit = self.get(table + 0x88, "3Q")
            assert end == start + 8 * len(entries) <= limit
            labels = self.get(start, f"{len(entries)}Q")
            assert labels == expected_labels
            start, count, capacity = self.get(vector, "Q2I")
            assert count == len(entries) <= capacity
            edges = tuple(self.get(start + 8 * i, "2I") for i in range(count))
            assert edges == expected_edges
            if self.on_binding is not None and not already_bound:
                fetches = (self.instruction(base_inst), self.instruction(load_inst), classifier.instruction(classification[5]))
                self.on_binding(self.instruction(transfer), labels, edges, index, fetches, (code, payload))
            self.totals.update(mode_upgrades=len(self.notifications), reused_label_vectors=already_bound,
                               label_lookups=len(self.lookups), edges=len(edges))
            snapshot = dict(bias=bias, register=index, already_bound=already_bound, table_bytes=payload.hex(),
                            target_offsets=queued, edges=edges, options_changed=self.notifications, report=output.decode("ascii").rstrip())
            self.witnesses.setdefault(f"{bias}_{len(entries)}_{len(queued)}_{already_bound}", snapshot)
            self.digest.update(repr(snapshot).encode("ascii"))


def compare(image, *, on_binding=None):
    probe = DecodedJumpLabels(image, on_binding=on_binding)
    discovery = compare_discovery(image, on_discovery=probe.replay)["totals"]
    assert probe.totals["tables"] == discovery["validated_tables"]
    return dict(totals=dict(probe.totals), witnesses=probe.witnesses, result_sha256=probe.digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["decoded-jump-registration.json", "profile-jump-table-counts.json"],
                  fixtures=["populated native tables and supplied local label identities", "option-change notification and function-name services",
                            "native mode selection, label lookup, and CFG edge recording before temporary reference cleanup"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
