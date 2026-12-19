"""Follow each real packaged absolute jump into the disassembler's per-function offset set."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_decoded_jump_registration import RANGES as REGISTRATION
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_aggressive_index import STACK
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_pic_classification import ANALYZE
from .audit_intel_packaged_absolute_tables import ROUTINES, SECOND_BASE, dispatch_sites
from .audit_intel_packaged_switch_discovery import CLASSIFIED, GATES, ZERO_KIND, absolute_jump_record
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_fall_through import INDIRECT, INDIRECT_DESC, RANGES as BRANCHES
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, map_ranges


WALK, NEXT, DISPOSITION = 0x2A253D, 0x2A2560, 0x2A385A
UNKNOWN, INSERT, BALANCE = 0x2A39B7, 0x2A8D30, 0x16F160
ITERATOR, CLONE, DESTROY, DEREFERENCE = 0x1753DE0, 0x290E80, 0x290F00, 0x290EE0
CASES = 0x2A39DC
RANGES = {
    "disassembler_source_location": (0x2A1A20, 0x2A1A53),
    "advance_source_offset_by_decoded_size": (0x2A2821, 0x2A2840),
    "indirect_jump_and_owner_call": (WALK, 0x2A2568),
    "classify_jump_in_function": (0x297350, 0x29759C),
    "return_unrecognized": GATES["return_false"],
    "return_from_classifier_driver": (0x29846F, 0x298483),
    "dispatch_function_result": (0x2A3820, 0x2A3871),
    "record_unknown_offset_and_return": (UNKNOWN, 0x2A39DB),
    "insert_unique_offset": (INSERT, 0x2A8E30),
    "rebalance_new_node": REGISTRATION["insert_indirect_target_offset"],
    "clone_iterator": (CLONE, 0x290EB6),
    "destroy_iterator": (DESTROY, 0x290F2B), "dereference_iterator": (DEREFERENCE, 0x290EE9),
    "indirect_branch": BRANCHES["exclude_indirect_jump"],
    "indirect_descriptor": BRANCHES["read_x86_indirect_branch_descriptor"],
}
PRIVATE = 0x6000000
CONTEXT, OWNER, TRIPLE, ASSEMBLER, UNKNOWN_HEAD, INPUT_OPERANDS, DECODED = (
    PRIVATE + offset for offset in (0, 0x1000, 0x2000, 0x2080, 0x2100, 0x2200, 0x4000))
WALK_SP, WALK_FRAME = STACK + 0x1800, STACK + 0x1A00


def observe(dll, image):
    source, ranges = observe_instruction_ranges(dll, image, ROUTINES | RANGES)
    for pc, mnemonic, operand in ((WALK, "call", "qword ptr [r8 + 0x40]"), (0x2A2545, "mov", "r9, qword ptr [rbp + 0x110]"),
                                  (0x2A255B, "call", "0x2a3820"), (0x2A3855, "call", "0x297350"),
                                  (0x2A3865, "mov", "ecx, dword ptr [rdx + rcx*4 + 0x2a39dc]"),
                                  (UNKNOWN, "lea", "rcx, [rbx + 0xd0]"), (0x2A39C8, "call", hex(INSERT)),
                                  (0x2A8E07, "call", hex(BALANCE)), (NEXT, "cmp", "byte ptr [r13 + 0xf8], 0")):
        assert (source[pc].mnemonic, source[pc].op_str) == (mnemonic, operand)
    assert rip_target(source[DISPOSITION], 1) == 0 and image.get_dword_at_rva(CASES) == UNKNOWN
    assert rip_target(source[0x2974DB], 1) == rip_target(source[0x297506], 1) == ITERATOR
    return source, ranges


class FunctionJumpSet:
    def __init__(self, image, intel):
        self.probe = intel.classifier
        self.machine = self.probe.machine
        self.intel = intel
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CASES, CASES + 4), (ITERATOR, ITERATOR + 0x30)), UC_PROT_READ, reuse_pages=True)
        preferred = image.OPTIONAL_HEADER.ImageBase
        for table, slot, target in ((VTABLE, 0x40, INDIRECT), (ANALYSIS_VTABLE, 0x30, INDIRECT_DESC),
                                    (ITERATOR, 0, CLONE), (ITERATOR, 0x18, DEREFERENCE), (ITERATOR, 0x28, DESTROY)):
            assert image.get_qword_at_rva(table + slot) == preferred + target
            self.probe.put(table + slot, "Q", target)
        self.machine.mem_map(PRIVATE, 0x60000, UC_PROT_READ | UC_PROT_WRITE)
        for pc in (INDIRECT_DESC, ANALYZE, ZERO_KIND, CLASSIFIED, DISPOSITION, UNKNOWN, INSERT, BALANCE, CLONE, DESTROY, DEREFERENCE):
            self.machine.hook_add(UC_HOOK_CODE, self.record_event, begin=pc, end=pc)
        self.probe.put(CONTEXT + 0x380, "Q", TRIPLE)
        self.probe.put(CONTEXT + 0x3C0, "Q", ASSEMBLER)
        self.probe.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.probe.put(TRIPLE + 0x20, "I", 0x26)
        self.probe.put(ASSEMBLER + 8, "I", 8)

    def record_event(self, machine, pc, size, data):
        self.events[pc] += 1
        if pc in (CLASSIFIED, DISPOSITION):
            assert machine.reg_read(x86.UC_X86_REG_AL) == 0
        if pc == INSERT:
            assert machine.reg_read(x86.UC_X86_REG_RCX) == OWNER + 0xD0
            assert self.probe.get(machine.reg_read(x86.UC_X86_REG_R8), "Q") == (self.offset,)

    def begin(self, base, owner, simple):
        self.probe.heap_cursor, self.probe.allocations = HEAP, {}
        self.machine.mem_write(OWNER, bytes(0x500))
        start, end = ROUTINES[owner]
        self.probe.put(OWNER + 0x60, "2Q", base + start, end - start)
        self.probe.put(OWNER + 0xA0, "Q", CONTEXT)
        self.probe.put(OWNER + 0xD0, "2Q", UNKNOWN_HEAD, 0)
        self.probe.put(OWNER + 0xF8, "2B", int(simple), 0)
        self.probe.put(OWNER + 0x2F0, "Q", DECODED)
        put_address_tree(self.probe, UNKNOWN_HEAD, ())
        self.expected = set()

    def offsets(self):
        p = self.probe
        head, count = p.get(OWNER + 0xD0, "2Q")
        first, root, last, flags = p.get(head, "3QH")
        assert head == UNKNOWN_HEAD and flags == 0x101
        pending, nodes, ordered = [(root, head)], set(), {}
        while pending:
            node, parent = pending.pop()
            if node == head:
                continue
            assert node not in nodes and p.allocations[node] == 0x28
            nodes.add(node)
            left, up, right, key = p.get(node, "3Q8xQ")
            assert up == parent and key not in ordered
            ordered[key] = node
            pending.extend(((left, node), (right, node)))
        assert len(ordered) == count and nodes == p.allocations.keys()
        if ordered:
            assert ordered[min(ordered)] == first and ordered[max(ordered)] == last
        return sorted(ordered)

    def visit(self, image, source, base, owner, pc, is_jump):
        p, intel = self.probe, self.intel
        start = ROUTINES[owner][0]
        self.offset = pc - start
        previous = [a - start for a in sorted(source) if start <= a < pc]
        assert 0x50 * (len(previous) + 1) <= PRIVATE + 0x60000 - DECODED
        put_address_tree(p, DECODED, ((loc, 0) for loc in previous), stride=0x50)
        p.put(OWNER + 0x2F8, "Q", len(previous))
        raw = image.get_data(pc, source[pc].size)
        intel.decoder.load(raw)
        status, row = intel.decoder.decode(0, len(raw), base + pc, include_memory=True)
        assert status == 0 and row.address == base + pc and row.size == len(raw)
        opcode, operands = absolute_jump_record(intel, row) if is_jump else intel.ir(row)
        assert intel.encode(opcode, operands) == raw
        p.put_instruction(WALK_SP + 0x40, INPUT_OPERANDS, opcode, 0, 0, operands)
        p.put(WALK_FRAME + 0x110, "2Q", self.offset, row.size)
        owner_before = bytearray(self.machine.mem_read(OWNER, 0x500))
        added = is_jump and self.offset not in self.expected
        if is_jump:
            self.expected.add(self.offset)
        owner_before[0xD8:0xE0] = len(self.expected).to_bytes(8, "little")
        self.events = Counter()
        for reg, value in ((x86.UC_X86_REG_RSP, WALK_SP), (x86.UC_X86_REG_RBP, WALK_FRAME),
                           (x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, WALK_SP + 0x40),
                           (x86.UC_X86_REG_R8, VTABLE), (x86.UC_X86_REG_R13, OWNER)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(WALK, NEXT, count=50_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT and self.machine.reg_read(x86.UC_X86_REG_RSP) == WALK_SP
        expected_events = Counter({INDIRECT_DESC: 1})
        if is_jump:
            expected_events.update((ANALYZE, ZERO_KIND, CLASSIFIED, DISPOSITION, UNKNOWN, INSERT))
            expected_events.update({CLONE: 2, DESTROY: 4})
        if added:
            expected_events[BALANCE] += 1
        assert self.events == expected_events, self.events
        assert self.offsets() == sorted(self.expected) and self.machine.mem_read(OWNER, 0x500) == owner_before
        return dict(source_rva=pc, offset=self.offset, classifier_entered=is_jump, inserted=added, set_size=len(self.expected))


def replay_owner(probe, image, source, base, owner, pairs, simple):
    probe.begin(base, owner, simple)
    rows = [probe.visit(image, source, base, owner, lea, False) for lea, _ in pairs]
    rows.extend(probe.visit(image, source, base, owner, jump, True) for _, jump in pairs)
    rows.extend(probe.visit(image, source, base, owner, jump, True) for _, jump in reversed(pairs))
    return dict(owner=owner, image_base=base, simple_on_entry=simple, recorded_offsets=probe.offsets(), visits=rows)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    source, ranges = observe(dll, image)
    probe = FunctionJumpSet(image, DecodedJumpTables(image))
    sites = sorted(pair for group in dispatch_sites(source).values() for pair in group)
    assert len(sites) == 18
    checks = []
    for base in (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE):
        for name, (start, end) in ROUTINES.items():
            pairs = [pair for pair in sites if start <= pair[0] < pair[1] < end]
            for simple in (True, False):
                checks.append(replay_owner(probe, image, source, base, name, pairs, simple))
    visits = [v for check in checks for v in check["visits"]]
    return dict(sha256=digest, ranges=ranges, zero_result_destination_rva=image.get_dword_at_rva(CASES),
                cases=checks, transfer_visits=sum(v["classifier_entered"] for v in visits),
                unique_insertions=sum(v["inserted"] for v in visits), address_load_controls=sum(not v["classifier_entered"] for v in visits),
                fixtures=["packaged source bytes and rebased source addresses with a byte-checked MC instruction",
                          "private function and context, x86 target tag 0x26 and eight-byte pointer width",
                          "preceding instruction offsets in their native tree, with no predecessor dereferences",
                          "original iterator construction and destruction, case dispatch, insertion and tree balancing with private heap storage"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
