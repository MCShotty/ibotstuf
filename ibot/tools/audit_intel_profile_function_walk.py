"""Replay Intel's hardware profile worker over multiple decoded functions."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, U64_MAX
from ..reference.promotion import CallProfileEntry
from .audit_intel_icp_call_candidates import BC, CALL_PROFILE_TAG, RETURN
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import CONTROLLER, FIRST, SECOND, SP, UNKNOWN, expected_profile
from .audit_intel_icp_profile_matching import IMMEDIATE, MARKER, OTHER, TRANSFERS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_entry_profile_counts import REMAINDER_TABLE
from .audit_package_profile_records import RecordAttachmentProbe
from .audit_package_transfer_profiles import NativeTransferProbe


ENTRY, FINALIZE = 0x1705E0, 0x2A5720
FIXTURE = 0x4D00000
RANGES = {
    "visit_functions_and_annotation_blocks": (ENTRY, 0x1707A7),
    "visit_every_function_for_entry_counts_and_finalization": (0x171903, 0x171EDC),
}
FUNCTIONS = (
    (0x100, ((0, ((3, None), (7, 4))), (0x10, ((0, 0x10), (5, 0x14))))),
    (0x200, ((0, ((3, 0), (5, 8))),)),
    (0x300, ((0, ((7, 0), (2, 8))), (0x10, ((3, 0x10),)))),
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x170618, "rcx, qword ptr [rax + 0xb0]"), (0x170665, "byte ptr [rax + 0x121], 0"),
        (0x170734, "eax, dword ptr [rax + 0x410]"), (0x170782, "qword ptr [rbp - 0x30], rcx"),
        (0x171904, "rcx, qword ptr [rax]"), (0x171931, "dword ptr [rcx + 0x410], 0"),
        (0x171DED, "rsi, qword ptr [rcx]"), (0x171E24, hex(FINALIZE)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FunctionWalkProbe(NativeTransferProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (FINALIZE, FINALIZE + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, (REMAINDER_TABLE,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(FIXTURE, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(FINALIZE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.note_finalized, begin=FINALIZE, end=FINALIZE)

    def finish_block(self, vm, address, size, data):
        return

    def note_finalized(self, vm, address, size, data):
        function = vm.reg_read(UC_X86_REG_RCX)
        self.finalized.append(self.get(function + 0x60, "Q")[0])

    def seed_functions(self, base, layout, excluded):
        self.machine.mem_write(FIXTURE, bytes(0x8000))
        self.put(BC + 0xB0, "Q", FIXTURE)
        self.put(CONTROLLER + 0x220, "Q", BC)
        tree = put_address_tree(self, FIXTURE, ((base + relative, 0) for relative, _ in layout), stride=0x500)
        for i, (relative, blocks) in enumerate(layout):
            function = tree[base + relative]
            self.put(function + 0x2B, "B", 2)
            self.put(function + 0x60, "2Q", base + relative, 0x40)
            self.put(function + 0xA0, "Q", BC)
            self.put(function + 0xF9, "B", (excluded >> i) & 1)
            self.put(function + 0x1A8, "Q", 919 if i == 1 else U64_MAX)
            vector = FIXTURE + 0x2000 + 0x1800 * i
            self.put(function + 0x3E0, "QI", vector, len(blocks))
            for j, (relative_block, instructions) in enumerate(blocks):
                block = vector + 0x100 + 0x100 * j
                begin = vector + 0x400 + 0x100 * j
                self.put(vector + 8 * j, "Q", block)
                self.put(block, "2Q", begin, begin + 32 * len(instructions))
                self.put(block + 0x68, "Q", function)
                self.put(block + 0x80, "I", relative_block)
                self.put(block + 0x98, "Q", 113 + j)
                for k, (route, offset) in enumerate(instructions):
                    opcode, operands, tail, _ = TRANSFERS[route]
                    initial = (*operands, (MARKER, 0), OTHER)
                    if offset is not None:
                        initial += ((IMMEDIATE, (6 << 56) | offset),)
                    if tail is not None:
                        initial += ((IMMEDIATE, tail),)
                    storage = vector + 0x800 + 0x400 * j + 0x100 * k
                    self.put(begin + 32 * k, "IIQQII", opcode, 0, 0x5230 + k, storage, len(initial), 12)
                    for n, operand in enumerate(initial):
                        self.put(storage + 16 * n, "B7xQ", *operand)
                    yield function, block, begin + 32 * k, initial, relative, route, offset, j

    def execute_walk(self, base, layout, excluded):
        self.reset_attachment()
        self.finalized = []
        prepared = list(self.seed_functions(base, layout, excluded))
        vm = self.machine
        entry_stack = SP + 0x1B8
        self.put(entry_stack, "Q", RETURN)
        vm.reg_write(UC_X86_REG_RSP, entry_stack)
        vm.reg_write(UC_X86_REG_RCX, CONTROLLER)
        vm.emu_start(ENTRY, RETURN, count=200_000)
        assert vm.reg_read(UC_X86_REG_RIP) == RETURN and not self.locked
        return prepared

    def annotations(self, instruction, initial):
        _, _, operands = self.read_instruction(instruction)
        assert operands[:len(initial)] == initial
        result = {}
        for kind, tagged in operands[len(initial):]:
            name, owner = tagged >> 56, tagged & 0x00FFFFFFFFFFFFFF
            assert kind == IMMEDIATE and name not in result
            if name == CALL_PROFILE_TAG:
                begin, count = self.get(owner + 8, "QI")
                result[name] = tuple(CallProfileEntry(*self.get(begin + 32 * index, "4Q")) for index in range(count))
            else:
                result[name] = self.get(owner + 8, "Q")[0]
        return result


def compare(image):
    writer, probe = RecordAttachmentProbe(image), FunctionWalkProbe(image)
    totals = dict(cases=0, instruction_checks=0, function_checks=0, finalizer_calls=0, annotation_writes=0)
    witnesses = []
    for base, shape, excluded in product((0x140000000, 0x340000000), ("exact", "adjacent", "empty"), (0, 1, 2, 5, 7)):
        rows = []
        if shape != "empty":
            shift = int(shape == "adjacent")
            for relative, _ in FUNCTIONS:
                rows.extend((0, 0, source + shift, relative + target, count, miss) for source, target, count, miss in (
                    (relative + 0x1E, 0, 40, 4), (relative + 0x40, 0, 51, 3), (0x20, 0, 7, 2),
                    (relative, 0x41, 13, 3), (relative + 0x10, 0x52, 23, 2),
                    (relative + 8, 0x60, 27, 1), (relative + 0x14, 0x70, 19, 0),
                ))
                rows.append((0, 1, relative + 0x10 + shift, 0, 5, 2))
        branches = b"".join(BRANCH.pack(*row) for row in rows)
        outgoing, incoming, _ = writer.attach(branches, b"", (base, FIRST), 0, base, 0x1000)
        probe.load_profile(writer)
        prepared = probe.execute_walk(base, FUNCTIONS, excluded)
        assert probe.finalized == [base + relative for relative, _ in FUNCTIONS]
        prior = {relative: 919 if index == 1 else 0 for index, (relative, _) in enumerate(FUNCTIONS)}
        skipped = {relative for index, (relative, _) in enumerate(FUNCTIONS) if excluded >> index & 1}
        checked, writes = {}, 0
        for function, block, inst, initial, relative, transfer, offset, block_index in prepared:
            route = TRANSFERS[transfer][3]
            address = base + relative
            edges = outgoing.get(address + (offset or 0), {})
            total = sum(count for count, _ in edges.values()) & U64_MAX
            annotations = {}
            if edges and route != "ignored" and relative not in skipped:
                targets = expected_profile(tuple((target, count) for target, (count, _) in edges.items()))
                annotations = {"indirect": {CALL_PROFILE_TAG: targets}, "direct": {0x74: total},
                               "conditional": {0x75: total, 0x76: 0}}[route]
            assert probe.annotations(inst, initial) == annotations, (relative, transfer, shape, excluded)
            incoming_edges = incoming.get(address, {})
            total_incoming = sum(count for count, _ in incoming_edges.values()) & U64_MAX
            external = sum(count for source, (count, _) in incoming_edges.items() if not address <= source < address + 0x40)
            expected_count = external & U64_MAX if incoming_edges else prior[relative]
            expected_block_count = total_incoming if incoming_edges and block_index == 0 else 113 + block_index
            assert probe.get(function + 0x1A8, "Q") == (expected_count,)
            assert probe.get(function + 0x1C0, "H") == (1,)
            assert probe.get(block + 0x98, "Q") == (expected_block_count,)
            checked[relative] = expected_count
            writes += len(annotations)
        totals["cases"] += 1
        totals["instruction_checks"] += len(prepared)
        totals["function_checks"] += len(checked)
        totals["annotation_writes"] += writes
        totals["finalizer_calls"] += len(probe.finalized)
        witnesses.append(dict(base=base, shape=shape, excluded=excluded, function_counts=checked, annotation_writes=writes))
    assert probe.execute_walk(0x140000000, (), 0) == [] and probe.finalized == []
    return dict(**totals, empty_function_trees=1, witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded function tree, blocks, and transfers", "symbol maps and annotation arena services",
                            "observe calls to the downstream finalizer"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
