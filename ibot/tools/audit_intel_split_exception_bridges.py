"""Replay exception-handler bridges across Intel split fragments."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import plan_split_exception_bridges
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_branch_sizing import BranchSplitProbe, EMIT_CONTEXT, EXPRESSIONS
from .audit_intel_split_exception_layout import RANGES as SORT_RANGES
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_split_pipeline import CONTEXT, FUNCTION
from .audit_intel_split_profile_call_graph import RANGES as CALL_RANGES
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, VTABLE, map_ranges


BUILD_BRIDGES, TEMP_LABEL, ALLOCATE_ALIGNED = 0x37AAB0, 0x287AB0, 0x281280
RESULT, PREFIX = 0x57C0000, 0x1EE21E8
TAG_MASK = (1 << 56) - 1
RANGES = {
    "build_cross_fragment_exception_bridges": (BUILD_BRIDGES, 0x37B17C),
    "initialize_exception_bridge_map": (0x37FA10, 0x37FAE7),
    "find_exception_bridge": (0x380060, 0x3801B8),
    "hash_exception_bridge_key": (0x2BF1D0, 0x2BF29A),
    "grow_exception_bridge_map": (0x37F910, 0x37FA0F),
    "move_exception_bridge_entries": (0x37F700, 0x37F90B),
    "read_exception_handler_annotation": (0x30E540, 0x30E67F),
    "write_exception_handler_annotation": (0x30E6E0, 0x30E74D),
    "is_call_with_exception_handler": (0x39A1E0, 0x39A22D),
    "set_typed_operand_annotation": (0x172C00, 0x172EE6),
    "find_or_insert_function_label": (0x292AD0, 0x292BAD),
    "find_function_label_bucket": (0x27F030, 0x27F120),
    "push_owned_block": (0x2F6C40, 0x2F6C86),
    "append_block_to_layout": (0x2C2EA0, 0x2C2F11),
    "append_cfg_successor": (0x2C4710, 0x2C47F3),
    "update_owned_block_ordinals": (0x298F60, 0x298FB2),
    "stable_insertion_sort": SORT_RANGES["stable_insertion_sort"],
    "is_call_or_tail_call": CALL_RANGES["is_call_or_tail_call"],
    "has_tail_call_annotation": CALL_RANGES["has_tail_call_annotation"],
    "is_native_call": CALL_RANGES["is_native_call"],
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
}
METHODS = ((VTABLE, 0xE0, 0x39A130), (VTABLE, 0x5C0, 0x39A1E0), (ANALYSIS_VTABLE, 0x38, 0x2DB6B0))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37ACAC], 1) == PREFIX
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x37ABAA, "call", "0x30e540"), (0x37AC3C, "cmp", "eax, dword ptr [r15 + 0xbc]"),
        (0x37AC5B, "call", "0x380060"), (0x37ACBD, "call", "0x287ab0"), (0x37ADBF, "call", "0x292ad0"),
        (0x37AE2A, "call", "0x2c2ea0"), (0x37AE57, "call", "0x2c4710"), (0x37AF52, "call", "0x30e6e0"),
        (0x37B0FC, "call", "0x2c3420"), (0x37B104, "call", "0x2a71b0"), (0x37B10C, "call", "0x298f60"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, methods=METHODS, label_prefix=image.get_string_at_rva(PREFIX).decode("ascii"),
                native_receipts=["split-exception-layout.json", "split-branch-sizing.json"],
                synthetic_inputs=["decoded x86 graph, fragment IDs and exception annotations", "temporary label factory",
                                  "runtime allocation, uncontended locks and copying"])


class ExceptionBridgeProbe(BranchSplitProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (TEMP_LABEL, TEMP_LABEL + 1), (ALLOCATE_ALIGNED, ALLOCATE_ALIGNED + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(RESULT, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        for address, callback in ((TEMP_LABEL, self.create_bridge_label), (ALLOCATE_ALIGNED, self.allocate)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def create_bridge_label(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == EMIT_CONTEXT
        name = uc.reg_read(UC_X86_REG_RDX)
        assert self.get(name, "Q") == (PREFIX,) and self.get(name + 0x20, "H") == (0x103,)
        label = self.reserve(0x28)
        self.bridge_labels.append(label)
        uc.reg_write(UC_X86_REG_RAX, label)

    def read_vector(self, address):
        storage, count = self.get(address, "QI")
        return self.get(storage, f"{count}Q")

    def prepare_graph(self, counts, fragments, calls, cfi_states):
        blocks = self.prepare_function(counts, (True,) * len(counts), fragments, 80, 1.0)
        layout = self.reserve(8 * len(blocks))
        self.put(layout, f"{len(blocks)}Q", *blocks)
        self.put(FUNCTION + 0x410, "Q", layout)
        labels = tuple(self.reserve(0x28) for _ in blocks)
        expression = self.reserve(0x18)
        self.put(expression, "B3xIQQ", 2, 0, 0, labels[0])
        for index, (block, label, instructions) in enumerate(zip(blocks, labels, calls, strict=True)):
            self.put(block + 0x68, "2Q", FUNCTION, label)
            self.put(block + 0xB0, "B", int(index in cfi_states))
            self.put(block + 0xAC, "I", cfi_states.get(index, 0xFFFFFFFF))
            code = self.reserve(32 * (1 + len(instructions)))
            self.put(block, "3Q", code, code + 32 * (1 + len(instructions)), code + 32 * (1 + len(instructions)))
            for i, (handler, action) in enumerate(instructions):
                operands = ((SYMBOL, expression),)
                if action is not None:
                    operands += ((MARKER, 0), (IMMEDIATE, 0x5500000000000007), (IMMEDIATE, labels[handler] if handler is not None else 0),
                                 (IMMEDIATE, (1 << 56) | (action & TAG_MASK)))
                self.put_instruction(code + 32 * i, self.reserve(16 * len(operands)), self.opcodes["CALL64pcrel32"], 0, 0, operands)
            self.put_instruction(code + 32 * len(instructions), 0, self.opcodes["RET64"], 0, 0, ())
        put_profile_split_cache(self, FUNCTION + 0x2A8, labels, blocks)
        return blocks, labels

    def bridges(self, counts, fragments, calls, cfi_states):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.bridge_labels, self.locked = [], False
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x2000)
        self.put(FUNCTION + 0x2A, "B", 0)
        blocks, labels = self.prepare_graph(counts, fragments, calls, cfi_states)
        self.put(RESULT, "Q3I", 0, 0, 0, 0)
        result = self.call(BUILD_BRIDGES, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, RESULT), (UC_X86_REG_R8, FUNCTION)), count=350_000)
        assert result == RESULT and not self.locked
        owned = self.read_vector(FUNCTION + 0x3E0)
        ordered = self.read_vector(FUNCTION + 0x410)
        assert owned[:len(blocks)] == blocks and self.bridge_labels == [self.get(block + 0x70, "Q")[0] for block in owned[len(blocks):]]
        labels_index = {label: index for index, label in enumerate(labels + tuple(self.bridge_labels))}
        pointers = {block: index for index, block in enumerate(owned)}
        table, count, tombstones, capacity = self.get(RESULT, "Q3I")
        assert not tombstones and len(owned) == len(blocks) + count
        entries = []
        for entry in range(table, table + 24 * capacity, 24):
            fragment, handler, bridge = self.get(entry, "I4x2Q")
            if handler:
                entries.append((labels_index[bridge], fragment, labels_index[handler]))
        bridges = []
        for index, fragment, target in sorted(entries):
            bridge = owned[index]
            handler = owned[target]
            assert self.get(bridge + 0xBC, "I") == (fragment,) and self.get(bridge + 0x68, "Q") == (FUNCTION,)
            assert self.read_vector(bridge + 0x28) == (handler,)
            edge, size = self.get(bridge + 0x38, "QI")
            assert size == 1 and self.get(edge, "2Q") == (counts[target], 0)
            assert self.get(bridge + 0x98, "Q") == (counts[target],)
            assert self.get(bridge + 0xAC, "I") == (cfi_states[target],)
            begin, end = self.get(bridge, "2Q")
            opcode, _, _, operands = self.instruction(begin)
            assert end - begin == 32 and opcode == self.opcode_name(0x7AB) and operands[0][0] == SYMBOL
            assert self.get(operands[0][1] + 0x10, "Q") == (labels[target],)
            bridges.append((fragment, target))
        redirects = self.read_redirects(blocks, calls, labels_index)
        assert len(bridges) == count
        if bridges:
            assert tuple(self.get(block + 0xA0, "I")[0] for block in owned) == tuple(range(len(owned)))
        for target in cfi_states:
            predecessors = tuple(owned[len(blocks) + i] for i, (_, handler) in enumerate(bridges) if handler == target)
            assert self.read_vector(owned[target] + 0x18) == predecessors
        assert tuple(self.get(block + 0xA4, "I")[0] for block in ordered) == tuple(range(len(ordered)))
        return tuple(bridges), redirects, tuple(pointers[block] for block in ordered)

    def read_redirects(self, blocks, calls, labels_index):
        redirects = []
        for block, instructions in zip(blocks, calls, strict=True):
            code, = self.get(block, "Q")
            row = []
            for index, (_, action) in enumerate(instructions):
                opcode, _, _, operands = self.instruction(code + index * 32)
                assert opcode == "CALL64pcrel32"
                if action is None:
                    assert len(operands) == 1
                    row.append(None)
                else:
                    assert operands[1:3] == ((MARKER, 0), (IMMEDIATE, 0x5500000000000007))
                    assert operands[3][0] == IMMEDIATE and operands[4] == (IMMEDIATE, (1 << 56) | (action & TAG_MASK))
                    row.append(labels_index[operands[3][1]] if operands[3][1] else None)
            redirects.append(tuple(row))
        return tuple(redirects)


def compare(image):
    probe = ExceptionBridgeProbe(image)
    placements = ((0, 0, 0, 0, 0), (0, 0, 0, 1, 1), (0, 0, 1, 1, 1), (0, 1, 1, 1, 2), (0, 1, 2, 2, 2))
    totals = Counter(cases=0, created_bridges=0, redirected_calls=0, reused_bridges=0,
                     same_fragment_calls=0, null_handlers=0, unknown_handler_counts=0)
    digest = hashlib.sha256()
    for fragments, (first_count, last_count), action, repeated, reverse in product(
        placements, ((0, 7), (1, UNKNOWN_COUNT), (UNKNOWN_COUNT, 0), (0x8000000000000002, 43)),
        (0, 9, -2, (1 << 54) + 128), (False, True), (False, True),
    ):
        first = ((3, action), (4, action - 1), (None, None), (None, action))
        second = ((4, action + 7), (3, action))
        third = ((4, action + 1), (4, action + 2)) if repeated else ((4, action + 1),)
        calls = (first, second, third, (), ())
        if reverse:
            calls = tuple(row[::-1] for row in calls)
        counts = (80, 0, 14, first_count, last_count)
        handlers = tuple(tuple(handler for handler, _ in row) for row in calls)
        bridges, redirects = plan_split_exception_bridges(fragments, handlers)
        assigned = fragments + tuple(fragment for fragment, _ in bridges)
        order = tuple(sorted(range(len(assigned)), key=assigned.__getitem__))
        actual = probe.bridges(counts, fragments, calls, {3: 7, 4: 19})
        assert actual == (bridges, redirects, order), (fragments, calls, actual, bridges, redirects, order)
        redirected = sum(target != source for rows, originals in zip(redirects, handlers, strict=True)
                         for target, source in zip(rows, originals, strict=True))
        totals["cases"] += 1
        totals["created_bridges"] += len(bridges)
        totals["redirected_calls"] += redirected
        totals["reused_bridges"] += redirected - len(bridges)
        totals["same_fragment_calls"] += sum(handler is not None for row in handlers for handler in row) - redirected
        totals["null_handlers"] += 1
        totals["unknown_handler_counts"] += sum(counts[target] == UNKNOWN_COUNT for _, target in bridges)
        digest.update(json.dumps((fragments, counts, action, repeated, reverse, actual)).encode())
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
