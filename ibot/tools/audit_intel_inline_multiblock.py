"""Replay Intel's multiblock cloning, branch remapping, and profile transfer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_call_cfg import RANGES as CFG_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone import RANGES as CURSOR_RANGES
from .audit_intel_inline_clone_worker import CLONE, InlineCloneProbe, Row
from .audit_intel_inline_candidates import RANGES as CANDIDATE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_branch_sizing import LOCK, UNLOCK
from .audit_intel_split_exception_bridges import RANGES as BLOCK_RANGES
from .audit_intel_split_function_order import FILL, ISA_FEATURES
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


CREATE_BLOCK, SPLIT_BLOCK, MAKE_LABEL, ADD_EDGE, LABEL_NAME = 0x2C5DD0, 0x2C52A0, 0x287AB0, 0x2C4710, 0x1EE21E8
DEFAULT_EDGE_COUNTS = (13, UNKNOWN_COUNT)
RANGES = {
    "create_block_in_function": (CREATE_BLOCK, 0x2C5FB7),
    "split_caller_block": (SPLIT_BLOCK, 0x2C55DE),
    "take_continuation_edge": (0x2C4980, 0x2C4A3F),
    "retarget_copied_branch": (0x3AE3C0, 0x3AE3F8),
    "test_cfi_instruction": (0x39A340, 0x39A347),
    "test_exit_without_return": (0x39E120, 0x39E12A),
    **{name: BLOCK_RANGES[name] for name in ("find_or_insert_function_label", "find_function_label_bucket",
                                              "append_block_to_layout", "append_cfg_successor", "push_owned_block")},
    **{name: CFG_RANGES[name] for name in ("move_successors", "clear_successors")},
    **{name: CURSOR_RANGES[name] for name in ("successor_lookup", "scale_block_profile")},
    "last_non_pseudo": CANDIDATE_RANGES["last_non_pseudo_instruction"],
    "read_branch_label": (0x3A2B20, 0x3A2B9F),
}
METHODS = ((0x478, 0x39E120), (0x5D8, 0x3A2B20), (0x8F8, 0x39A340), (0x950, 0x3AE3C0))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    assert rip_target(instructions[0x2C5E21], 1) == LABEL_NAME
    assert image.get_string_at_rva(LABEL_NAME) == b"BB"
    for site, mnemonic, operands in (
        (0x2C5E34, "call", "0x287ab0"), (0x2C5F38, "call", "0x292ad0"), (0x2C5F9A, "call", "0x2c2ea0"),
        (0x2C530C, "call", "0x2c5dd0"), (0x2C5341, "call", "0x2c4710"), (0x2C5352, "call", "0x2c4a40"),
        (0x2C5377, "call", "0x2c4710"), (0x2C5588, "call", "0x2af220"), (0x3AE3DC, "call", "0x2b8f50"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, builder_methods=METHODS, clone_worker="inline-clone-worker.json",
                fixtures=["decoded caller and callee CFGs, symbol expressions, and counts", "temporary MC labels",
                          "assembler storage, uncontended locks, and allocation services"])


class NativeInlineBlocks:
    def install_native_blocks(self, image):
        map_ranges(self.machine, image, (*RANGES.values(), (LOCK, LOCK + 1), (UNLOCK, UNLOCK + 1), (MAKE_LABEL, MAKE_LABEL + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1754140, 0x1754150), (ISA_FEATURES, ISA_FEATURES + 4)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(ISA_FEATURES, "I", 0)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for address, callback in ((MAKE_LABEL, self.make_label), (LOCK, self.lock_mc), (UNLOCK, self.unlock_mc), (FILL, self.fill)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def fill(self, uc, address, size, data):
        output, value, length = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert value == 0 and length < self.max_allocation_size
        uc.mem_write(output, bytes(length))
        uc.reg_write(UC_X86_REG_RAX, output)

    def make_label(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == self.mc_context
        request = uc.reg_read(UC_X86_REG_RDX)
        assert self.get(request, "Q") == (LABEL_NAME,) and self.get(request + 0x20, "H") == (0x103,)
        label = self.reserve(0x28)
        self.new_labels.append(label)
        uc.reg_write(UC_X86_REG_RAX, label)

    def lock_mc(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x368
        self.locked = True
        uc.reg_write(UC_X86_REG_RAX, 0)

    def unlock_mc(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x368
        self.locked = False

    def setup_function(self, function, labels, count, quality):
        self.put(function + 0xA0, "Q", self.context)
        self.put(function + 0x1A8, "Qf", count, quality)
        blocks = tuple(self.reserve(0xD0) for _ in labels)
        capacity = max(8, len(labels))
        owned, layout, fragments, fragment = (self.reserve(size) for size in (capacity * 8, capacity * 8, 8, 0x20))
        self.put(fragments, "Q", fragment)
        self.put(fragment, "Q", function + 0x400)
        self.put(fragment + 0x10, "I", len(labels))
        for vector, storage in ((0x3E0, owned), (0x410, layout)):
            self.put(function + vector, "Q2I", storage, len(labels), capacity)
            self.put(storage, f"{len(labels)}Q", *blocks)
        self.put(function + 0x400, "Q2I", fragments, 1, 1)
        for index, (block, label) in enumerate(zip(blocks, labels, strict=True)):
            self.put(block + 0x68, "2Q", function, label)
            self.put(block + 0xA0, "2I", index, index)
            for offset in (0x18, 0x28, 0x38):
                self.put(block + offset, "Q", block + offset + 16)
        put_profile_split_cache(self, function + 0x2A8, labels, blocks)
        return blocks

    def pointer_vector(self, address):
        start, count = self.get(address, "QI")
        return self.get(start, f"{count}Q")

    def add_edge(self, block, target, count, misses):
        self.call(ADD_EDGE, ((UC_X86_REG_RCX, block), (UC_X86_REG_RDX, target),
                             (UC_X86_REG_R8, count), (UC_X86_REG_R9, misses)), count=3000)

    def describe_graph(self, blocks, source_labels):
        labels = {self.get(block + 0x70, "Q")[0]: i for i, block in enumerate(blocks)}
        labels.update({label: ("source", i) for i, label in enumerate(source_labels) if label not in labels})
        block_ids = {block: i for i, block in enumerate(blocks)}
        graph = []
        for block in blocks:
            successor_ids = tuple(block_ids[b] for b in self.pointer_vector(block + 0x28))
            incoming = tuple(block_ids[b] for b in self.pointer_vector(block + 0x18))
            profile, length = self.get(block + 0x38, "QI")
            assert length == len(successor_ids)
            edges = tuple((target, *self.get(profile + 16 * i, "2Q")) for i, target in enumerate(successor_ids))
            rows = []
            for row in self.read_block_code(block):
                operands = tuple((kind, labels[self.get(value + 0x10, "Q")[0]] if kind == SYMBOL else value)
                                 for kind, value in row.operands)
                rows.append(row._replace(operands=operands))
            graph.append((self.get(block + 0x98, "Q")[0], tuple(rows), edges, incoming))
        return tuple(graph)


class CloneProfile(NamedTuple):
    arm_counts: tuple[int, int] = (18, UNKNOWN_COUNT)
    edge_misses: tuple[int, int] = (3, 2)
    continuation_count: int = 9
    continuation_edge: tuple[int, int] = (8, 2)


class InlineMultiblockProbe(NativeInlineBlocks, InlineCloneProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_native_blocks(image)

    def make_caller(self):
        tree = self.reserve(0xAC0)
        self.caller = put_address_tree(self, tree, ((0x1000, 0),), stride=0x560)[0x1000]
        self.put(self.context + 0xB0, "2Q", tree, 1)
        return self.caller

    def multiblock(self, *, mode, tail, host_quality, callee_quality, count, entry, entry_backedge=False,
                   secondary="", prefix=None, edge_counts=DEFAULT_EDGE_COUNTS, clone_profile=CloneProfile(), caller_count=100):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.new_labels = False, []
        self.context, self.mc_context, callee, pass_state, result, registry, expressions, asm_info = (
            self.reserve(size) for size in (0x480, 0x800, 0x500, 0x170, 16, 0x40, 0x600, 0x40)
        )
        caller = self.make_caller()
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        caller_labels = tuple(self.reserve(0x28) for _ in range(1 + int(mode != "end")))
        callee_labels = tuple(self.reserve(0x28) for _ in range(4))
        caller_blocks = self.setup_function(caller, caller_labels, caller_count, host_quality)
        callee_blocks = self.setup_function(callee, callee_labels, entry, callee_quality)
        caller_first, callee_first, true_block, false_block = caller_blocks[0], *callee_blocks[:3]
        for i, (block, block_count) in enumerate(zip(callee_blocks, (entry, *clone_profile.arm_counts, 1), strict=True)):
            self.put(block + 0x98, "Q", block_count)
            self.put(block + 0xAC, "I", i + 20)
        self.put(caller_first + 0x98, "Q", count)
        self.put(caller_first + 0xAC, "I", 7)

        def expression(label):
            pointer = self.reserve(0x20)
            self.put(pointer, "B7xQQ", 2, 0, label)
            return pointer

        branch = Row("JCC_1", 0x301, ((SYMBOL, expression(callee_labels[1])), (IMMEDIATE, 5)))
        self.write_block_code(callee_first, (CALLEE_NOP, branch), 0)
        true_code = EXIT_BODY
        if entry_backedge:
            true_code = (EXIT_BODY[0], Row("JMP_4", 0x308, ((SYMBOL, expression(callee_labels[0])),)))
        self.write_block_code(true_block, true_code, 0)
        self.write_block_code(false_block, (EXIT_BODY[-1],), 0)
        secondary_body = (CALLEE_NOP, Row("INT3", 0x309)) if secondary == "trap" else (CALLEE_NOP,)
        self.write_block_code(callee_blocks[3], secondary_body, 0)
        if secondary:
            put_profile_split_cache(self, callee + 0xE0, (callee_labels[3],), (self.reserve(0x28),))
        self.add_edge(callee_first, true_block, edge_counts[0], clone_profile.edge_misses[0])
        self.add_edge(callee_first, false_block, edge_counts[1], clone_profile.edge_misses[1])
        if entry_backedge:
            self.add_edge(true_block, callee_first, 16, 7)
        callee_before = self.describe_graph(callee_blocks, ())
        call = Row("JMP_4" if tail else "CALL64pcrel32", 0x200, ((SYMBOL, expression(callee_labels[0])),))
        if tail:
            call = call._replace(operands=(*call.operands, (MARKER, 0), (IMMEDIATE, (4 << 56) | 1)))
        suffix = CALLER_SUFFIX if mode == "split" else ()
        if prefix is None:
            prefix = (CALLER_NOP,)
        code = self.write_block_code(caller_first, (*prefix, call, *suffix), 3)
        if mode != "end":
            self.put(caller_blocks[1] + 0x98, "Q", clone_profile.continuation_count)
            self.write_block_code(caller_blocks[1], (CALLER_EXIT,), 0)
            self.add_edge(caller_first, caller_blocks[1], *clone_profile.continuation_edge)
        self.prepare_seen_callees(pass_state)
        self.put(registry + 0x18, "Q", registry + 0x28)
        self.put(self.stack_pointer + 0x28, "2Q", callee, registry)
        returned = self.call(CLONE, ((UC_X86_REG_RCX, pass_state), (UC_X86_REG_RDX, result),
                                     (UC_X86_REG_R8, caller_first), (UC_X86_REG_R9, code + 32 * len(prefix))), count=360_000)
        assert returned == result and not self.locked
        assert self.describe_graph(callee_blocks, ()) == callee_before
        owned = self.pointer_vector(caller + 0x3E0)
        assert owned[:len(caller_blocks)] == caller_blocks and self.pointer_vector(caller + 0x410) == owned
        assert tuple(self.get(block + 0x70, "Q")[0] for block in owned[len(caller_blocks):]) == tuple(self.new_labels)
        assert tuple(self.get(block + 0xA0, "2I") for block in owned) == tuple((i, i) for i in range(len(owned)))
        resumed, cursor = self.get(result, "2Q")
        start, end = self.get(resumed, "2Q")
        assert start <= cursor <= end
        registered = tuple(owned.index(block) for block in self.pointer_vector(registry + 0x18))
        return (self.describe_graph(owned, callee_labels), (owned.index(resumed), (cursor - start) // 32), registered,
                tuple(self.get(block + 0xAC, "I")[0] for block in owned))


CALLER_NOP = Row("NOOP", 0x100)
CALLEE_NOP = Row("NOOP", 0x300)
CALLER_EXIT = Row("RET64", 0x203)
CALLER_SUFFIX = (Row("NOOP", 0x201), Row("CFI_INSTRUCTION", 0x202, ((IMMEDIATE, 0),)), CALLER_EXIT)
EXIT_BODY = (Row("MOV64rr", 0x302, ((REGISTER, 0x36), (REGISTER, 0x33))), Row("RET64", 0x303))


def expected_graph(mode, tail, host_quality, callee_quality, count, entry, edge_counts=DEFAULT_EDGE_COUNTS,
                   clone_profile=CloneProfile()):
    factor = count / entry if entry != UNKNOWN_COUNT and entry else 0.0
    fully_profiled = callee_quality == 1.0 and entry != UNKNOWN_COUNT

    def scale(value, *, edge=False):
        if value == UNKNOWN_COUNT:
            return value if edge else 0
        return int(value * factor) if host_quality == 1.0 else value

    arms = {"end": (1, 2), "reuse": (2, 3), "split": (3, 4)}[mode]
    continuation = {"end": None, "reuse": 1, "split": 2}[mode]
    first_edges = tuple(zip(arms, edge_counts, clone_profile.edge_misses, strict=True)) if fully_profiled and host_quality == 1.0 else (
        (arms[0], 0, 0), (arms[1], 0, 0),
    )
    if host_quality == 1.0:
        first_edges = tuple((target, scale(hits, edge=True), scale(misses, edge=True)) for target, hits, misses in first_edges)
    branch = Row("JCC_1", 0x301, ((SYMBOL, arms[0]), (IMMEDIATE, 5)))
    graph = [(count, (CALLER_NOP, CALLEE_NOP, branch), first_edges, ())]
    cfi = [7]
    if mode == "reuse":
        graph.append((clone_profile.continuation_count, (CALLER_EXIT,), (), arms))
        cfi.append(0)
    elif mode == "split":
        graph.extend(((clone_profile.continuation_count, (CALLER_EXIT,), (), (continuation,)),
                      (count, CALLER_SUFFIX, ((1, *clone_profile.continuation_edge),), arms)))
        cfi.extend((0, 7))
    for i, (original_count, rows) in enumerate(zip(clone_profile.arm_counts, (EXIT_BODY, EXIT_BODY[-1:]), strict=True)):
        copied_count = (0 if original_count == UNKNOWN_COUNT else original_count) if fully_profiled else count
        hits = scale(copied_count)
        edges = () if continuation is None or tail else ((continuation, hits, 0),)
        graph.append((hits, rows if tail else rows[:-1], edges, (0,)))
        cfi.append(7)
    cursor = (0, 3) if continuation is None else (continuation, 0)
    registered = (0, continuation, *arms) if mode == "split" else (0, *arms)
    return tuple(graph), cursor, registered, tuple(cfi)


def compare(image):
    probe = InlineMultiblockProbe(image)
    totals, witnesses = Counter(), []
    for mode, tail, host_quality, callee_quality, count, entry in product(
        ("end", "reuse", "split"), (False, True), (0.5, 1.0), (0.5, 1.0), (10, 20, 60), (0, 40, UNKNOWN_COUNT),
    ):
        if tail and mode != "end":
            continue
        actual = probe.multiblock(mode=mode, tail=tail, host_quality=host_quality, callee_quality=callee_quality,
                                  count=count, entry=entry)
        expected = expected_graph(mode, tail, host_quality, callee_quality, count, entry)
        assert actual == expected, (mode, tail, host_quality, callee_quality, count, entry, actual, expected)
        graph, cursor, registered, _ = actual
        totals.update(cases=1, rebuilt_edges=sum(len(block[2]) for block in graph), new_blocks=len(probe.new_labels),
                      reused_continuations=int(mode == "reuse"), split_continuations=int(mode == "split"), remapped_branches=1)
        if host_quality == callee_quality == 1.0 and count == 20 and entry == 40:
            witnesses.append(dict(mode=mode, tail_call=tail, cursor=cursor, registered=registered,
                                  counts=[row[0] for row in graph], edges=[row[2] for row in graph]))
    return dict(comparisons=dict(totals), graph_witnesses=witnesses)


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
