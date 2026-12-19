"""Run Intel's direct compare-exchange loop rewrite on the selected native plan."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_loop_analysis import LoopAnalysisProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_peek_cmpxchg_branch import PeekCmpxchgBranchProbe
from .audit_intel_peek_cmpxchg_candidates import EXPR, compare_exchange, inst
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_split_pipeline import ITERATOR_VTABLE, RANGES as PIPELINE_RANGES
from .audit_intel_vectorizer_lowering_branches import METHODS as REPAIR_METHODS
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, RETURN, VTABLE, map_ranges


ENTRY, WORKER, ASSERTION = 0x34E350, 0x34E550, 0x34EB12
CALL_STACK = 0x6D0C008
RANGES = {
    "dispatch_direct_and_register_compare_rewrites": (ENTRY, WORKER),
    "build_peek_and_locked_retry_blocks": (WORKER, 0x34EB17),
    "repair_branches_for_the_changed_function": (0x2A71B0, 0x2A75AA),
    "x86_descriptor_terminator": PIPELINE_RANGES["x86_descriptor_terminator"],
}
CODE_PAGES = (0x37000, 0x98000, 0x11B000, 0x136000, 0x138000, 0x2B8000, 0x2B9000, 0x2C2000, 0x2C3000,
              0x2C4000, 0x2C5000, 0x2C6000, 0x39A000, 0x39B000, 0x3AB000, 0x3AD000, 0x3AE000, 0x3B5000, 0x3B8000)
DATA_PAGE, OPTIONS_PAGE = 0x1EC6000, 0x2204000
METHOD_SLOTS = (0x68, 0xF0, 0x390, 0x700, 0x8A0, 0x900, 0x920)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x34E388, "call", "0x34e550"), (0x34E58B, "call", "0x2c5dd0"), (0x34E598, "call", "0x2c5dd0"),
        (0x34E650, "mov", "rax, qword ptr [rax + 0x8a0]"), (0x34E729, "cmp", "byte ptr [r9 + 0x10], r15b"),
        (0x34E72D, "je", "0x34eb12"), (0x34E820, "call", "qword ptr [rdi + 0x900]"),
        (0x34EA95, "call", "0x2c4800"), (0x34EAAA, "call", "0x2a71b0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    pages = {hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in CODE_PAGES}
    return dict(ranges=ranges, code_sha256=pages,
                fixtures=["native loop and profile analysis with decoded spin-loop instructions",
                          "Windows target, temporary symbol creation, runtime allocation and copying"])


class PeekCmpxchgRewriteProbe(NativeInlineBlocks, PeekCmpxchgBranchProbe):
    fill = LoopAnalysisProbe.fill

    def __init__(self, image):
        super().__init__(image)
        pages = tuple((address, address + 0x1000) for address in CODE_PAGES)
        map_ranges(self.machine, image, (*pages, *RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((DATA_PAGE, DATA_PAGE + 0x1000),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(OPTIONS_PAGE, 0x1000, UC_PROT_READ)
        self.install_native_blocks(image)
        base = image.OPTIONAL_HEADER.ImageBase
        slots = (*tuple(VTABLE + offset for offset in METHOD_SLOTS), ANALYSIS_VTABLE + 0x30,
                 ANALYSIS_VTABLE + 0x48, *REPAIR_METHODS)
        for slot in slots:
            entry, = struct.unpack("<Q", read_rva(image, slot, 8))
            self.put(slot, "Q", entry - base)
        iterators = struct.unpack("<6Q", read_rva(image, ITERATOR_VTABLE, 48))
        self.put(ITERATOR_VTABLE, "6Q", *(entry - base for entry in iterators))
        self.machine.hook_add(UC_HOOK_CODE, self.stop_at_assertion, begin=ASSERTION, end=ASSERTION)

    def stop_at_assertion(self, uc, address, size, data):
        uc.emu_stop()

    def prepare_writer_state(self):
        function = self.function
        self.context, = self.get(function + 0xA0, "Q")
        self.mc_context = self.reserve(0x800)
        self.new_labels, self.locked = [], False
        asm_info, symbols, target = (self.reserve(size) for size in (0x40, 0x2000, 0x40))
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", symbols, symbols + 0x2000)
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x380, "Q", target)
        self.put(target + 0x20, "I", 0x26)
        owned, layout, fragments, fragment = (self.reserve(size) for size in (0x100, 0x100, 8, 0x20))
        for slot, storage in ((0x3E0, owned), (0x410, layout)):
            self.put(storage, "3Q", *self.blocks)
            self.put(function + slot, "Q2I", storage, len(self.blocks), 0x20)
        self.put(function + 0x400, "Q2I", fragments, 1, 1)
        self.put(fragments, "Q", fragment)
        self.put(fragment, "Q", function + 0x400)
        self.put(fragment + 0x10, "I", len(self.blocks))
        for i, block in enumerate(self.blocks):
            self.put(block + 0xA0, "2I", i, i)
        labels = tuple(self.get(block + 0x70, "Q")[0] for block in self.blocks)
        put_profile_split_cache(self, function + 0x2A8, labels, self.blocks)

    def pointers(self, owner, offset):
        start, size, capacity = self.get(owner + offset, "Q2I")
        assert size <= capacity
        return self.get(start, f"{size}Q") if size else ()

    def describe(self):
        blocks = self.pointers(self.function, 0x3E0)
        assert self.pointers(self.function, 0x410) == blocks
        labels = {self.get(block + 0x70, "Q")[0]: i for i, block in enumerate(blocks)}
        ids = {block: i for i, block in enumerate(blocks)}
        graph = []
        for block in blocks:
            begin, end, limit = self.get(block, "3Q")
            assert begin <= end <= limit
            rows = []
            for address in range(begin, end, 32):
                opcode, flags, location, operands = self.instruction(address)
                decoded = tuple((kind, labels[self.get(value + 0x10, "Q")[0]] if kind == SYMBOL else value)
                                for kind, value in operands)
                rows.append((opcode, flags, location, decoded))
            successors = tuple(ids[link] for link in self.pointers(block, 0x28))
            predecessors = tuple(ids[link] for link in self.pointers(block, 0x18))
            data, size, capacity = self.get(block + 0x38, "Q2I")
            assert size == len(successors) <= capacity
            profiles = tuple(self.get(data + 16 * i, "2Q") for i in range(size))
            graph.append(dict(count=self.get(block + 0x98, "Q")[0], code=rows,
                              predecessors=predecessors, edges=tuple(zip(successors, profiles, strict=True))))
        return graph

    def invoke_rewrite(self):
        self.prepare_writer_state()
        self.put(CALL_STACK, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, CALL_STACK)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(ENTRY, RETURN, count=500_000)
        return self.machine.reg_read(UC_X86_REG_RIP)

    def rewrite(self, body, inside_second, known):
        plan = self.select(body, inside_second)
        assert plan and plan["site"] == (2 if known else 1)
        stop = self.invoke_rewrite()
        assert stop == (RETURN if known else ASSERTION) and not self.locked
        if not known:
            assert self.pointers(self.blocks[0], 0x28) == (self.blocks[1],)
            return None
        assert self.machine.reg_read(UC_X86_REG_RAX) & 0xFF == 1 and len(self.new_labels) == 2
        return self.describe()


def check_graph(graph, width, inside_second, zero, lock, exchange, extra=()):
    expected_profiles = ((10, 3), (11, 4))
    rotated = expected_profiles[::-1] if inside_second else expected_profiles
    retry_successors = (2, 3) if inside_second else (3, 2)
    assert [row["count"] for row in graph] == [100, 107, 114, UNKNOWN_COUNT, UNKNOWN_COUNT]
    assert [row["predecessors"] for row in graph] == [(), (1,), (1, 4), (0, 3, 4), (3,)]
    assert [row["edges"] for row in graph] == [((3, (0, 3)),), tuple(zip((1, 2), rotated)), (),
                                               tuple(zip((3, 4), rotated)), tuple(zip(retry_successors, expected_profiles))]
    target = ((SYMBOL, 1), (IMMEDIATE, 5))
    assert graph[0]["code"] == [("JMP_1", 0, 0, ((SYMBOL, 3),))]
    assert graph[1]["code"] == [zero, lock, exchange, *extra, ("JCC_1", 0, 0x1020, target)]
    assert graph[2]["code"] == []
    compare_name = "CMP32mi" if width == 32 else "CMP64mi32"
    compare = (compare_name, 0, 0, (*exchange.operands[:5], (IMMEDIATE, 0)))
    assert graph[3]["code"] == [zero, compare, ("JCC_1", 0, 0, ((SYMBOL, 3), (IMMEDIATE, 5)))]
    first, second = retry_successors
    condition = 4 if inside_second else 5
    assert graph[4]["code"] == [lock, exchange, *extra, ("JCC_1", 0, 0x1020, ((SYMBOL, first), (IMMEDIATE, condition))),
                                ("JMP_1", 0, 0, ((SYMBOL, second),))]


def compare(image):
    probe = PeekCmpxchgRewriteProbe(image)
    ids = probe.register_ids
    zero = inst("XOR32rr", ((REGISTER, ids["EAX"]),) * 3)
    lock = inst("LOCK_PREFIX")
    witnesses = []
    for width, inside_second, known in product((32, 64), (False, True), (False, True)):
        source = ids["EDX" if width == 32 else "RDX"]
        exchange = compare_exchange(width, ids["RCX"], 0, 1, (IMMEDIATE, 8), 0, source)
        branch = inst("JCC_1", ((SYMBOL, EXPR), (IMMEDIATE, 4 if inside_second else 5)))
        body = (zero, lock, exchange, branch) if known else (lock, exchange, branch)
        graph = probe.rewrite(body, inside_second, known)
        if known:
            check_graph(graph, width, inside_second, zero, lock, exchange)
        witnesses.append(dict(width=width, inside_is_second=inside_second, initialized_accumulator=known, graph=graph))
    return dict(cases=len(witnesses), cfg_rewrites=sum(row["graph"] is not None for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
