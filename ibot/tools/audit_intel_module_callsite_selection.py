"""Compare module-wide indirect-call ranking, native markers and the worker that reads them."""

import argparse
from collections import Counter
from dataclasses import astuple
import hashlib
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UcError
from unicorn import x86_const as reg

from ibot.reference.callsite_selection import CallSite, CallSiteProfile, plan_profiled_calls
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import CallProfileEntry, call_promotion_candidates
from .audit_intel_decoded_call_promotion import select_targets
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG, HASH_NAME, NAME, ORIGINAL_CALLS, SHIMS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_selection import PERCENTAGE
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, DESCRIPTORS, VTABLE


ARENA, ARENA_SIZE = 0x50000000, 0x800000
STACK, FRAME, CALL_SP = 0x51018000, 0x51018100, 0x51008008
RETURN = 0x51000000
DO_ICP, DO_TAG = 0x1EE1E8C, 0x73
PASS_VTABLE = 0x1EC7CC8
CALL_REGISTER, DIRECT_CALL = 0x455, 0x454
HIGH = 1 << 63
GPRS = (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8, reg.UC_X86_REG_R9)


class NativeSiteScan:
    annotation_names = ((NAME, b"CallProfile", CALL_PROFILE_TAG), (DO_ICP, b"DoICP", DO_TAG))

    def __init__(self, image):
        self.base = base = image.OPTIONAL_HEADER.ImageBase
        self.vm = vm = Uc(UC_ARCH_X86, UC_MODE_64)
        vm.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
        for section in image.sections:
            data = section.get_data()
            if data:
                vm.mem_write(base + section.VirtualAddress, data)
        vm.mem_map(ARENA, ARENA_SIZE)
        vm.mem_map(RETURN, 0x20000)
        vm.reg_write(reg.UC_X86_REG_GS_BASE, RETURN + 0x1000)
        self.put(RETURN + 0x1010, "Q", RETURN)
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = {i.name: i.address for dll in image.DIRECTORY_ENTRY_IMPORT for i in dll.imports}
        for offset, name in enumerate((b"HeapAlloc", b"HeapFree", b"HeapReAlloc")):
            stub = RETURN + 0x100 + 16 * offset
            self.put(imports[name], "Q", stub)
            vm.mem_write(stub, b"\xc3")
            vm.hook_add(UC_HOOK_CODE, self.windows_heap, begin=stub, end=stub)
        assert image.get_string_at_rva(DO_ICP) == b"DoICP"
        assert self.get(base + PASS_VTABLE + 0x20, "Q") == (base + 0x359B60,)
        # Keep the original CRT string/copy instructions, x86 builder, sets, sort,
        # allocation containers and annotation reader/writer. Supply OS heap/lock services.
        for entry in (*SHIMS["allocate"], *SHIMS["release"], *SHIMS["lock"], *SHIMS["unlock"], 0x281FF0):
            vm.mem_write(base + entry, b"\xc3")
            vm.hook_add(UC_HOOK_CODE, self.service, begin=base + entry, end=base + entry)
        for entry in (0x359F2D, 0x359FE8, 0x35A040):
            vm.hook_add(UC_HOOK_CODE, self.observe, begin=base + entry, end=base + entry)

    def put(self, address, fmt, *values):
        self.vm.mem_write(address, struct.pack("<" + fmt, *values))

    def get(self, address, fmt):
        layout = struct.Struct("<" + fmt)
        return layout.unpack(self.vm.mem_read(address, layout.size))

    def reserve(self, size):
        address = self.cursor
        self.cursor = (address + max(size, 1) + 15) & -16
        assert self.cursor <= ARENA + ARENA_SIZE
        self.vm.mem_write(address, bytes(self.cursor - address))
        return address

    def service(self, vm, address, size, data):
        entry = address - self.base
        arg = vm.reg_read(GPRS[0])
        if entry in SHIMS["allocate"]:
            vm.reg_write(reg.UC_X86_REG_RAX, self.reserve(arg))
        elif entry == 0x281FF0:
            assert (vm.reg_read(GPRS[1]), vm.reg_read(GPRS[2])) == (16, 8)
            vm.reg_write(reg.UC_X86_REG_RAX, self.reserve(16))
        elif entry in SHIMS["lock"]:
            assert arg == self.builder + 0x198 and not self.locked
            self.locked = True
        elif entry in SHIMS["unlock"]:
            assert arg == self.builder + 0x198 and self.locked
            self.locked = False

    def windows_heap(self, vm, address, size, data):
        arg = vm.reg_read(GPRS[2])
        if address == RETURN + 0x110:
            self.heap_sizes.pop(arg)
            result = 1
        else:
            length = arg if address == RETURN + 0x100 else vm.reg_read(GPRS[3])
            result = self.reserve(length)
            if address == RETURN + 0x120:
                kept = min(length, self.heap_sizes.pop(arg))
                if kept:
                    vm.mem_write(result, bytes(vm.mem_read(arg, kept)))
            self.heap_sizes[result] = length
        vm.reg_write(reg.UC_X86_REG_RAX, result)

    def run(self, start, end, *, limit=2_000_000):
        try:
            self.vm.emu_start(self.base + start, end, count=limit)
        except UcError as exc:
            ip = self.vm.reg_read(reg.UC_X86_REG_RIP)
            raise RuntimeError(f"native scan stopped at {ip:#x} (RVA {ip-self.base:#x})") from exc
        assert self.vm.reg_read(reg.UC_X86_REG_RIP) == end, hex(self.vm.reg_read(reg.UC_X86_REG_RIP))
        assert not self.locked

    def call(self, entry, *args):
        self.put(CALL_SP, "Q", RETURN)
        self.vm.reg_write(reg.UC_X86_REG_RSP, CALL_SP)
        for register, value in zip(GPRS, args):
            self.vm.reg_write(register, value)
        self.run(entry, RETURN)
        return self.vm.reg_read(reg.UC_X86_REG_RAX)

    def dictionary(self):
        buckets = 8
        while len(self.annotation_names) * 4 > buckets * 3:
            buckets *= 2
        hashes = 8 * (buckets + 1)
        table, key = self.reserve(hashes + 4 * buckets), self.reserve(16)
        for rva, name, tag in self.annotation_names:
            entry = self.reserve(17 + len(name))
            self.put(entry, f"QI4x{len(name)}s", len(name), tag, name)
            self.put(key, "2Q", self.base + rva, len(name))
            h = self.call(HASH_NAME, key) & 0xFFFFFFFF
            slot, step = h & (buckets - 1), 1
            while self.get(table + 8 * slot, "Q")[0]:
                slot = (slot + step) & (buckets - 1)
                step += 1
            self.put(table + 8 * slot, "Q", entry)
            self.put(table + hashes + 4 * slot, "I", h)
        self.put(self.builder + 0x70, "Q4I", table, buckets, len(self.annotation_names), 0, 16)

    def program(self, groups, disabled=()):
        self.cursor, self.locked, self.heap_sizes = ARENA, False, {}
        self.ordered, self.site_candidates, self.budget = (), {}, None
        self.vm.mem_write(STACK - 0x400, bytes(0xc00))
        self.context, self.state, self.builder = (self.reserve(n) for n in (0x500, 0xe0, 0x200))
        self.put(self.state, "Q", self.base + PASS_VTABLE)
        self.put(self.context + 0x3E8, "Q", self.builder)
        info, analysis = self.reserve(0x20), self.reserve(0x20)
        self.put(self.builder, "Q", self.base + VTABLE)
        self.put(self.builder + 0x50, "2Q", analysis, info)
        self.put(analysis, "2Q", self.base + ANALYSIS_VTABLE, info)
        self.put(info, "Q", self.base + DESCRIPTORS)
        sentinel, buckets = self.reserve(0x60), self.reserve(16)
        self.put(self.builder + 0x10, "Q", sentinel)
        self.put(self.builder + 0x20, "Q", buckets)
        self.put(buckets, "2Q", sentinel, sentinel)
        self.dictionary()
        tree = self.reserve((1 + len(groups)) * 0x550)
        owners = put_address_tree(self, tree, ((i, 0) for i in range(len(groups))), stride=0x550)
        self.owners = tuple(owners.values())
        self.put(self.context + 0xB0, "2Q", tree, len(groups))
        self.profiles, self.every, self.blocks = {}, [], {}
        for index, specs in enumerate(groups):
            owner = self.owners[index]
            symbol, jump_tree = self.reserve(16), self.reserve(0x40)
            self.put(owner + 0x30, "QI", symbol, 1)
            self.put(symbol, "Q", owner)
            self.put(owner + 0xA0, "Q", self.context)
            self.put(owner + 0xF8, "B", index not in disabled)
            self.put(owner + 0x1A8, "Q", 100)
            self.put(owner + 0x3A8, "Q", jump_tree)
            put_address_tree(self, jump_tree, ())
            vector = self.reserve(len(specs) * 8)
            self.put(owner + 0x3E0, "QI", vector, len(specs))
            for ordinal, (opcode, count, entries) in enumerate(specs):
                block, inst = self.reserve(0xd0), self.reserve(0x20)
                self.put(vector + 8 * ordinal, "Q", block)
                self.put(block, "3Q", inst, inst + 0x20, inst + 0x20)
                self.put(block + 0x68, "Q", owner)
                self.put(block + 0x98, "Q", count)
                operands = self.reserve(0x90)
                symbol_ref = self.reserve(0x40)
                self.put(symbol_ref, "B7xQQ", 2, 0, symbol)
                words = [(SYMBOL, symbol_ref)] if opcode == DIRECT_CALL else [(REGISTER, 0x33)]
                if entries is not None:
                    annotation, rows = self.reserve(0x20), self.reserve(32 * len(entries))
                    self.put(annotation + 8, "QI", rows, len(entries))
                    for i, row in enumerate(entries):
                        self.put(rows + 32 * i, "4Q", *astuple(row))
                    words.extend(((MARKER, 0), (IMMEDIATE, CALL_PROFILE_TAG << 56 | annotation)))
                self.put(inst, "IIQQII", opcode, 0, ordinal + 1, operands, len(words), 8)
                for i, word in enumerate(words):
                    self.put(operands + 16 * i, "B7xQ", *word)
                site = CallSite(owner, inst)
                self.every.append(site)
                self.blocks[site] = block
                if index not in disabled and opcode == CALL_REGISTER and entries is not None:
                    self.profiles[site] = CallSiteProfile(count, entries)

    def observe(self, vm, address, size, data):
        rva = address - self.base
        if rva == 0x359F2D:
            site = CallSite(vm.reg_read(reg.UC_X86_REG_R13), vm.reg_read(reg.UC_X86_REG_RBX))
            start, end = self.get(FRAME + 0x480, "2Q")
            rows = (self.get(ptr + 0x10, "4Q") for ptr in range(start, end, 0x48))
            self.site_candidates[site] = tuple(CallProfileEntry(sym, addr, count, misses)
                                               for sym, addr, misses, count in rows)
        elif rva == 0x359FE8:
            start, end = self.get(FRAME + 0x10, "2Q")
            self.ordered = tuple((CallSite(*self.get(p, "2Q")), self.get(p + 16, "Q")[0])
                                 for p in range(start, end, 24))
        else:
            value = vm.reg_read(reg.UC_X86_REG_R14)
            self.budget = value - (1 << 64) if value >= HIGH else value

    def scan(self, percentage, original_calls):
        self.put(self.base + PERCENTAGE, "I", percentage)
        self.put(self.base + ORIGINAL_CALLS, "B", original_calls)
        self.put(STACK + 0x68, "Q", self.context)
        self.put(STACK + 0x78, "Q", self.state)
        self.put(FRAME - 0x78, "BB", 1, 1)  # Registered call and jump-table modes.
        self.put(FRAME + 0x190, "Q", 0)
        for register, value in ((reg.UC_X86_REG_R15, self.context), (reg.UC_X86_REG_RSI, 0),
                                (reg.UC_X86_REG_RBP, FRAME), (reg.UC_X86_REG_RSP, STACK)):
            self.vm.reg_write(register, value)
        # Through native work-set initialization, traversal, sort, and marking.
        self.run(0x359CCF, self.base + (0x35A0C7 if percentage else 0x35A1AC), limit=20_000_000)
        ptr, used, _, capacity = self.get(FRAME + 0x190, "QIII")
        buckets = self.get(ptr, f"{capacity}Q") if capacity else ()
        owners = frozenset(word for word in buckets if word not in (UNKNOWN_COUNT - 4095, UNKNOWN_COUNT - 8191))
        assert len(owners) == used
        marked = set()
        for site in self.every:
            ptr, n = self.get(site.instruction + 0x10, "QI")
            for i in range(n):
                kind, value = self.get(ptr + 16 * i, "B7xQ")
                if kind == IMMEDIATE and value >> 56 == DO_TAG:
                    assert self.get((value & ((1 << 56) - 1)) + 8, "B") == (1,)
                    marked.add(site)
        return owners, frozenset(marked)

    def worker_gate(self, site):
        # Read the same MCInst and the actual annotation dictionary just written by the prepass.
        for register, value in ((reg.UC_X86_REG_RBP, FRAME), (reg.UC_X86_REG_RSP, STACK),
                                (reg.UC_X86_REG_R15, 0), (reg.UC_X86_REG_RBX, self.context),
                                (reg.UC_X86_REG_R14, site.instruction)):
            self.vm.reg_write(register, value)
        rejected = self.base + 0x35463F
        hook = self.vm.hook_add(UC_HOOK_CODE, lambda vm, *_: vm.emu_stop(), begin=rejected, end=rejected)
        try:
            self.vm.emu_start(self.base + 0x3534A7, self.base + 0x3534E7, count=10_000)
            ip = self.vm.reg_read(reg.UC_X86_REG_RIP) - self.base
            assert ip in (0x3534E7, 0x35463F) and not self.locked
            return ip == 0x3534E7
        finally:
            self.vm.hook_del(hook)

    def collect_for_worker(self, site):
        vector = self.reserve(0x20)
        assert self.call(0x352D50, self.state, vector, self.blocks[site], site.instruction) == vector
        begin, end = self.get(vector, "2Q")
        rows = (self.get(p + 0x10, "4Q") for p in range(begin, end, 0x48))
        result = tuple(CallProfileEntry(sym, addr, count, misses) for sym, addr, misses, count in rows)
        self.call(0x35F160, vector)
        return result


def indirect(*weights, block=100):
    return CALL_REGISTER, block, tuple(CallProfileEntry(0x7000 + i * 0x100, 0, weight, i)
                                       for i, weight in enumerate(weights))


def cases():
    for pct in (0, 1, 50, 60, 99, 100):
        yield "empty", (), (), pct, False
        yield "cold_displaces_hot", ((indirect(990, block=99),), (indirect(10),)), (), pct, False
        yield "cutoff_tie", ((indirect(50), indirect(20)), (indirect(10), indirect(20))), (), pct, False
        yield "zero_weights", ((indirect(0), indirect()), (), (indirect(0),)), (), pct, False
        numeric = (CALL_REGISTER, 200, (CallProfileEntry(0, 0x401234, 990, 6),))
        hot = indirect(7, 3)
        control = (DIRECT_CALL, 300, hot[2])
        for original in (False, True):
            yield "numeric_competitor", ((numeric, control), (hot, (CALL_REGISTER, 1000, None)),
                                         (indirect(5000),)), (2,), pct, original
    for count in (1, 2, 31, 32, 33, 64, 97, 257):
        generator = random.Random(550 + count)
        groups = [[], [], [], [], []]
        for i in range(count):
            groups[i % 5].append(indirect(generator.choice((1, 2, 10, 50, 127)), generator.randrange(12),
                                          block=(99, 100, 200)[i % 3]))
        for pct in (1, 60, 99, 100):
            yield f"partition_{count}", groups, (), pct, False
    midpoint = (1 << 62) + (1 << 38)
    for name, weights in (
        ("binary32_integral", (1 << 24, 1)), ("binary32_midpoint_down", (midpoint - 1,)),
        ("binary32_midpoint", (midpoint,)), ("binary32_midpoint_up", (midpoint + 1,)),
        ("above_signed_range", (HIGH + 4096,)), ("signed_conversion_boundary", (HIGH - 1, 0)),
        ("wrapped_total", (UNKNOWN_COUNT - 6, 15, 3)), ("initial_previous_weight", (UNKNOWN_COUNT, 5, 2)),
        ("initial_tie_with_signed_overflow", (UNKNOWN_COUNT,)),
        ("zero_after_wrapped_total", (HIGH, HIGH, 0)),
    ):
        for pct in (1, 50, 99, 100, 101, 0xFFFFFFFF):
            yield name, (tuple(indirect(w) for w in weights),), (), pct, False
    for pct in (1, 50, 99, 100):
        yield "wrapped_site", ((indirect(UNKNOWN_COUNT - 1, 4),), (indirect(100),)), (), pct, False


def compare(image):
    vm, prefix = NativeSiteScan(image), TargetSelectorProbe(image)
    stats, witnesses, digest = Counter(), {}, hashlib.sha256()
    for name, groups, disabled, pct, original in cases():
        vm.program(groups, disabled)
        owners, marked = vm.scan(pct, original)
        selected, plans = plan_profiled_calls(vm.owners, vm.profiles, percentage=pct, original_calls=original)
        assert (selected.ranked, selected.budget, selected.functions, selected.marked) == (
            vm.ordered, vm.budget, owners, marked), (name, pct, selected, vm.ordered, vm.budget)
        assert set(vm.site_candidates) == (set(vm.profiles) if pct else set())
        stats.update(modules=1, supplied_instructions=len(vm.every), ranked_sites=len(vm.ordered),
                     written_markers=len(marked), queued_functions=len(owners), bypasses=int(pct == 0))
        decisions = []
        for site in vm.every:
            passed = vm.worker_gate(site)
            assert passed == (not pct or site in marked)
            if site not in vm.profiles:
                continue
            profile = vm.profiles[site]
            entries = vm.collect_for_worker(site)
            assert entries == call_promotion_candidates(profile.entries, original_calls=original)
            if pct:
                assert entries == vm.site_candidates[site]
            admitted, reason = select_targets(prefix, entries, profile.block_count)
            if site.function not in owners or not passed:
                admitted, reason = (), "global_cutoff"
            assert plans[site] == admitted, (name, pct, site)
            stats.update(profiled_call_decisions=1, admitted_targets=len(admitted),
                         selected_sites_with_cold_blocks=int(site in marked and reason == "cold_block"))
            decisions.append((vm.every.index(site), reason, tuple(entry.symbol or entry.address for entry in admitted)))
        rank = [(vm.every.index(site), weight) for site, weight in vm.ordered]
        marked_ids = sorted(vm.every.index(site) for site in marked)
        digest.update(repr((name, pct, original, vm.budget, rank, marked_ids, decisions)).encode("ascii"))
        save = ((name in ("cold_displaces_hot", "cutoff_tie", "numeric_competitor") and pct in (0, 60, 99))
                or (name in ("binary32_midpoint_down", "binary32_midpoint_up", "signed_conversion_boundary",
                             "initial_previous_weight", "wrapped_site") and pct == 100))
        if save:
            witnesses[f"{name}_{pct}_{int(original)}"] = dict(
                budget=vm.budget, rank=rank, marked=marked_ids, queued=[vm.owners.index(f) for f in sorted(owners)],
                worker_decisions=decisions)
    return dict(totals=dict(stats), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {sha}")
    image = pefile.PE(data=data, fast_load=True)
    report = dict(sha256=sha, prepass_entry="0x359ccf", marker_writer="0x3050d0", worker_gate="0x3534a7",
                  inputs=["constructed module trees, basic blocks and CallProfile MC annotations",
                          "original x86 and optimizer vtables, name hashing, work set, sort and annotation storage",
                          "heap and synchronization services supplied by the fixture",
                          "per-call collector rereads the same instructions; frequency loop replayed separately"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
