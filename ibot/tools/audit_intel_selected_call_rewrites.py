"""Follow the same marked instructions through Intel's x86 builder, rewrite and CFG insertion."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.callsite_selection import CallSite, plan_profiled_calls
from ibot.reference.control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_call_promotion import annotation_value, rewrite_profiled_call, set_annotation
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.promotion import CallProfileEntry, call_promotion_candidates
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_decoded_call_promotion import select_targets
from .audit_intel_guard_address_annotation import NAME, NAME_PTR
from .audit_intel_icp_builders import OPCODE_TEXT, OPCODE_INDEX, RELATIVIZER
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_call_cfg import ADD_SUCCESSOR, FIX_CFG
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, TEMP_LABEL
from .audit_intel_icp_source_rewrite import REWRITE
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_module_callsite_selection import CALL_REGISTER, CALL_SP, DO_TAG, GPRS, RETURN, NativeSiteScan
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_x86_shortening import OPCODE_COUNT

TARGET_BASE = RETURN + 0x3000
TARGETS = (TARGET_BASE, TARGET_BASE + 0x80, TARGET_BASE + 0x100)
ADDRESS_TAG = 0x74
FORMS = {"rax": ("CALL64r", ((REGISTER, 0x33),)),
         "r10": ("CALL64r", ((REGISTER, 0x79),)),
         "memory": ("CALL64m", ((REGISTER, 0x7a), (IMMEDIATE, 4), (REGISTER, 0x35),
                                  (IMMEDIATE, UNKNOWN_COUNT - 95), (REGISTER, 0))),
         "both_scratch": ("CALL64m", ((REGISTER, 0x79), (IMMEDIATE, 2), (REGISTER, 0x7a),
                                        (IMMEDIATE, 0), (REGISTER, 0)))}


class NativePromotionModule(NativeSiteScan):
    annotation_names = (*NativeSiteScan.annotation_names, (NAME_PTR, NAME, ADDRESS_TAG))
    mc_context_size = 0x600

    def __init__(self, image):
        super().__init__(image)
        indexes = struct.unpack(f"<{OPCODE_COUNT}I", image.get_data(OPCODE_INDEX, OPCODE_COUNT * 4))
        self.names = tuple(image.get_string_at_rva(OPCODE_TEXT + i).decode("ascii") for i in indexes)
        self.opcodes = {name: i for i, name in enumerate(self.names)}
        # Use the DLL's scalar CRT memmove for the CPU-dispatched copy service.
        self.vm.mem_write(self.base + 0x203AD0, b"\xe9" + struct.pack("<i", 0x172C760 - (0x203AD0 + 5)))
        for entry in (TEMP_LABEL, 0x170A900, 0x1708BA0, 0x170B620):
            self.vm.mem_write(self.base + entry, b"\xc3")
            self.vm.hook_add(UC_HOOK_CODE, self.mc_service, begin=self.base + entry, end=self.base + entry)

    def reserve(self, size):
        addr = super().reserve(size)
        self.sizes[addr] = size
        return addr

    def mc_service(self, vm, address, size, data):
        first = vm.reg_read(GPRS[0])
        entry = address - self.base
        if entry == TEMP_LABEL:
            assert first == self.mc
            value = self.reserve(0x40)
        elif entry == 0x170A900:
            value = self.reserve(first)
        elif entry == 0x170B620:
            n = vm.reg_read(GPRS[1])
            value = self.reserve(n)
            if first:
                kept = min(n, self.sizes[first])
                vm.mem_write(value, bytes(vm.mem_read(first, kept)))
        else:
            return
        vm.reg_write(reg.UC_X86_REG_RAX, value)

    def vector(self, address):
        start, n = self.get(address, "QI")
        return self.get(start, f"{n}Q") if n else ()

    def write_row(self, address, row):
        code = self.reserve(16 * (len(row.operands) + 6))
        self.put(address, "IIQQII", self.opcodes[row.opcode], row.flags, row.location,
                 code, len(row.operands), len(row.operands) + 6)
        for i, (kind, value) in enumerate(row.operands):
            self.put(code + 16 * i, "B7xQ", kind, value & UNKNOWN_COUNT)

    def read_row(self, address, canonical=True):
        opcode, flags, location, ops, n = self.get(address, "IIQQI")
        words, annotations = [], False
        for i in range(n):
            kind, value = self.get(ops + 16 * i, "B7xQ")
            if canonical:
                if kind == SYMBOL:
                    assert self.get(value, "B") == (2,)
                    value, = self.get(value + 16, "Q")
                elif kind == MARKER:
                    annotations = True
                elif annotations and kind == IMMEDIATE and value >> 56 in (ADDRESS_TAG, DO_TAG):
                    tag, owner = value >> 56, value & ((1 << 56) - 1)
                    value = (tag << 56) | self.get(owner + 8, "B")[0]
            words.append((kind, value))
        return Instruction(self.names[opcode], flags, location, tuple(words))

    def graph_program(self, groups, forms, offsets, *, permuted=False):
        self.sizes = {}
        super().program(groups)
        arena_node = self.reserve(0xd0)
        buckets, = self.get(self.builder + 0x20, "Q")
        self.put(buckets, "2Q", arena_node, arena_node)
        self.mc = self.reserve(self.mc_context_size)
        self.put(self.context + 0x360, "Q", self.mc)
        self.put(self.mc + 0xB8, "Q", self.reserve(0x100))
        self.put(self.mc + 0xD0, "Q", self.reserve(0x300))
        expressions = self.reserve(0x10000)
        self.put(self.mc + 0xE8, "2Q", expressions, expressions + 0x10000)
        original_sites = self.every
        self.every, old_profiles, old_blocks = [], self.profiles, self.blocks
        self.profiles, self.blocks = {}, {}
        self.initial_labels = {}
        for i, old in enumerate(original_sites):
            block = old_blocks[old]
            source = self.read_row(old.instruction, False)
            op, operands = FORMS[forms[i]]
            tail = source.operands[prime_operand_count(source.operands):]
            if offsets[i] is not None:
                if not tail:
                    tail = ((MARKER, 0),)
                tail += ((IMMEDIATE, (6 << 56) | offsets[i]),)
            site_location = 0x1000 + i * 0x20
            prefix = Instruction("NOOP", 0, site_location, ())
            source = Instruction(op, (0, 1, 0x1200, 3, 0x8000)[i % 5], site_location + 1, (*operands, *tail))
            suffix = Instruction("MOV32ri", 0, site_location + 3, ((REGISTER, 25), (IMMEDIATE, 10 + i)))
            rows = (prefix, source, suffix)
            ptr = self.reserve(0x100)
            self.put(block, "3Q", ptr, ptr + 32 * len(rows), ptr + 0x100)
            for n, row in enumerate(rows):
                self.write_row(ptr + n * 32, row)
            self.put(block + 0x80, "I", site_location)
            site = CallSite(old.function, ptr + 32)
            self.every.append(site)
            self.blocks[site] = block
            self.initial_labels[site] = label = self.reserve(0x40)
            self.put(block + 0x70, "Q", label)
            if old in old_profiles:
                self.profiles[site] = old_profiles[old]
            for offset in (0x18, 0x28, 0x38):
                self.put(block + offset, "Q", block + offset + 16)
        for owner in self.owners:
            owned = self.vector(owner + 0x3e0)
            assert owned
            physical = (owned[0], *reversed(owned[1:])) if permuted else owned
            for offset, order in ((0x3E0, owned), (0x410, physical)):
                storage = self.reserve(512)
                self.put(owner + offset, "Q2I", storage, len(order), 64)
                self.put(storage, f"{len(order)}Q", *order)
            frags, frag = self.reserve(8), self.reserve(0x20)
            self.put(frags, "Q", frag)
            self.put(frag, "Q", owner + 0x400)
            self.put(frag + 0x10, "I", len(owned))
            self.put(owner + 0x400, "Q2I", frags, 1, 1)
            for i, block in enumerate(owned):
                self.put(block + 0xA0, "2I", i, physical.index(block))
            put_profile_split_cache(self, owner + 0x2A8, tuple(self.get(b + 0x70, "Q")[0] for b in owned), owned)
            for b, following in zip(physical, physical[1:]):
                self.call(ADD_SUCCESSOR, b, following, self.get(b + 0x98, "Q")[0], 7)
            block = physical[-1]
            end, = self.get(block + 8, "Q")
            self.write_row(end, Instruction("RET64", 0, 0x3000, ()))
            self.put(block + 8, "Q", end + 32)

    def snapshot(self):
        result = {}
        for owner in self.owners:
            owned, physical = (self.vector(owner + o) for o in (0x3E0, 0x410))
            frag, = self.vector(owner + 0x400)
            assert self.get(frag + 0x10, "I") == (len(physical),)
            labels = {b: self.get(b + 0x70, "Q")[0] for b in owned}
            blocks = []
            for i, b in enumerate(owned):
                assert self.get(b + 0xA0, "2I") == (i, physical.index(b))
                start, end = self.get(b, "2Q")
                rows = tuple(self.read_row(x) for x in range(start, end, 32))
                succ = self.vector(b + 0x28)
                conditional = next((r for r in reversed(rows[-2:]) if r.opcode.startswith("JCC_")), None) if len(succ) == 2 else None
                assert set(self.vector(b + 0x18)) == {p for p in owned if b in self.vector(p + 0x28)}
                edge_data, n = self.get(b + 0x38, "QI")
                assert n == len(succ)
                edges = []
                for j, target in enumerate(succ):
                    kind = EdgeKind.FALLTHROUGH
                    if conditional is not None:
                        if conditional.operands[0][1] == labels[target]:
                            kind = EdgeKind.TAKEN
                    elif rows and rows[-1].opcode.startswith("JMP_"):
                        kind = EdgeKind.JUMP
                    edges.append(Edge(labels[target], kind, *self.get(edge_data + 16 * j, "2Q")))
                blocks.append(DecodedBlock(labels[b], rows, self.get(b + 0x98, "Q")[0], tuple(edges)))
            result[owner] = DecodedFunction(labels[owned[0]], tuple(blocks), tuple(labels[b] for b in physical),
                                            self.get(owner + 0x1A8, "Q")[0])
        return result

    def rewrite(self, site, entries, selected, relative):
        targets, pairs, empty, built, output = (self.reserve(n) for n in (24, 16 * len(selected), 24, 24, 24))
        self.put(targets, "3Q", pairs, pairs + 16 * len(selected), pairs + 16 * len(selected))
        for i, target in enumerate(selected):
            self.put(pairs + 16 * i, "2Q", target.symbol, target.address)
        self.put(CALL_SP + 0x28, "5Q", empty, empty, empty, 1, self.mc)
        self.put(self.base + RELATIVIZER, "B", int(relative))
        assert self.call(0x3B03E0, self.builder, built, site.instruction, targets) == built
        first, last = self.get(built, "2Q")
        if not first:
            assert not last
            return ()
        labels = tuple(self.get(ptr, "Q")[0] for ptr in range(first + 32, last, 32))
        self.put(CALL_SP + 0x28, "3Q", built, empty, 0)
        block = self.blocks[site]
        assert self.call(REWRITE, self.state, output, block, site.instruction) == output
        candidates, rows = self.reserve(24), self.reserve(0x48 * len(entries))
        self.put(candidates, "3Q", rows, rows + 0x48 * len(entries), rows + 0x48 * len(entries))
        for i, entry in enumerate(entries):
            self.put(rows + 0x48 * i + 16, "4Q", entry.symbol, entry.address, entry.misses, entry.count)
        self.put(CALL_SP + 0x28, "3Q", output, candidates, 1)
        self.call(FIX_CFG, self.state, block, 0, 0)
        return labels


def enroll_markers(functions, vm, marked):
    result = dict(functions)
    for site in marked:
        owner = result[site.function]
        changes = []
        for block in owner.blocks:
            if block.label == vm.initial_labels[site]:
                first, source, *suffix = block.code
                block = replace(block, code=(first, set_annotation(source, DO_TAG, 1), *suffix))
            changes.append(block)
        result[site.function] = replace(owner, blocks=tuple(changes))
    return result


def module_inputs(pattern):
    def call(weights, count=100, *, numeric=False):
        entries = tuple(CallProfileEntry(0 if numeric and i == 0 else TARGETS[i],
                                         0x123456789ABC if numeric and i == 0 else 0, weight, 3 + i)
                        for i, weight in enumerate(weights))
        return CALL_REGISTER, count, entries
    if pattern == "cutoff":
        return ((call((700, 290), 99), call((4, 3), 100), call((3,), 100)),
                (call((), 100), call((1,), 99)))
    if pattern == "numeric":
        return ((call((95, 5), 200, numeric=True), call((21, 9), 100), call((21, 8), 101)),
                (call((35, 25, 20), 300), call((50, 30, 20), 200)))
    return ((call((510, 310, 180), 800), call((500, 500), 200), call((1000,), 200)),
            (call((620, 380), 301), call((1,), 101)))


def run_module(vm, prefix, pattern, pct, original, relative, permuted, *, on_module=None):
    groups = module_inputs(pattern)
    forms = ("rax", "r10", "memory", "both_scratch", "rax")
    offsets = (0, 91, None, 111, None)
    vm.graph_program(groups, forms, offsets, permuted=permuted)
    before = vm.snapshot()
    queued, markers = vm.scan(pct, original)
    selection, plans = plan_profiled_calls(vm.owners, vm.profiles, percentage=pct, original_calls=original)
    assert (selection.functions, selection.marked) == (queued, markers)
    current = enroll_markers(before, vm, selection.marked)
    assert current == vm.snapshot()
    stats = Counter(modules=1, marker_boundaries=1)
    witness = []
    for idx, site in enumerate(vm.every):
        candidates = vm.collect_for_worker(site)
        entries = call_promotion_candidates(vm.profiles[site].entries, original_calls=original)
        assert entries == candidates
        passed = vm.worker_gate(site) and site.function in queued
        selected, _ = select_targets(prefix, candidates, vm.profiles[site].block_count)
        native = selected if passed else ()
        portable = plans[site]
        assert portable == native
        label, key = vm.initial_labels[site], site.function
        labels = vm.rewrite(site, candidates, native, relative) if native else ()
        expected = rewrite_profiled_call(current[key], label, 1, entries, len(portable), labels,
                                         relative=relative, call_profile_tag=CALL_PROFILE_TAG,
                                         original_address_tag=ADDRESS_TAG)
        rewritten = expected is not current[key]
        assert rewritten == bool(labels)
        current[key] = expected
        actual = vm.snapshot()
        assert current == actual, (idx, forms[idx], relative, next((b, a) for owner in current for b, a in
                                   zip(current[owner].blocks, actual[owner].blocks) if b != a))
        stats.update(compared_site_boundaries=1, budget_skips=int(not passed), marked_cold=int(
                     site in markers and vm.profiles[site].block_count < 100))
        if rewritten:
            blocks = {b.label: b for b in expected.blocks}
            fallback = blocks[labels[-2]].code[0]
            assert fallback.opcode in ("CALL64r", "CALL64m") and annotation_value(fallback, CALL_PROFILE_TAG) is None
            assert annotation_value(fallback, DO_TAG) == (1 if site in markers else None)
            assert annotation_value(fallback, 6) == offsets[idx]
            counts = [blocks[s].count for s in labels]
            first_guard, continuation = blocks[label], blocks[labels[-1]]
            assert all(r.location == 0x1001 + idx * 0x20 for r in first_guard.code[1:])
            stats.update(rewritten_calls=1, retained_fallbacks=1, generated_blocks=len(labels),
                         symbolic_hot_arms=sum(bool(t.symbol) for t in native),
                         numeric_hot_arms=sum(not t.symbol for t in native),
                         continuations_with_successors=int(bool(continuation.successors)))
            witness.append(dict(source=idx, targets=[t.symbol or t.address for t in native], arm_and_guard_counts=counts,
                                source_offset=offsets[idx], fallback_profile_removed=True,
                                continuation_successors=len(continuation.successors)))
        else:
            stats["exhausted_scratch"] += bool(native)
    if on_module is not None:
        on_module(vm, before, current, plans)
    return stats, witness, current


def compare(image):
    vm, prefix = NativePromotionModule(image), TargetSelectorProbe(image)
    totals, samples, digest = Counter(), {}, hashlib.sha256()
    for pattern in ("cutoff", "numeric", "balanced"):
        for pct in (0, 60, 99, 100):
            for relative in (False, True):
                for original in ((False, True) if pattern == "numeric" else (False,)):
                    for permuted in (False, True):
                        stats, witness, graph = run_module(vm, prefix, pattern, pct, original, relative, permuted)
                        totals.update(stats)
                        digest.update(repr((pattern, pct, original, relative, permuted, graph)).encode("ascii"))
                        if pct in (60, 99) and not relative and permuted:
                            samples[f"{pattern}_{pct}_{int(original)}"] = witness
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=samples)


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
    result = dict(sha256=sha, ranges=dict(builder="0x3b03e0", rewrite="0x358620", repair="0x359390",
                                           insert="0x29db40"),
                  scope=["ordinary register and memory calls in attached fixture modules",
                         "native scan, marker reads, x86 target builder, MC rewrite and CFG insertion share one VM",
                         "fixture invokes workers on original sites in source order and supplies temporary symbol identities",
                         "portable code receives fresh label identities from the builder; independently computes contents and order"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
