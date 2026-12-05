"""Compare module call promotion and the original inliner on the same live compiler objects."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.indirect_call_module import PromotionTags, dispatch_promoted_inlining
from ibot.reference.inline_module import DirectTarget
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_dispatched_inlining import EARLY, INLINE, LATE, REMOVE, prepare_dispatcher
from .audit_intel_early_cfg import NORMALIZE, REMOVE_NOPS
from .audit_intel_icp_builders import RELATIVIZER
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG, ORIGINAL_CALLS, SHIMS
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_icp_selection import MODE, PERCENTAGE
from .audit_intel_icp_source_rewrite import REWRITE
from .audit_intel_icp_targets import OPTIONS
from .audit_intel_inline_candidates import NON_LEAF, REGISTER_DATA, SUPER_REGISTERS
from .audit_intel_inline_pass import PASS
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import ALLOW_TAIL, CASCADE, CLONE, IGNORE_TRAMPOLINES, WORKER
from .audit_intel_module_callsite_selection import CALL_REGISTER, DO_TAG, GPRS
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_sequence import SequenceProbe
from .audit_intel_selected_call_rewrites import ADDRESS_TAG, TARGETS, NativePromotionModule, module_inputs
from .audit_intel_x86_emission import ENCODER_VTABLE, REGISTER_ENCODINGS
from .audit_intel_x86_register_aliases import decode_aliases


MODE_TAG, INDEX_TAG = 0x75, 0x76
OLD_SEQUENCE = 0x2207648
ICP = 0x176868
TRACKED = (REMOVE, EARLY, ICP, INLINE, LATE)


class NativePromotedInlining(NativePromotionModule):
    annotation_names = (*NativePromotionModule.annotation_names, (0x1EE9390, b"ByTargetOrIndex", MODE_TAG),
                        (0x1EFBDE0, b"JTIndexRegByTarget", INDEX_TAG), (0x1F05F08, b"LivenessAnalysis", 0x77))

    def __init__(self, image):
        super().__init__(image)
        _, use, defined = decode_aliases(image)
        self.aliases = use, defined
        self.in_inliner = False
        self.cascade = True
        for rva, callback in ((WORKER, self.visit_function), (CLONE, self.clone), (REWRITE, self.record_labels),
                              (0x2c5fb6, self.new_inline_block)):
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=self.base + rva, end=self.base + rva)

    def new_inline_block(self, vm, address, size, data):
        if self.in_inliner:
            block = vm.reg_read(reg.UC_X86_REG_RAX)
            self.created.append(self.get(block + 0x70, "Q")[0])

    def visit_function(self, vm, address, size, data):
        self.visits.append(vm.reg_read(reg.UC_X86_REG_RDX))

    def clone(self, vm, address, size, data):
        block = vm.reg_read(GPRS[2])
        inst = vm.reg_read(GPRS[3])
        callee, = self.get(vm.reg_read(reg.UC_X86_REG_RSP) + 0x28, "Q")
        owner, label = self.get(block + 0x68, "2Q")
        self.clones.append((owner, label, self.get(inst + 8, "Q")[0], callee))

    def record_labels(self, vm, address, size, data):
        inst = vm.reg_read(GPRS[3])
        vec, = self.get(vm.reg_read(reg.UC_X86_REG_RSP) + 0x28, "Q")
        start, end = self.get(vec, "2Q")
        location, = self.get(inst + 8, "Q")
        assert start and location not in self.rewrites
        self.rewrites[location] = tuple(self.get(p, "Q")[0] for p in range(start + 32, end, 32))

    def observe(self, vm, address, size, data):
        if address == self.base + 0x359FE8:
            frame = vm.reg_read(reg.UC_X86_REG_RBP)
            start, end = self.get(frame + 0x10, "2Q")
            self.weights = tuple(self.get(p + 16, "Q")[0] for p in range(start, end, 24))
        elif address == self.base + 0x35A040:
            value = vm.reg_read(reg.UC_X86_REG_R14)
            self.budget = value - (1 << 64) if value >= 1 << 63 else value

    def read_row(self, address, canonical=True):
        row = super().read_row(address, canonical)
        if not canonical:
            return row
        end = prime_operand_count(row.operands)
        result = list(row.operands[:end])
        for kind, value in row.operands[end:]:
            if kind == IMMEDIATE and value >> 56 in (MODE_TAG, INDEX_TAG):
                tag, owner = value >> 56, value & ((1 << 56) - 1)
                value = (tag << 56) | self.get(owner + 8, "B" if tag == MODE_TAG else "H")[0]
            result.append((kind, value))
        return row._replace(operands=tuple(result))

    def service(self, vm, address, size, data):
        entry = address - self.base
        if entry == 0x281FF0:
            assert vm.reg_read(GPRS[2]) == 8
            vm.reg_write(reg.UC_X86_REG_RAX, self.reserve(vm.reg_read(GPRS[1])))
        elif entry in (*SHIMS["lock"], *SHIMS["unlock"]):
            arg = vm.reg_read(GPRS[0])
            assert arg in (self.builder + 0x198, self.context + 0x328)
            if entry in SHIMS["lock"]:
                assert not self.locked
                self.locked = arg
            else:
                assert self.locked == arg
                self.locked = False
        else:
            super().service(vm, address, size, data)

    def fixture(self, pattern, permuted):
        self.visits, self.clones, self.rewrites = [], [], {}
        self.created = []
        self.weights, self.budget = (), None
        groups = module_inputs(pattern) + (((CALL_REGISTER, 500, None),),) * 3
        self.graph_program(groups, ("rax", "r10", "memory", "both_scratch", "rax", "rax", "rax", "rax"),
                           (0, 91, None, 111, None, None, None, None), permuted=permuted)
        encoder, mri = self.reserve(32), self.reserve(0xb0)
        mc_info, = self.get(self.builder + 0x58, "Q")
        self.put(encoder, "3Q", self.base + ENCODER_VTABLE, mc_info, self.mc)
        self.put(self.mc + 0xc0, "Q", mri)
        self.put(mri, "Q", self.base + REGISTER_DATA[0][0])
        self.put(mri + 8, "I", 0x184)
        self.put(mri + 0x30, "Q", self.base + SUPER_REGISTERS)
        self.put(mri + 0x60, "Q", self.base + REGISTER_ENCODINGS)
        self.put(self.builder + 0x60, "Q", mri)
        self.put(self.context + 0x3f0, "Q", mri)
        self.put(self.context + 0x3c8, "Q", mc_info)
        for off, masks in zip((0x1a8, 0x1c0), self.aliases, strict=True):
            cells = self.reserve(0x184 * 72)
            self.put(self.builder + off, "Q", cells)
            for i in range(0x184):
                bits, at = self.reserve(8 * WORD_COUNT), cells + 72 * i
                self.put(at, "QII", bits, WORD_COUNT, WORD_COUNT)
                self.put(at + 0x40, "I", 0x184)
                self.put(bits, f"{WORD_COUNT}Q", *words(masks.get(i, ())))
        subtarget, = self.get(self.mc + 0xd0, "Q")
        self.put(subtarget + 0xe0, "2Q", 0, 2)
        self.put(self.context + 0x3b0, "Q", encoder)
        self.put(self.context + 0x3d0, "Q", subtarget)
        stream, buffer = self.reserve(0x100), self.reserve(0x4000)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x4000, buffer)
        sentinel, bucket = self.reserve(0x20), self.reserve(16)
        self.put(self.context + 0x2f0, "Q", sentinel)
        self.put(self.context + 0x300, "Q", bucket)
        nodes = [self.reserve(32) for _ in self.owners]
        self.put(bucket, "2Q", nodes[-1], nodes[0])
        symbols = (*[self.reserve(0x40) for _ in range(2)], *TARGETS)
        self.symbols = dict(zip(symbols, (DirectTarget(f) for f in self.owners), strict=True))
        for index, (ptr, sym, fn) in enumerate(zip(nodes, symbols, self.owners, strict=True)):
            self.put(ptr + 8, "3Q", (nodes + [sentinel])[index + 1], sym, fn)
            names, = self.get(fn + 0x30, "Q")
            self.put(names, "Q", sym)
            self.put(fn + 0x60, "Q", index)
            self.put(fn + 0x2b, "B", 2)
            self.put(fn + 0x1b0, "f", 1.0)
            for b in self.vector(fn + 0x3e0):
                self.put(b + 0xc1, "B", 1)
            if index >= 2:
                block, = self.vector(fn + 0x3e0)
                body = (Instruction("MOV32ri", 0, 0x5000 + index * 16, ((REGISTER, 25), (IMMEDIATE, index))),
                        Instruction("RET64", 0, 0x5005 + index * 16, ()))
                code = self.reserve(64)
                self.put(block, "3Q", code, code + 64, code + 64)
                self.put(block + 0x98, "Q", 1500)
                self.put(fn + 0x1a8, "Q", 1500)
                for i, row in enumerate(body):
                    self.write_row(code + 32 * i, row)
        self.every = self.every[:5]
        for site in self.every:
            self.put(site.instruction + 4, "I", 0)
        self.tags = PromotionTags(CALL_PROFILE_TAG, DO_TAG, ADDRESS_TAG, MODE_TAG, INDEX_TAG)
        self.raw_profiles = {annotation_value(self.read_row(site.instruction), CALL_PROFILE_TAG): profile.entries
                             for site, profile in self.profiles.items()}
        self.nop_settings, self.counters = self.reserve(16), self.reserve(32)
        self.put(self.nop_settings + 8, "Q", self.counters)
        arena_table, = self.get(self.builder + 0x20, "Q")
        allocator = self.get(arena_table, "Q")[0] + 0x18
        head, buckets = self.reserve(24), self.reserve(128)
        self.put(allocator + 0x68, "f4x7Q", 1.0, head, 0, buckets, buckets + 128, buckets + 128, 7, 8)
        self.put(head, "2Q", head, head)
        self.put(buckets, "16Q", *([head] * 16))

    def promote(self, pct, original, relative, *, option_values=None):
        overrides = {} if option_values is None else option_values
        for name, _, _, rva, value, width in OPTIONS:
            self.put(self.base + rva, "B" if width == 1 else "I", overrides.get(name, value))
        for rva, fmt, value in ((MODE, "B", 3), (PERCENTAGE, "I", pct), (RELATIVIZER, "B", relative),
                                (OLD_SEQUENCE, "B", 1), (ORIGINAL_CALLS, "B", original)):
            self.put(self.base + rva, fmt, value)
        head, buckets = self.reserve(24), self.reserve(128)
        self.put(head, "2Q", head, head)
        self.put(buckets, "16Q", *([head] * 16))
        self.put(self.state + 0x10, "f4x7Q", 1.0, head, 0, buckets, buckets + 128, buckets + 128, 7, 8)
        output = self.reserve(8)
        self.put(output, "Q", 1)
        assert self.call(0x359B60, self.state, output, self.context) == output and self.get(output, "Q") == (0,)

    def cleanup(self, removing):
        for f in self.owners:
            self.call(REMOVE_NOPS if removing else NORMALIZE, self.nop_settings if removing else self.counters, f)

    def inline(self, top_down):
        for flag, value in ((NON_LEAF, 0), (ALLOW_TAIL, 1), (IGNORE_TRAMPOLINES, 1), (CASCADE, self.cascade), (TOP_DOWN, top_down)):
            self.put(self.base + flag, "B", value)
        output = self.reserve(8)
        self.put(output, "Q", 1)
        self.in_inliner = True
        try:
            assert self.call(PASS, 0, output, self.context) == output and self.get(output, "Q") == (0,)
        finally:
            self.in_inliner = False

    def join_calls(self):
        # Put two differently profiled calls into one original basic block.
        first, second = self.every[:2]
        one, two = self.blocks[first], self.blocks[second]
        code, end = self.get(one, "2Q")
        following, finish = self.get(two, "2Q")
        inserted = bytes(self.vm.mem_read(second.instruction, 32))
        self.vm.mem_write(end, bytes(self.vm.mem_read(code + 64, 32)))
        self.vm.mem_write(code + 64, inserted)
        self.put(one + 8, "Q", end + 32)
        size = finish - (following + 64)
        self.vm.mem_write(following + 32, bytes(self.vm.mem_read(following + 64, size)))
        self.put(two + 8, "Q", finish - 32)

    def keep_target_call(self):
        ptr, = self.vector(self.owners[2] + 0x3e0)
        start, = self.get(ptr, "Q")
        self.write_row(start, Instruction("CALL64r", 0, 0x5020, ((REGISTER, 0x33),)))


class PromotionDispatcher(SequenceProbe):
    def run_pass(self, uc, address, size, data):
        super().run_pass(uc, address, size, data)
        _, site = self.timeline[-1]
        if site not in TRACKED:
            return
        vm = self.module
        if site == ICP:
            self.entry = vm.snapshot()
            relative, = self.get(RELATIVIZER, "B")
            vm.promote(self.pct, self.original, relative)
        elif site == INLINE:
            vm.inline(self.top_down)
        else:
            vm.cleanup(site == REMOVE)
        self.boundaries[site] = vm.snapshot()


def descriptor(row):
    if row.opcode == "CALL64r":
        width = 3 if row.operands[0][1] in (0x79, 0x7a) else 2
    else:
        width = {"MOV32ri": 5, "RET64": 1, "NOOP": 1, "MOV64ri": 10, "LEA64r": 7,
                 "CMP64rr": 3, "CMP64rm": 5, "JCC_1": 2, "JMP_1": 2, "CALL64pcrel32": 5, "CALL64m": 5}[row.opcode]
    call = row.opcode.startswith("CALL")
    return InlineInstruction(width, calls=call, returns=row.opcode == "RET64", accesses_stack_pointer=call)


def relabel(module, labels):
    def label(old):
        return labels.get(old, old)

    result = {}
    for owner, function in module.items():
        blocks = []
        for b in function.blocks:
            rows = tuple(row._replace(operands=tuple((k, label(value) if k == SYMBOL else value) for k, value in row.operands))
                         for row in b.code)
            edges = tuple(replace(edge, target=label(edge.target)) for edge in b.successors)
            blocks.append(replace(b, label=label(b.label), code=rows, successors=edges))
        result[owner] = replace(function, entry=label(function.entry), blocks=tuple(blocks),
                                layout=tuple(label(n) for n in function.layout))
    return result


def check_equal(portable, actual, where):
    for key, f in portable.items():
        af = actual[key]
        if f != af:
            for b, a in zip(f.blocks, af.blocks):
                if b != a:
                    raise AssertionError((where, "block", b, a))
            raise AssertionError((where, "function", f.count, af.count, f.layout, af.layout))
    assert portable.keys() == actual.keys()


def compare_setting(dispatch, pattern, pct, original, settings, permuted, joined, keep, top, *, with_block_layout=False,
                    describe=descriptor, cascade=True, verify_schedule=None, on_function_order=None):
    vm = dispatch.module
    vm.fixture(pattern, permuted)
    if joined:
        vm.join_calls()
    if keep:
        vm.keep_target_call()
    before = vm.snapshot()
    vm.cascade = cascade
    dispatch.pct, dispatch.original, dispatch.top_down = pct, original, top
    dispatch.boundaries, dispatch.entry = {}, None
    native_settings = {slot: settings.get(name, DEFAULT_SETTINGS[name]) for name, slot in dispatch.slots.items()}
    timeline, errors, _ = dispatch.dispatch(native_settings, (), 0, False)
    assert not errors
    observed = {}

    def visit(site, module):
        if site.call_rva in dispatch.boundaries:
            observed[site.call_rva] = module

    run = dispatch_promoted_inlining(before, vm.symbols, describe, vm.raw_profiles, vm.tags, settings, percentage=pct,
                                     original_calls=original, top_down=top, cascade=cascade, with_block_layout=with_block_layout,
                                     on_pass=visit, on_function_order=on_function_order)
    assert [s.call_rva for s in run.module.dispatch.calls] == [rva for kind, rva in timeline if kind == "run"]
    assert observed.keys() == dispatch.boundaries.keys()
    labels = {}
    if run.promotion:
        assert tuple(w for _, w in run.promotion.selection.ranked) == vm.weights
        assert run.promotion.selection.budget == vm.budget
        matched = set()
        for source, portable in run.promotion.generated.items():
            block = next(b for b in dispatch.entry[source.function].blocks if b.label == source.block)
            loc = block.code[source.index].location
            assert loc in vm.rewrites, (pattern, pct, joined, "missing native rewrite", hex(loc), vm.rewrites)
            native = vm.rewrites[loc]
            labels.update(zip(native, portable, strict=True))
            matched.add(loc)
        assert matched == vm.rewrites.keys(), (matched, vm.rewrites)
    if run.module.inlining:
        old_labels = {b.label for f in before.values() for b in f.blocks} | set(labels.values())
        created = sorted(b.label for f in run.module.inlining.functions.values() for b in f.blocks if b.label not in old_labels)
        labels.update(zip(vm.created, created, strict=True))
    for rva in observed:
        check_equal(observed[rva], relabel(dispatch.boundaries[rva], labels), (pattern, pct, original, settings, joined, hex(rva)))
    if run.module.inlining:
        inline = run.module.inlining
        assert list(inline.order) == vm.visits, ("schedule", inline.order, vm.visits, pattern, pct)
        clones = [(owner, labels.get(block, block), loc, callee) for owner, block, loc, callee in vm.clones]
        assert clones == [s[:4] for s in inline.clones], (clones, inline.clones)
        if verify_schedule is not None:
            verify_schedule(inline, labels)
    final = run.module.functions
    rows = [row for f in final.values() for b in f.blocks for row in b.code]
    stats = Counter(modules=1, compared_boundaries=len(observed), native_rewrites=len(vm.rewrites), native_clones=len(vm.clones),
                    joined_source_modules=int(joined), preserved_direct_calls=sum(row.opcode == "CALL64pcrel32" for row in rows),
                    remaining_indirect_calls=sum(row.opcode in ("CALL64r", "CALL64m") for row in rows))
    snapshot = dict(rewritten_locations=list(vm.rewrites), inliner_order=[vm.owners.index(f) for f in vm.visits],
                    cloned_locations=[site for _, _, site, _ in vm.clones], remaining_direct_calls=stats["preserved_direct_calls"],
                    helper_counts=[final[f].count for f in vm.owners[2:]])
    return stats, snapshot, final


def configurations():
    for pattern in ("balanced", "numeric", "cutoff"):
        for pct in (0, 60, 99, 100):
            for original in ((False, True) if pattern == "numeric" else (False,)):
                for joined in (False, True):
                    for keep in (False, True):
                        yield pattern, pct, original, {}, True, joined, keep, False
                    yield pattern, pct, original, {"StaticBT": 1}, False, joined, False, True
    for settings in ({"DoICP": 0}, {"DoInline": 0}, {"DoICP": 0, "DoInline": 0}, {"DoNormalizeCFG": 0},
                     {"DoRemoveNops": 0}, {"StaticBT": 0x100}, {"StaticBT": 1, "DoInline": 0}):
        for pattern in ("balanced", "cutoff"):
            for top_down in (False, True):
                yield pattern, 99, False, settings, True, True, True, top_down


def audit(path):
    sha, dispatch = prepare_dispatcher(path, dispatcher_type=PromotionDispatcher, module_type=NativePromotedInlining)
    if sha != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {sha}")
    stats, examples, digest = Counter(), {}, hashlib.sha256()
    for args in configurations():
        counts, witness, functions = compare_setting(dispatch, *args)
        stats.update(counts)
        pattern, pct, original, settings, _, joined, keep, top = args
        digest.update(repr((args, witness, functions)).encode("ascii"))
        if pct == 99 and joined and not top and ((not settings and not original) or (pattern == "balanced" and keep)):
            tag = "-".join(f"{k}={v}" for k, v in settings.items()) or "defaults"
            examples[f"{pattern}-{tag}-nonleaf={int(keep)}-numeric={int(original)}"] = witness
    return dict(sha256=sha, full_native_passes={"indirect_call_promotion": "0x359b60", "inliner": "0x3657c0"},
                scope=["constructed x86-64 modules with two profiled callers and three potential callees",
                       "original dispatcher gates invoked the full promotion and inline passes and both CFG cleanups",
                       "other dispatcher workers return success; the fixture supplies compiler inputs and runtime services",
                       "module and register metadata, temporary labels, and heap addresses have fixture identities",
                       "new native and portable labels are associated by source site and builder output ordinal"],
                totals=dict(stats), results_sha256=digest.hexdigest(), witnesses=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
