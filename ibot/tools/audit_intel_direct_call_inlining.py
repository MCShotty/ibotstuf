"""Run the original inliner on the jointly decoded and profiled caller and callee."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_direct_call_layout import CallLayoutProbe
from .audit_intel_direct_call_profiles import CALLER, CALLEE
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inline_candidates import NON_LEAF, install_native_candidate_worker
from .audit_intel_inline_clone_worker import METHODS as CLONE_METHODS, RANGES as CLONE_RANGES, SAVE_TRANSFER_PROFILE
from .audit_intel_inline_multiblock import MAKE_LABEL, METHODS as BLOCK_METHODS, NativeInlineBlocks, RANGES as BLOCK_RANGES
from .audit_intel_inline_pass import LOG_DATA, PASS, RANGES as PASS_RANGES
from .audit_intel_inline_pipeline import DATA as PIPELINE_DATA, RANGES as PIPELINE_RANGES
from .audit_intel_inline_schedule import SCHEDULE, STOP, TOP_DOWN, NativeInlineScheduling
from .audit_intel_inline_tail_clone import install_native_tail_clone
from .audit_intel_inline_traversal import ALLOW_TAIL, CASCADE, CLONE, IGNORE_TRAMPOLINES, METHODS, RANGES as WALK_RANGES, WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_function_order import ISA_FEATURES
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


REGISTRATIONS = ((0, ()), (0, (2,)), (0, (2, 6)), (2, (2,)), (6, (6,)), (6, (2, 6)))
CANDIDATE_GATE = 0x368190
CALLEE_RESOLVED = 0x3672B5
SECONDARY_COUNT_CHECK = 0x3681ED


class ConnectedInliner(CallLayoutProbe):
    install_encoder = install_native_candidate_worker
    make_label = NativeInlineBlocks.make_label

    def __init__(self, image):
        super().__init__(image)
        NativeInlineScheduling.install_inline_schedule(self, image)
        install_native_tail_clone(self, image)
        spans = (*CLONE_RANGES.values(), *PASS_RANGES.values(), *WALK_RANGES.values(),
                 *PIPELINE_RANGES.values(), *BLOCK_RANGES.values(), (MAKE_LABEL, MAKE_LABEL + 1))
        map_ranges(self.machine, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*PIPELINE_DATA, *LOG_DATA, (0x1754140, 0x1754150),
                                         (ISA_FEATURES, ISA_FEATURES + 4)), UC_PROT_READ, reuse_pages=True)
        for table, slot, target in (*METHODS, *CLONE_METHODS):
            self.put(table + slot, "Q", target)
        for slot, target in BLOCK_METHODS:
            self.put(VTABLE + slot, "Q", target)
        for address, setting in ((SAVE_TRANSFER_PROFILE, 0), (NON_LEAF, 0), (ALLOW_TAIL, 1),
                                 (IGNORE_TRAMPOLINES, 1), (CASCADE, 1), (ISA_FEATURES, 0)):
            if not any(start <= address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ)
            self.put(address, "B" if address != ISA_FEATURES else "I", setting)
        self.machine.mem_write(MAKE_LABEL, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.make_label, begin=MAKE_LABEL, end=MAKE_LABEL)
        for addr in (SCHEDULE, STOP, WORKER, CLONE, CALLEE_RESOLVED, SECONDARY_COUNT_CHECK):
            self.machine.hook_add(UC_HOOK_CODE, self.inspect_inline, begin=addr, end=addr)

    def create_temp_label(self, vm, addr, size, data):
        if vm.reg_read(x86.UC_X86_REG_RCX) == EMIT_CONTEXT:
            vm.reg_write(x86.UC_X86_REG_RAX, self.reserve(0x28))
        else:
            super().create_temp_label(vm, addr, size, data)

    def inspect_inline(self, vm, site, _size, _data):
        if site == SECONDARY_COUNT_CHECK:
            callee = self.functions[CALLEE]
            if vm.reg_read(x86.UC_X86_REG_RDX) == callee:
                self.candidate_entry_counts.append(self.get(callee + 0xE8, "I")[0])
        elif site == WORKER:
            self.function_visits.append(self.get(vm.reg_read(x86.UC_X86_REG_RDX) + 0x60, "Q")[0])
        elif site == CALLEE_RESOLVED:
            owner = vm.reg_read(x86.UC_X86_REG_RAX)
            assert owner == self.functions[CALLEE]
            self.entry_ordinals.append(self.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x48, "Q")[0])
        elif site == CLONE:
            assert self.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x28, "Q") == (self.functions[CALLEE],)
            assert vm.reg_read(x86.UC_X86_REG_R9) == self.call_instruction
            self.clone_count += 1
        else:
            state = vm.reg_read(x86.UC_X86_REG_R13)
            if site == STOP:
                self.stats = self.get(state + 0x100, "5Q")
                return
            head, count = self.get(state + 8, "2Q")
            node, = self.get(head, "Q")
            self.candidates = {}
            for _ in range(count):
                assert node != head
                node, _, owner, present, size, tail = self.get(node, "3QB3xIB")
                assert present
                start, = self.get(owner + 0x60, "Q")
                self.candidates[start] = size, bool(tail)
            assert node == head

    def inline(self, top_down):
        self.mc_context = EMIT_CONTEXT
        arena, asm, result, stream, buffer = (self.reserve(n) for n in (0x2000, 0x40, 8, 0x80, 0x800))
        self.put(BC + 0x360, "Q", EMIT_CONTEXT)
        self.put(EMIT_CONTEXT + 0xB8, "Q", asm)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", arena, arena + 0x2000)
        self.put(BUILDER + 0x88, "QI", 0, 0)
        self.put(BC + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        self.put(result, "Q", 1)
        self.put(TOP_DOWN, "B", int(top_down))
        self.new_labels, self.function_visits = [], []
        self.candidate_entry_counts, self.entry_ordinals = [], []
        self.clone_count, self.stats, self.candidates = 0, None, None
        args = ((x86.UC_X86_REG_RCX, 0), (x86.UC_X86_REG_RDX, result), (x86.UC_X86_REG_R8, BC))
        assert self.call(PASS, args, count=2_000_000) == result and self.get(result, "Q") == (0,)
        assert not self.locked and sorted(self.function_visits) == [CALLEE, CALLER] and len(self.entry_ordinals) == 1
        end, = self.get(stream + 0x20, "Q")
        return bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")


def compare(image):
    probe, decoder = ConnectedInliner(image), NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for (entry, registered), variant, caller_entries, external, top_down in product(
        REGISTRATIONS, ("missing", "zero", "sampled", "above_entry"), (0, 73), (23, 180), (False, True),
    ):
        _, _, states, count = probe.profile(decoder, regs, cs, 1, entry, variant, external, False,
                                           caller_entries=caller_entries, registered=registered)
        symbols = (probe.call_symbol,)
        owner = probe.functions[CALLER]

        def caller_graph():
            blocks = probe.vector(owner + 0x3E0)
            assert blocks == probe.vector(owner + 0x410)
            return probe.describe_graph(blocks, symbols)

        before = caller_graph()
        block_count, = states[CALLER]["block_counts"]
        callee_count = states[CALLEE]["function_count"]
        report = probe.inline(top_down)
        after = caller_graph()
        expected = int(not registered and block_count > 0)
        assert probe.candidates.get(CALLEE) == (None if registered else (10, False))
        assert probe.clone_count == expected
        assert probe.entry_ordinals == [registered.index(entry) + 1 if entry else 0]
        assert probe.candidate_entry_counts and set(probe.candidate_entry_counts) == {len(registered)}
        requested, annotated, sites, functions, growth = probe.stats
        assert (requested, annotated, sites, functions) == (expected * block_count, expected * (count or 0), expected, expected)
        remaining, = probe.get(probe.functions[CALLEE] + 0x1A8, "Q")
        assert remaining == max(0, callee_count - requested)
        assert "IBOT-INFO: Inlined " in report and f"{requested} (from BB execution count) or {annotated}" in report
        opcodes = [[row.opcode for row in block[1]] for block in after]
        if expected:
            assert len(after) == 4 and sum(code.count("CALL64pcrel32") for code in opcodes) == 0
        else:
            assert after == before
        record = dict(target=entry, registered=registered, profile=variant, caller_entries=caller_entries, other_entries=external,
                      top_down=top_down, block_count=block_count, call_count=count, callee_count_before=callee_count,
                      callee_candidate=probe.candidates.get(CALLEE), resolved_ordinal=probe.entry_ordinals[0],
                      remaining_callee_count=remaining, statistics=probe.stats,
                      caller_after=opcodes, visit_order=probe.function_visits)
        totals.update(passes=1, native_function_visits=len(probe.function_visits), clones=expected,
                      missing_count_clones=int(expected and count is None), zero_count_clones=int(expected and count == 0),
                      secondary_targets=int(bool(entry)), primary_with_secondary=int(entry == 0 and bool(registered)),
                      zero_block_controls=int(block_count == 0))
        digest.update(repr(record).encode("ascii"))
        if not top_down and caller_entries == 73 and external == 23 and (not registered or variant == "sampled"):
            examples.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=examples)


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
    code, ranges = observe_instruction_ranges(args.dll, image, {"initial_candidate_checks": (CANDIDATE_GATE, 0x368229),
                                                               "resolve_entry_and_read_block_count": (0x36729C, 0x36740B)})
    for site, operands in ((SECONDARY_COUNT_CHECK, "dword ptr [rdx + 0xe8], 0"), (0x3681F4, "0x36854e"),
                           (0x3672C1, "qword ptr [rsp + 0x48], 0"), (0x3673E6, "rcx, qword ptr [rsi + 0x98]")):
        assert code[site].op_str == operands
    result = dict(sha256=digest, ranges=ranges, components=["direct-call-profiles.json", "inline-pass-multiblock.json"],
                  fixtures=["jointly profiled, normalized native CFGs handed unchanged to original inliner pass",
                            "independently registered extra secondary entries, supplied allocator and compiler context",
                            "both schedule directions, original x64 candidate sizing and real scalar Count dictionary"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
