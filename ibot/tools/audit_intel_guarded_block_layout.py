"""Run the complete block-order and branch-fixup passes after module call promotion and inlining."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct

from unicorn import UC_HOOK_CODE

from ibot.reference.control_flow import EdgeKind
from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.guarded_block_layout import fix_guarded_branches
from . import audit_intel_default_block_order as general
from . import audit_intel_inline_profile_layout as layout
from .audit_intel_dispatched_call_promotion import (
    ICP, INDEX_TAG, INLINE, NativePromotedInlining, PromotionDispatcher, compare_setting, configurations, prepare_dispatcher,
)
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_inline_late_cfg import FIX_BRANCHES
from .audit_intel_module_callsite_selection import RETURN
from .audit_intel_pass_sequence import FIXUP
from .audit_intel_profiled_block_placement import REORDER


class NativeGuardedLayout(NativePromotedInlining):
    def __init__(self, image):
        super().__init__(image)
        imports = {i.name: i.address for dll in image.DIRECTORY_ENTRY_IMPORT for i in dll.imports}
        thread, lock = RETURN + 0x300, RETURN + 0x310
        self.put(imports[b"GetCurrentThreadId"], "Q", thread)
        self.vm.mem_write(thread, bytes.fromhex("b801000000c3"))
        self.vm.mem_write(lock, b"\xc3")
        for name in (b"AcquireSRWLockExclusive", b"ReleaseSRWLockExclusive",
                     b"AcquireSRWLockShared", b"ReleaseSRWLockShared"):
            self.put(imports[name], "Q", lock)
        self.vm.mem_write(self.base + 0x203A30, b"\xe9" + struct.pack("<i", 0x172CE00 - 0x203A35))
        for entry, kind in ((layout.SOLVE, "precise"), (general.EXT_SOLVER, "ExtTSP")):
            self.vm.hook_add(UC_HOOK_CODE, self.note_solver, kind, begin=self.base + entry, end=self.base + entry)
        # Each case has a fresh compiler arena. Its process-global scheduler
        # and timer registries must start with the corresponding fresh data.
        self.initial_globals = {}
        for section in image.sections:
            if section.Characteristics & 0x80000000:
                address = self.base + section.VirtualAddress
                self.initial_globals[address] = bytes(self.vm.mem_read(address, section.Misc_VirtualSize))

    def note_solver(self, vm, address, size, kind):
        self.solvers.append(kind)

    def fixture(self, pattern, permuted):
        for address, data in self.initial_globals.items():
            self.vm.mem_write(address, data)
        super().fixture(pattern, permuted)
        self.solvers = []
        for rva, fmt, value in ((layout.BLOCK_MODE, "B", layout.DEFAULT_BLOCK_MODE),
                                (layout.SMALL_THRESHOLD, "I", layout.DEFAULT_SMALL_THRESHOLD),
                                (layout.BRANCH_CLUSTERS, "B", 0), (layout.REORDER_DIAGNOSTICS, "I", 0),
                                (general.NO_THREADS, "B", 1)):
            self.put(self.base + rva, fmt, value)
        for name, option in general.OPTIONS.items():
            self.put(self.base + option.address, "I" if option.store == option.initializer else "d",
                     getattr(general.DEFAULT_PARAMETERS, name))
        target = self.reserve(0x40)
        self.put(target + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", target)
        for owner in self.owners:
            for block in self.vector(owner + 0x3e0):
                self.put(block + 0x90, "2I", 1, 0)

    def pass_entry(self, rva, vtable):
        state, result = self.reserve(0x80), self.reserve(8)
        self.put(state, "Q", self.base + vtable)
        self.put(result, "Q", 1)
        assert self.call(rva, state, result, self.context) == result and self.get(result, "Q") == (0,)


class LayoutDispatcher(PromotionDispatcher):
    def run_pass(self, vm, address, size, data):
        super().run_pass(vm, address, size, data)
        _, site = self.timeline[-1]
        if site in (REORDER, FIXUP):
            spec = self.sites[site]
            rva = spec["run_rva"]
            assert rva == (0x3307C0 if site == REORDER else FIX_BRANCHES)
            self.module.pass_entry(rva, spec["vtable_rva"])
            self.boundaries[site] = self.module.snapshot()


class GuardPathChecks:
    """Run the repaired branch destinations on x86-64 with the visited block order observable."""

    def __init__(self):
        self.assembly = [".text"]
        self.cases = []

    def add(self, original, fixed):
        blocks = {b.label: b for b in original.blocks}
        indices = {label: i for i, label in enumerate(blocks)}
        guards = {b.label: i for i, b in enumerate(b for b in original.blocks if len(b.successors) == 2)}
        if not guards:
            return
        name = f"guard_path_{len(self.cases)}"
        symbol = {label: f".L{name}_{i}" for label, i in indices.items()}
        code = {b.label: b.code for b in fixed.blocks}
        self.assembly.extend((f".globl {name}", f".type {name},@function", f"{name}:", "xor %eax,%eax"))
        assert fixed.layout[0] == original.entry and len(guards) < 16
        for label in fixed.layout:
            self.assembly.extend((symbol[label] + ":", "imulq $131,%rax,%rax", f"addq ${indices[label] + 1},%rax"))
            for row in code[label]:
                if row.opcode.startswith("JCC_"):
                    predicate = {4: "je", 5: "jne"}[row.operands[1][1]]
                    self.assembly.extend((f"testq ${1 << guards[label]},%rdi", f"{predicate} {symbol[row.operands[0][1]]}"))
                elif row.opcode in ("JMP_1", "JMP_4"):
                    self.assembly.append(f"jmp {symbol[row.operands[0][1]]}")
                elif row.opcode == "RET64":
                    self.assembly.append("ret")
        expected = []
        for unequal in range(1 << len(guards)):
            cursor, path, value = original.entry, [], 0
            while cursor is not None:
                assert cursor not in path, "Expected an acyclic promotion fixture"
                path.append(cursor)
                value = (value * 131 + indices[cursor] + 1) & ((1 << 64) - 1)
                b = blocks[cursor]
                if len(b.successors) == 2:
                    taken, fall = b.successors
                    assert (taken.kind, fall.kind) == (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)
                    branch = b.code[-1]
                    assert branch.opcode == "JCC_1" and branch.operands[1][1] == 5
                    cursor = taken.target if unequal & (1 << guards[cursor]) else fall.target
                else:
                    cursor = b.successors[0].target if b.successors else None
            expected.append(value)
        self.cases.append((name, expected))

    def execute(self):
        import ctypes
        import platform
        import subprocess
        from tempfile import TemporaryDirectory

        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise RuntimeError("Guard path checks require Linux x86-64")
        self.assembly.append('.section .note.GNU-stack,"",@progbits')
        with TemporaryDirectory() as temporary:
            src = Path(temporary) / "paths.S"
            library = src.with_suffix(".so")
            src.write_text("\n".join(self.assembly) + "\n")
            subprocess.run(["cc", "-shared", "-fPIC", "-o", library, src], check=True)
            compiled = ctypes.CDLL(str(library))
            for name, expected in self.cases:
                function = getattr(compiled, name)
                function.argtypes, function.restype = [ctypes.c_uint64], ctypes.c_uint64
                assert [function(i) for i in range(len(expected))] == expected, name
        return sum(len(expected) for _, expected in self.cases)


def audit(path):
    sha, dispatcher = prepare_dispatcher(path, dispatcher_type=LayoutDispatcher, module_type=NativeGuardedLayout)
    paths, totals, digest, examples = GuardPathChecks(), Counter(), hashlib.sha256(), {}
    cases = list(configurations())
    for pct in (0, 60, 99):
        for joined in (False, True):
            cases.append(("balanced", pct, False, {"DoReorder": 0}, True, joined, False, False))
    for args in cases:
        stats, witness, final = compare_setting(dispatcher, *args, with_block_layout=True)
        totals.update(stats)
        vm, stages = dispatcher.module, dispatcher.boundaries
        totals.update(vm.solvers)
        original = stages.get(INLINE, stages.get(ICP))
        if original is None:
            original = next(iter(stages.values()))
        fixed = stages[FIXUP]
        for owner, f in original.items():
            after = fixed[owner]
            paths.add(f, after)
            totals["reordered_functions"] += f.layout != after.layout
            before_blocks = {b.label: b for b in f.blocks}
            for b in after.blocks:
                before = before_blocks[b.label]
                if len(before.successors) == 2:
                    head = next(row for row in reversed(b.code) if row.opcode.startswith("JCC_"))
                    reverse = head.operands[1][1] != before.code[-1].operands[1][1]
                    extra = b.code[-1].opcode == "JMP_1"
                    totals.update(conditional_guards=1, reversed_guards=int(reverse), guards_with_trailing_jump=int(extra))
                elif before.code and before.code[-1].opcode == "JMP_1":
                    totals["existing_jumps_removed"] += not (b.code and b.code[-1].opcode == "JMP_1")
                    if b.code and b.code[-1].opcode == "JMP_1" and before.code[-1].location and not b.code[-1].location:
                        totals["existing_jumps_recreated"] += 1
            if f.layout != after.layout:
                ids = {b.label: i for i, b in enumerate(f.blocks)}
                name = "ExtTSP" if len(f.blocks) > 10 else "precise"
                if name not in examples:
                    examples[name] = dict(configuration=args, function=vm.owners.index(owner),
                                          before=[ids[b] for b in f.layout], after=[ids[b] for b in after.layout],
                                          fallback_blocks=[ids[b.label] for b in f.blocks if any(
                                              r.opcode in ("CALL64r", "CALL64m") and annotation_value(r, INDEX_TAG) is not None
                                              and annotation_value(r, CALL_PROFILE_TAG) is None for r in b.code)])
        digest.update(repr((args, witness, final, vm.solvers)).encode("ascii"))
    # Independently vary the physical positions after native promotion so the
    # full repair pass also sees guards adjacent to neither logical successor.
    vm = dispatcher.module
    for seed in range(16):
        vm.fixture("balanced", True)
        vm.cleanup(True)
        vm.cleanup(False)
        vm.promote(99, False, False)
        vm.inline(False)
        generator = random.Random(seed)
        for owner in vm.owners[:2]:
            order = list(vm.vector(owner + 0x410))
            tail = order[1:]
            generator.shuffle(tail)
            order[1:] = tail
            storage, = vm.get(owner + 0x410, "Q")
            vm.put(storage, f"{len(order)}Q", *order)
            for i, ptr in enumerate(order):
                vm.put(ptr + 0xa4, "I", i)
        before = vm.snapshot()
        vm.pass_entry(FIX_BRANCHES, dispatcher.sites[FIXUP]["vtable_rva"])
        after = vm.snapshot()
        assert after == {owner: fix_guarded_branches(f) for owner, f in before.items()}
        totals["permuted_layout_controls"] += 1
        for owner, f in before.items():
            repaired = after[owner]
            paths.add(f, repaired)
            for old, new in zip(f.blocks, repaired.blocks, strict=True):
                totals["extra_guard_jumps_in_controls"] += len(new.successors) == 2 and new.code[-1].opcode == "JMP_1"
                totals["jumps_removed_in_controls"] += bool(old.code and old.code[-1].opcode == "JMP_1"
                                                           and (not new.code or new.code[-1].opcode != "JMP_1"))
    assert totals["extra_guard_jumps_in_controls"] and totals["jumps_removed_in_controls"]
    totals["hardware_guard_paths"] = paths.execute()
    totals["guarded_functions_executed"] = len(paths.cases)
    return dict(sha256=sha, original_pass_entries={"reorder_blocks": "0x3307c0", "fixup_branches": "0x331480"},
                scope=["same five-function modules across call promotion, inlining, block order, fixups and both CFG cleanups",
                       "single-fragment ordinary direct and indirect call paths; other dispatcher workers return success",
                       "serial scheduler, original precise TSP and ExtTSP with their default parameters",
                       "compiled control-flow checks execute repaired predicates and physical jumps using supplied comparison outcomes and hash the visited blocks"],
                totals=dict(totals), results_sha256=digest.hexdigest(), witnesses=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
