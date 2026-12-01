"""Replay Intel's addition-flattening threshold through the emitted counted loop."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore_loop import encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_vectorizer_count_source_types import BoundSourceProbe
from .audit_intel_vectorizer_driver_lowering import ADVANCE
from .audit_intel_vectorizer_latch_count_types import TYPE_RESOLVED
from .audit_intel_vectorizer_preheader_saves import SAMPLE_COUNTS, balanced_stack, execute_load_loop
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD, OPTIONS
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import MASK64, map_ranges


OPTION = "scev-addops-inline-threshold"
NAME, INITIALIZER, STORAGE, DEFAULT = OPTIONS[OPTION]
READ_LIMIT, FLATTEN = 0x4F2653, 0x4F2669
RANGES = {
    "register_option_and_set_default": (NAME, INITIALIZER + 10),
    "check_outer_and_inner_operand_counts": (0x4F264C, FLATTEN),
    "append_nested_operands_and_repeat": (FLATTEN, 0x4F26B0),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[NAME], 1)) == OPTION.encode()
    assert rip_target(instructions[INITIALIZER], 0) == rip_target(instructions[READ_LIMIT], 1) == STORAGE
    assert instructions[INITIALIZER].operands[1].imm == DEFAULT == 500
    for site, mnemonic, operands in ((0x4F265E, "cmp", "r8, rax"), (0x4F2661, "ja", "0x4f26b0"),
                                     (0x4F2663, "cmp", "qword ptr [rbx + 0x28], rax"),
                                     (0x4F2667, "ja", "0x4f26b0"), (0x4F26A1, "call", "0x2b6940")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands)
    return ranges


class TripCountProbe(BoundSourceProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((INITIALIZER, INITIALIZER + 10),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        section = image.get_section_by_rva(STORAGE)
        assert section.IMAGE_SCN_MEM_READ and section.IMAGE_SCN_MEM_WRITE and not section.IMAGE_SCN_MEM_EXECUTE
        self.machine.mem_protect(STORAGE & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        for site in (READ_LIMIT, FLATTEN):
            self.machine.hook_add(UC_HOOK_CODE, self.record_fold, begin=site, end=site)
        self.emitter = EmissionProbe(image)
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        self.decoder.detail = True

    def seed_arithmetic_defaults(self, zero_option=None):
        super().seed_arithmetic_defaults(zero_option)
        if self.limit == DEFAULT:
            saved = self.machine.context_save()
            self.put(STORAGE, "I", 0)
            self.machine.emu_start(INITIALIZER, INITIALIZER + 10, count=1)
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == INITIALIZER + 10
            self.machine.context_restore(saved)
        else:
            self.put(STORAGE, "I", self.limit)
        assert self.get(STORAGE, "I") == (self.limit,)

    def record_fold(self, machine, address, size, user_data):
        if address == READ_LIMIT:
            outer, = self.get(machine.reg_read(x86.UC_X86_REG_R12) + 8, "I")
            inner, = self.get(machine.reg_read(x86.UC_X86_REG_RBX) + 0x28, "Q")
            self.scans.append((outer, inner))
        else:
            self.flattened += 1

    def record_lowering(self, machine, address, size, user_data):
        super().record_lowering(machine, address, size, user_data)
        rax = self.register_ids["RAX"]
        phi, = (node for node in self.read_vector(self.lifted + 0xD0) if self.get(node + 0x110, "I") == (rax,))
        entry, step = (self.get(slot, "Q")[0] for slot in self.operand_slots(phi))
        assert self.get(self.operand_slots(step)[0], "Q") == (phi,)
        opcodes = [self.opcode_name(self.get(self.get(node + 0x38, "Q")[0], "I")[0]) for node in (entry, step)]
        assert opcodes == ["XOR64rr", "ADD64ri8"]

    def encode_function(self, function):
        self.repair_branches(function)
        blocks = self.pointer_vector(function + 0x3E0)
        assert blocks == self.pointer_vector(function + 0x410)
        graph = self.describe_graph(blocks, ())
        assert balanced_stack(graph)
        layout, decoded, raw = encode_graph(graph, self.emitter, self.decoder, self.opcodes)
        image = bytearray(b"\x90" * max(offset + len(body) for offset, body in zip(layout, raw, strict=True)))
        for offset, body in zip(layout, raw, strict=True):
            image[offset:offset + len(body)] = body
        return layout, decoded, raw, bytes(image)

    def emit(self, function, success):
        layout, decoded, raw, image = self.encode_function(function)
        packed = [i for block in decoded for i in block if i.mnemonic == "vmovdqu"]
        scalar = [i for block in decoded for i in block if i.mnemonic == "vmovss"]
        assert len(packed) == int(success) and len(scalar) == 1
        replays = []
        if success:
            counts = SAMPLE_COUNTS if self.source == "MOV64rr" else (16,)
            replays = [execute_load_loop(n, layout, decoded, raw) for n in counts]
        return dict(block_offsets=layout, code=image.hex(), scalar_load=scalar[0].address,
                    packed_load=packed[0].address if packed else None, memory_replays=replays)

    def prepare_source(self, source, bound, taken_exit):
        self.source, self.bound, self.limit = source, bound, DEFAULT
        self.load, self.has_entry = "VMOVSSrm", True
        self.seed_arithmetic_defaults()
        prefix = (self.row("MOV64rr", 0x104, "RBX", "RCX"), self.row("MOV64rr", 0x108, bound, "RDX"))
        *_, lifted = self.prepare_plan_loop("invariant_register", 4 if taken_exit else 5, taken_exit, 2, 1, "linear",
                                            entry_rows=prefix)
        function, = self.get(lifted + 0x190, "Q")
        source_graph = self.describe_graph(self.prepare_assembler(function), ())
        return source_graph, self.emit(function, False)

    def check(self, source, bound, taken_exit, limit, source_graph):
        self.source, self.limit = source, limit
        self.lookup_sources.clear()
        self.scans, self.flattened = [], 0
        function, before, graph = self.run_selected_loop(bound, taken_exit, 4 if taken_exit else 5)
        assert graph == source_graph
        expected = limit >= 2
        register = self.register_ids[bound]
        assert self.scans == [(2, 2)] and self.flattened == int(expected)
        assert self.predicates == [33] and self.counts == self.derived == [("add", (MASK64, ("register", bound)))]
        if expected:
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == ADVANCE
            assert self.results == [1] and self.invalidations == [1] and self.get(self.plan_cache + 8, "I") == (0,)
            assert self.materializations == [(register, False), (register, True)]
            assert not self.builder_calls and not self.lookup_sources
        else:
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == TYPE_RESOLVED
            assert not self.results and not self.materializations and self.lookup_sources == [register, 400]
            assert [(r["source"], r["immediate"], r["inferred_type_bits"]) for r in self.builder_calls] == [
                (register, -1, 64), (400, 1, None)]
            assert self.pointer_vector(function + 0x3E0) == before
            partial = self.describe_graph(before, ())
            assert partial[:1] + partial[2:] == graph[:1] + graph[2:]
            assert partial[1][1] == (*graph[1][1],
                                     Row("MOV64rr", 0, ((REGISTER, 400), (REGISTER, register))),
                                     Row("ADD64ri32", 0, ((REGISTER, 400), (REGISTER, 400), (IMMEDIATE, -1))))
        witness = dict(limit=limit, sum_operand_counts=self.scans, flattened=self.flattened,
                       loop_checks=len(self.gates), backedge_count=self.counts[0],
                       immediate_builder_calls=self.builder_calls.copy(), materializations=self.materializations.copy(),
                       stop_rva=self.machine.reg_read(x86.UC_X86_REG_RIP), worker_results=self.results.copy())
        return self.emit(function, True) if expected else None, witness


def compare(probe):
    totals, pairs = Counter(), []
    for source, bound, taken_exit in product(("MOV64rr", "MOV64ri32", "MOV64ri"), ("R8", "R10"), (False, True)):
        source_graph, original_image = probe.prepare_source(source, bound, taken_exit)
        cases, translated = [], None
        for limit in (0, 1, 2, DEFAULT):
            emitted, outcome = probe.check(source, bound, taken_exit, limit, source_graph)
            if emitted is not None:
                if translated is not None:
                    assert translated == emitted
                translated = emitted
            cases.append(outcome)
            totals.update(cases=1, returned_success=int(emitted is not None), original_default=int(limit == DEFAULT),
                          unresolved_lookup=int(emitted is None))
        pairs.append(dict(bound_register=bound, definition=source, taken_exit=taken_exit, source=original_image,
                          translated=translated, decisions=cases))
    totals["distinct_source_fixtures"] = len(pairs)
    return dict(totals=dict(totals), pairs=pairs)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  fixtures=["selected decoded latch-tested loops in the original driver",
                            "source counter recurrence, compiler types, arithmetic and count materialization from Intel",
                            "original option store for the default, three explicit threshold controls",
                            "native register assignment, branch repair and encoding, block placement and fixups from the replay"],
                  **compare(TripCountProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
