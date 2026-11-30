"""Replay the complete raw profile routine on CFGs built from decoded x64 functions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.profile_records import U64_MAX
from .audit_intel_icp_call_candidates import HASH_SECRET
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_matching import RANGES as MATCH_RANGES
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profile_block_count_repair import FIX_BLOCK_COUNTS, INFER_FALL_THROUGHS, NATIVE_RANGES as COUNT_RANGES
from .audit_intel_profile_branch_cleanup import METHODS, RANGES as CLEANUP_RANGES
from .audit_intel_profile_conditional_tail import RANGES as TAIL_RANGES
from .audit_intel_profile_conditional_tail_layout import RANGES as TAIL_LAYOUT_RANGES
from .audit_intel_profile_count_initialization import ENTRY_FLOOR, ONE
from .audit_intel_profile_fall_through import DIRECT, DIRECT_DESC, RANGES as INFER_RANGES
from .audit_intel_profile_finalizer_pipeline import RANGES as FINAL_RANGES
from .audit_intel_profile_function_walk import ENTRY as COUNT_WORKER
from .audit_intel_profile_nop_flow import LOCK, NOP_NAME, RANGES as NOP_RANGES, UNLOCK
from .audit_intel_profile_offset_cleanup import (
    ENABLE_BAT, ENTRY as FINALIZER, INSTRUMENT, KEEP_OFFSET, NATIVE_RANGES as OFFSET_RANGES, PHASES,
)
from .audit_intel_raw_branch_pairs import ATTACH_FUNCTIONS
from .audit_intel_secondary_entry_cfg import CASES
from .audit_intel_secondary_entry_normalization import NOP_ENTRY, ProfileNormalizationProbe
from .audit_intel_secondary_entry_ordinals import ORDINAL
from .audit_intel_secondary_entry_profiles import POST_RAW, profile_records
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


AFTER_COUNTS = 0x1751EE
RANGES = {
    "enter_raw_mode_and_write_cfg_edges": (ATTACH_FUNCTIONS, 0x173E7C),
    "walk_instructions_update_counts_and_finalize": (COUNT_WORKER, 0x172014),
    "complete_raw_profile_after_edges": (POST_RAW, 0x17546D),
    **FINAL_RANGES,
    **CLEANUP_RANGES,
    **COUNT_RANGES,
    **INFER_RANGES,
    **OFFSET_RANGES,
    **NOP_RANGES,
    "read_block_parent_state": MATCH_RANGES["get_block_parent_state"],
    "scan_for_conditional_tails": TAIL_RANGES["outline_conditional_tail_before_adoption"],
    **TAIL_LAYOUT_RANGES,
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x173A8B, "0x173e7c"), (0x173ADE, hex(POST_RAW)), (0x1751E9, hex(COUNT_WORKER)),
        (0x171A07, "word ptr [rdx + 0x1e8], 1"), (0x171A10, "dword ptr [rdx + 0x1d8], 0x3f800000"),
        (0x171E24, hex(FINALIZER)), (0x2A573B, hex(PHASES[0])), (0x2A5743, hex(PHASES[1])),
        (0x2A574B, hex(PHASES[2])), (0x5786BE, "0x577f10"), (0x175243, "dword ptr [rcx + 0x30], 0"),
    ):
        assert code[site].op_str == operands, hex(site)
    assert code[0x17546C].mnemonic == "ret"
    return ranges


class FinalProfileProbe(ProfileNormalizationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (LOCK, LOCK + 1), (UNLOCK, UNLOCK + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((ONE, ONE + 4), (NOP_NAME, NOP_NAME + 4), (HASH_SECRET, HASH_SECRET + 0xC0)),
                   UC_PROT_READ, reuse_pages=True)
        for table, slot, target in (*METHODS, (VTABLE, 0x38, DIRECT), (ANALYSIS_VTABLE, 0x28, DIRECT_DESC)):
            self.put(table + slot, "Q", target)
        for address in (LOCK, UNLOCK):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, self.registry_lock, begin=address, end=address)
        settings = ((ENABLE_BAT, 0), (KEEP_OFFSET, 0), (INSTRUMENT, 0), (ENTRY_FLOOR, 0),
                    (FIX_BLOCK_COUNTS, 1), (INFER_FALL_THROUGHS, 0))
        for address, value in settings:
            if not any(start <= address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            self.put(address, "B", value)
        for site in (POST_RAW, COUNT_WORKER, FINALIZER, *PHASES, AFTER_COUNTS):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_stage, begin=site, end=site)

    def registry_lock(self, vm, address, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == BUILDER + 0x198
        assert self.locked == (address == UNLOCK)
        self.locked = address == LOCK

    def state(self):
        owner = self.active_owner
        rows, retired = self.snapshot(owner)
        function_count, quality_bits = self.get(owner + 0x1A8, "QI")
        blocks = self.vector(owner + 0x3E0)
        offsets = []
        for block in blocks:
            begin, end = self.get(block, "2Q")
            offsets.append([next((value & 0xFFFFFFFF for kind, value in self.instruction(p)[3]
                                  if kind == IMMEDIATE and value >> 56 == 6), None) for p in range(begin, end, 32)])
        return dict(function_count=function_count, quality_bits=quality_bits, profile_flags=self.get(owner + 0x1C0, "H")[0],
                    block_counts=[self.get(b + 0x98, "Q")[0] for b in blocks], blocks=rows, offsets=offsets, retired=retired)

    def observe_stage(self, vm, site, _size, _data):
        self.visited.append(site)
        if site == POST_RAW:
            self.check_raw_edges(*self.raw_inputs)
        if site in (FINALIZER, *PHASES):
            assert vm.reg_read(x86.UC_X86_REG_RCX) == self.active_owner
        if site in (POST_RAW, FINALIZER, AFTER_COUNTS):
            self.stages[site] = self.state()

    def configure_finalizer(self, engine, infer):
        # Enable the final per-function metadata lookup with an empty directory.
        options, = self.get(OPTIONS_GLOBAL, "Q")
        setting, package, metadata, directory = (self.reserve(n) for n in (0x38, 0x1A8, 0x10, 0x28))
        put_address_tree(self, directory, ())
        self.put(metadata, "2Q", directory, 0)
        self.put(package + 0x198, "Q", metadata)
        self.put(engine + 0x288, "Q", package)
        self.put(options + 0x358, "Q", setting)
        self.put(setting + 0x30, "I", 1)
        self.put(INFER_FALL_THROUGHS, "B", infer)

    def run_profile(self, decoder, registers, disassembly, case, start, requested, variant, infer):
        owner, partition, graph, entries = self.build_graph(decoder, registers, disassembly, case, start, requested)
        self.active_owner, self.visited, self.stages, self.locked = owner, [], {}, False
        self.prepare_normalizer(owner)
        # Only this function has a completed CFG. Keep its original tree node and block pointers throughout profiling.
        head, node = self.reserve(0x28), owner - 0x28
        self.put(head, "3QH", node, node, node, 0x101)
        self.put(node, "3QH", head, head, head, 0)
        self.put(BC + 0xB0, "Q", head)
        self.put(owner + 0x1A8, "Q", U64_MAX)
        self.put(owner + 0x2D0, "Q2I", owner + 0x2E0, 0, 0)
        records = profile_records(disassembly, case[1], start, case[2][0],
                                  "entries_and_edges" if variant == "high_entry" else variant,
                                  primary_count=73 if variant == "high_entry" else 23)
        engine, outgoing, incoming = self.prepare_attachment(start, len(case[1]), records)
        self.raw_inputs = owner, start, partition, graph, outgoing
        self.configure_finalizer(engine, infer)
        self.call(ATTACH_FUNCTIONS, ((x86.UC_X86_REG_RCX, engine),), count=350_000)
        assert self.visited == [POST_RAW, COUNT_WORKER, FINALIZER, *PHASES, AFTER_COUNTS] and not self.locked
        assert self.state() == self.stages[AFTER_COUNTS]
        hits = incoming.get(start, {})
        entry_samples = sum(n for n, _ in hits.values()) if hits else U64_MAX
        function_samples = sum(n for src, (n, _) in hits.items() if not start <= src < start + len(case[1]))
        raw, counted = self.stages[POST_RAW], self.stages[FINALIZER]
        assert raw["block_counts"] == [U64_MAX] * len(graph) and raw["function_count"] == U64_MAX
        assert counted == {**raw, "function_count": function_samples, "quality_bits": 0x3F800000, "profile_flags": 1,
                           "block_counts": [entry_samples, *([U64_MAX] * (len(graph) - 1))]}
        stats = self.normalize_native(owner, case == NOP_ENTRY)
        for offset, ordinal in entries.items():
            assert self.invoke(ORDINAL, owner, self.labels[owner, offset][1]) == ordinal
        return dict(raw=self.stages[POST_RAW], before_finalizer=self.stages[FINALIZER], finalized=self.stages[AFTER_COUNTS],
                    normalized=self.state(), stats=stats)


def check_finalizer(result, infer):
    counted = result["before_finalizer"]
    rows = counted["blocks"]
    counts = {row["start"]: (0 if value == U64_MAX else value)
              for row, value in zip(rows, counted["block_counts"], strict=True)}
    for row in rows:
        for dst, weight, _ in row["successors"]:
            if dst:
                counts[dst] += weight
    for row in rows:
        src = row["start"]
        for dst, weight, _ in row["successors"]:
            counts[src] = max(counts[src], weight)
            counts[dst] = max(counts[dst], weight)
    repaired = []
    for row in rows:
        edges = row["successors"].copy()
        if infer and edges and edges[-1][1] == 0 and row["code"][-1] not in ("JMP_1", "JMP_4"):
            dst = edges[-1][0]
            residual = max(0, counts[row["start"]] - sum(weight for _, weight, _ in edges))
            edges[-1] = (dst, residual, U64_MAX)
            counts[dst] += residual
        repaired.append({**row, "successors": edges})
    offsets = [[None] * (len(block) - 1) + block[-1:] for block in counted["offsets"]]
    assert result["finalized"] == {**counted, "blocks": repaired, "block_counts": list(counts.values()), "offsets": offsets}


def check_normalizer(result, case, requested):
    finalized = result["finalized"]
    blocks, counts, offsets = (finalized[key].copy() for key in ("blocks", "block_counts", "offsets"))
    retired = []
    if case == CASES[-1]:
        first = blocks[0]
        (dst, taken, _), (other, fall, _) = first["successors"]
        assert dst == other
        blocks[0] = {**first, "code": [], "successors": [(dst, taken + fall, 0)]}
        offsets[0] = []
    if case == NOP_ENTRY:
        entry, padding, target = blocks
        if padding["start"] in requested:
            blocks[1] = {**padding, "code": []}
            offsets[1] = []
        else:
            retired = [padding["start"]]
            _, weight, misses = entry["successors"][0]
            blocks = [{**entry, "successors": [(target["start"], weight, misses)]}, {**target, "predecessors": [entry["start"]]}]
            del counts[1]
            del offsets[1]
    assert result["stats"] == (int(case == NOP_ENTRY), len(retired), int(case == CASES[-1]))
    assert result["normalized"] == {**finalized, "blocks": blocks, "block_counts": counts, "offsets": offsets, "retired": retired}


def compare(image):
    probe, decoder = FinalProfileProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    variants = ("empty", "secondary_only", "edges_only", "entries_and_edges", "unknown_misses", "high_entry")
    for case in (CASES[-1], CASES[1], CASES[3], NOP_ENTRY):
        name, body, offsets, _ = case
        for start, requested, variant, infer in product((NORMAL, FRAGMENT), ((), (offsets[0],)), variants, (False, True)):
            result = probe.run_profile(decoder, registers, disassembly, case, start, requested, variant, infer)
            check_finalizer(result, infer)
            check_normalizer(result, case, requested)
            totals.update(complete_raw_calls=1, native_finalizer_phases=len(PHASES), normalization_calls=1,
                          initial_blocks=len(result["raw"]["blocks"]), inferred_mode=int(infer),
                          duplicate_collapses=result["stats"][2], retired_blocks=len(result["normalized"]["retired"]))
            digest.update(repr((start, name, requested, variant, infer, result)).encode("ascii"))
            if start == NORMAL and requested and (variant == "entries_and_edges" or (variant == "high_entry" and case == CASES[-1])):
                record = dict(case=name, source=body.hex(), registered=requested, profile=variant, infer_fall_throughs=infer)
                for phase, state in result.items():
                    if phase != "stats":
                        record[phase] = dict(function_count=state["function_count"], block_counts=state["block_counts"],
                                             starts=[row["start"] for row in state["blocks"]],
                                             successor_target_count_miss=[row["successors"] for row in state["blocks"]])
                witnesses.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
                  components=["secondary-entry-normalization.json", "profile-finalizer-pipeline.json", "profile-block-count-repair.json"],
                  fixtures=["one graph from Intel's CFG builder in the profiling function tree, constructed native BTF0 branch records",
                            "raw-profile routine from entry to return including all three original finalizer phases",
                            "default count-repair options and explicit fall-through-inference override, empty exception directory",
                            "original normalizer invoked separately on the resulting objects, allocator and uncontended registry lock supplied"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
