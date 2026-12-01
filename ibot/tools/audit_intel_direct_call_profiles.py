"""Attach one native branch profile to a decoded caller and its primary or secondary callee."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.profile_records import U64_MAX
from .audit_intel_icp_call_candidates import HASH_NAME
from .audit_intel_icp_index_vector import CONTEXT, IMMEDIATE, SYMBOL
from .audit_intel_icp_jump_validation import BC, FUNCTION_TREE, RAW, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import RANGES as OWNER_RANGES
from .audit_intel_icp_profile_matching import COUNT_NAMES, NEW_METHODS, RANGES as MATCH_RANGES
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profile_block_count_repair import COUNT_NAME as REPAIR_COUNT_NAME
from .audit_intel_raw_branch_pairs import ATTACH_FUNCTIONS
from .audit_intel_secondary_entry_blocks import INSERT_LABEL, KEY
from .audit_intel_secondary_entry_cfg import CASES, expected_edges
from .audit_intel_secondary_entry_finalization import AFTER_COUNTS, COUNT_WORKER, FINALIZER, PHASES
from .audit_intel_secondary_entry_layout import ProfileLayoutProbe
from .audit_intel_secondary_entry_ordinals import ORDINAL
from .audit_intel_secondary_entry_profiles import MODULE_BASES, POST_RAW
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, map_ranges


CALLEE, CALLER = NORMAL, FRAGMENT
CALLEE_BODY = CASES[1][1]
COUNT_NAME = 0x1ED2745
COUNT_TAG = COUNT_NAMES[COUNT_NAME][0]
INTERN = 0x16D9A0
ALLOCATOR = 0x172950
STORE = MATCH_RANGES["store_count_annotation"][0]
RANGES = {
    "classify_sampled_transfer": MATCH_RANGES["match_profile_for_instruction"],
    "accumulate_sampled_direct_call": MATCH_RANGES["write_direct_and_conditional_tail_counts"],
    "sum_into_count_owner": MATCH_RANGES["store_count_annotation"],
    "read_registered_annotation": (INTERN, 0x16D9EC),
    "return_registered_tag": (0x16DC25, 0x16DC39),
    "lookup_annotation_allocator": (ALLOCATOR, 0x172A03),
    "append_count_operand": OWNER_RANGES["attach_annotation_operand"],
}


def sources(prefix, entry, callee_body=CALLEE_BODY):
    prologue = bytes.fromhex("48 89 c8") * prefix
    call_at = len(prologue)
    disp = CALLEE + entry - (CALLER + call_at + 5)
    return {CALLEE: callee_body, CALLER: prologue + b"\xe8" + struct.pack("<i", disp) + b"\xc3"}, call_at


def samples(call_at, entry, variant, external, caller_entries, taken_profile):
    callee, caller = (start - MODULE_BASES[0] for start in (CALLEE, CALLER))
    rows = [(1, 0, 0x1000, caller, caller_entries, 0), (1, 0, 0x2000, callee, external, 0),
            (0, 0, callee, callee + 6, *taken_profile)]
    weights = {"missing": (), "zero": ((0, 0),), "sampled": ((5, 1), (12, 2)), "above_entry": ((85, 1), (12, 2))}[variant]
    rows.extend((0, 0, caller + call_at, callee + entry, n, miss) for n, miss in weights)
    return rows


class ModuleProfileProbe(ProfileLayoutProbe):
    def __init__(self, image):
        super().__init__(image)
        spans = (*RANGES.values(), *MATCH_RANGES.values())
        map_ranges(self.machine, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COUNT_NAME, COUNT_NAME + 6), (REPAIR_COUNT_NAME, REPAIR_COUNT_NAME + 6)), UC_PROT_READ, reuse_pages=True)
        for table, slot, target in NEW_METHODS:
            self.put(table + slot, "Q", target)
        self.machine.hook_add(UC_HOOK_CODE, self.note_store, begin=STORE, end=STORE)

    def note_store(self, vm, _site, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RDX) == self.call_instruction
        assert vm.reg_read(x86.UC_X86_REG_R8) == COUNT_NAME
        self.stored.append(self.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x28, "Q")[0])

    def prepare_owners(self, bodies):
        self.seed_functions(False, False, True, label_offsets=(2, 6))
        # Retain the two decoded functions at the exact addresses used by the reference lookup.
        prior = self.functions
        head = FUNCTION_TREE + 0x500
        self.functions = put_address_tree(self, head, ((address, 0) for address in bodies), stride=0x500)
        assert all(prior[address] == owner for address, owner in self.functions.items())
        self.put(BC + 0xB0, "2Q", head, len(bodies))
        self.put(BC + 0x360, "Q", CONTEXT)
        self.owner = self.functions[CALLER]
        self.put(self.owner + 0x104, "B", 0)
        self.primary = {}
        self.local = {}
        for start, body in bodies.items():
            owner = self.functions[start]
            self.machine.mem_write(RAW + start - TABLE, body)
            self.put(owner + 0x68, "Q", len(body))
            tree, = self.get(owner + 0x2E0, "Q")
            put_address_tree(self, tree, ())
            self.put(owner + 0x2E8, "Q", 0)
            self.primary[start] = self.reserve(0x28)
            labels = {0: self.primary[start]}
            if start == CALLEE:
                labels.update((off, self.labels[owner, off][0]) for off in (2, 6))
            for off, symbol in labels.items():
                self.put(KEY, "I", off)
                self.put(self.invoke(INSERT_LABEL, owner + 0x2E0, KEY), "Q", symbol)
            assert self.read_tree(tree) == labels
            self.local[start] = labels

    def prepare_allocator(self):
        key, table, name = (self.reserve(n) for n in (16, 104, 24))
        self.put(key, "2Q", COUNT_NAME, 5)
        hashed = self.invoke(HASH_NAME, key, 0) & 0xFFFFFFFF
        self.put(name, "QI4x6s", 5, COUNT_TAG, b"Count")
        self.put(table + 8 * (hashed % 8), "Q", name)
        self.put(table + 72 + 4 * (hashed % 8), "I", hashed)
        self.put(BUILDER + 0x70, "Q4I", table, 8, 1, 0, 16)
        head, bucket, node, storage = (self.reserve(n) for n in (0x20, 0x10, 0xC0, 0x100))
        self.put(BUILDER + 0x10, "Q", head)
        self.put(BUILDER + 0x20, "Q", bucket)
        self.put(BUILDER + 0x38, "Q", 0)
        self.put(bucket, "2Q", node, node)
        self.put(node + 8, "QH", head, 0)
        self.put(node + 0x18 + 8, "2Q", storage, storage + 0x100)
        assert self.invoke(ALLOCATOR, BUILDER, 0) == node + 0x18

    def build_module(self, decoder, registers, disassembly, bodies, call_at, entry, registered, *, caller_heads=()):
        self.prepare_owners(bodies)
        caller = self.functions[CALLER]
        for offset in caller_heads:
            assert 0 < offset < len(bodies[CALLER]) and offset not in self.local[CALLER]
            symbol = self.reserve(0x28)
            self.put(KEY, "I", offset)
            self.put(self.invoke(INSERT_LABEL, caller + 0x2E0, KEY), "Q", symbol)
            self.local[CALLER][offset] = symbol
        callee = self.functions[CALLEE]
        self.created = []
        for off in registered:
            self.resolve_cross_reference(CALLEE + off)
        self.verify_queue(tuple(CALLEE + off for off in registered))
        self.drain()
        assert self.visits == [(callee, off) for off in registered] and not self.warnings and not self.created
        self.call_symbol = self.labels[callee, entry][1] if entry else self.primary[CALLEE]
        self.graphs = {}
        for start, body in bodies.items():
            owner, labels = self.functions[start], self.local[start]
            rows = self.prepare_rows(decoder, registers, owner, start, body, branch_labels=labels,
                                     call_symbols={CALLEE + entry: self.call_symbol}, expression_arena=self.reserve(0x800))
            self.seed_finalizer(owner, labels, rows)
            partition = self.partition(owner, labels, rows, True)
            requested = registered if start == CALLEE else ()
            graph, _ = self.finish(owner, body, requested, rows, partition, expected_edges(disassembly, body, start, partition))
            self.graphs[start] = partition, graph
            self.prepare_normalizer(owner)
            self.put(owner + 0x1A8, "Q", U64_MAX)
            self.put(owner + 0x2D0, "Q2I", owner + 0x2E0, 0, 0)
        ordinal = sorted(registered).index(entry) + 1 if entry else 0
        assert self.invoke(ORDINAL, callee, self.call_symbol) == ordinal
        self.call_instruction = self.find_call(caller, CALLER + call_at)
        _, _, actual_pc, operands = self.instruction(self.call_instruction)
        assert actual_pc == CALLER + call_at and operands[0][0] == SYMBOL
        assert self.get(operands[0][1] + 0x10, "Q") == (self.call_symbol,)
        transfer, = disassembly.disasm(bodies[CALLER][call_at:], actual_pc, count=1)
        assert transfer.mnemonic == "call" and transfer.operands[0].imm == CALLEE + entry

    def find_call(self, owner, pc):
        matches = []
        for b in self.vector(owner + 0x3E0):
            for p in range(*self.get(b, "2Q"), 32):
                opcode, _, location, _ = self.instruction(p)
                if opcode == "CALL64pcrel32" and location == pc:
                    matches.append(p)
        row, = matches
        return row

    def read_count(self):
        operands = self.instruction(self.call_instruction)[3]
        counts = [self.get((word & 0x00FFFFFFFFFFFFFF) + 8, "Q")[0] for kind, word in operands
                  if kind == IMMEDIATE and word >> 56 == COUNT_TAG]
        assert len(counts) <= 1
        return counts[0] if counts else None

    def observe_stage(self, vm, site, _size, _data):
        if site == POST_RAW:
            for start, (partition, graph) in self.graphs.items():
                self.check_raw_edges(self.functions[start], start, partition, graph, self.outgoing)
        if site in (FINALIZER, *PHASES):
            root = vm.reg_read(x86.UC_X86_REG_RCX)
            self.visited.append((site, self.get(root + 0x60, "Q")[0]))
        else:
            self.visited.append((site, None))

    def profile(self, decoder, registers, disassembly, prefix, entry, variant, external, infer, *,
                caller_entries=73, registered=None, taken_profile=(17, 3), callee_body=CALLEE_BODY, source_module=None):
        bodies, call_at = sources(prefix, entry, callee_body) if source_module is None else source_module
        if registered is None:
            registered = (entry,) if entry else ()
        self.build_module(decoder, registers, disassembly, bodies, call_at, entry, registered)
        records = samples(call_at, entry, variant, external, caller_entries, taken_profile)
        states, expected = self.apply_profile(bodies, call_at, records, infer)
        assert states[CALLER]["block_counts"] == [max(caller_entries, expected or 0)] and states[CALLEE]["function_count"] == external + (
            (expected or 0) if entry == 0 else 0)
        assert states[CALLEE]["blocks"][0]["successors"][0] == (6, *taken_profile)
        return bodies, call_at, states, expected

    def apply_profile(self, bodies, call_at, records, infer, *, remove_nops=False):
        self.prepare_allocator()
        extent = CALLER - CALLEE + len(bodies[CALLER])
        engine, self.outgoing, incoming = self.prepare_attachment(CALLEE, extent, records)
        self.configure_finalizer(engine, infer)
        self.visited, self.stored, self.locked = [], [], False
        self.call(ATTACH_FUNCTIONS, ((x86.UC_X86_REG_RCX, engine),), count=400_000)
        steps = [(site, addr) for addr in bodies for site in (FINALIZER, *PHASES)]
        assert self.visited == [(POST_RAW, None), (COUNT_WORKER, None), *steps, (AFTER_COUNTS, None)]
        assert not self.locked
        hits = self.outgoing.get(CALLER + call_at, {})
        expected = sum(n for n, _ in hits.values()) if hits else None
        assert self.stored == ([] if expected is None else [expected]) and self.read_count() == expected
        states = {}
        for start, body in bodies.items():
            self.active_owner = owner = self.functions[start]
            count = sum(n for source, (n, _) in incoming[start].items() if not start <= source < start + len(body))
            previous = self.state() if remove_nops else None
            if remove_nops:
                # An unexecuted block can lose its profile-offset annotation while retaining its decoder PC.
                erased = [r[2] - start for b in self.vector(owner + 0x3E0)
                          for p in range(*self.get(b, "2Q"), 32) if (r := self.instruction(p))[0] == "NOOP"]
            changed, removed_blocks, duplicates = self.normalize_native(owner, remove_nops)
            assert (removed_blocks, duplicates) == (0, 0)
            state = self.state()
            if remove_nops:
                offsets, blocks = [], []
                for block, locations in zip(previous["blocks"], previous["offsets"], strict=True):
                    rows = list(zip(block["code"], locations, strict=True))
                    offsets.append([loc for name, loc in rows if name != "NOOP"])
                    blocks.append(dict(block, code=[name for name, _ in rows if name != "NOOP"]))
                assert state == dict(previous, blocks=blocks, offsets=offsets) and changed == int(bool(erased))
                state["early_nop_removal"] = dict(changed_functions=changed, erased_offsets=erased)
                if start == CALLER:
                    self.call_instruction = self.find_call(owner, CALLER + call_at)
            else:
                assert changed == 0
            assert state["quality_bits"] == 0x3F800000 and state["profile_flags"] == 1 and state["function_count"] == count
            states[start] = state
        assert self.read_count() == expected
        return states, expected


def compare(image):
    probe, decoder = ModuleProfileProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for prefix, entry, variant, external, infer in product((1, 2), (0, 2, 6), ("missing", "zero", "sampled", "above_entry"), (23, 180), (False, True)):
        bodies, call_at, states, count = probe.profile(decoder, registers, disassembly, prefix, entry, variant, external, infer)
        record = dict(source=bodies[CALLER].hex(), callee=bodies[CALLEE].hex(), call_offset=call_at, target_entry=entry,
                      samples=variant, other_callee_entries=external, infer_fall_throughs=infer, call_annotation=count,
                      function_counts=[states[a]["function_count"] for a in bodies], block_counts=[states[a]["block_counts"] for a in bodies],
                      callee_edges=states[CALLEE]["blocks"][0]["successors"])
        totals.update(modules=1, native_cfgs=2, native_finalizer_phases=6, primary_calls=int(entry == 0),
                      secondary_calls=int(entry != 0), count_owners=len(probe.stored))
        digest.update(repr(record).encode("ascii"))
        if prefix == 1 and external == 23 and not infer:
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
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, operand in ((0x170B1A, hex(STORE)), (0x172F81, hex(ALLOCATOR)), (0x172FF4, "qword ptr [r14], rax")):
        assert code[site].op_str == operand
    result = dict(sha256=digest, ranges=ranges, components=["secondary-entry-finalization.json", "package-transfer-profiles.json"],
                  fixtures=["two constructed x64 functions sharing one native function tree and one BTF0 profile",
                            "decoded rows adapted to MC instructions, supplied primary symbols and native registration of secondary entries",
                            "Count name tag and preallocated annotation arena supplied; original allocator lookup and Count write"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
