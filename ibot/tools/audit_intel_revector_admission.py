"""Replay Intel's loop re-vectorization through block rewrites and its common dominator check."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_inline_candidates import RANGES as STACK_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_mispredict_restore_candidates import RANGES as DOMINATOR_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_block import RevectorBlockProbe, model_block, model_strides
from .audit_intel_vector_pairs import OPTIONS, RANGES as PAIR_RANGES, RE_OVERSIZE, RE_PAIR, REVECTOR
from .audit_intel_x86_shortening import BUILDER, RETURN, VTABLE, map_ranges


INSTALL_DOMINATORS, BUILD_DOMINATORS, LOOKUP_DOMINATOR = 0x29A280, 0x2B1810, 0x292080
WIDEN_VECTOR_BLOCK, PRUNE_REGISTER_COPIES, SCALE_DOMINATING_COMPARE = 0x395352, 0x395379, 0x395384
LATE_REWRITE = 0x395391
ERROR_STREAM, DUMP_BLOCK = 0x273BA0, 0x2C56C0
METHODS = ((0x448, 0x39E460), (0x3F8, 0x39E2C0), (0x400, 0x39E2E0), (0x340, 0x3A7980))
RANGES = {
    "select_and_rewrite_loop_pair": PAIR_RANGES["select_revector_loop_pair"],
    "allocate_dominator_tree": (INSTALL_DOMINATORS, 0x29A344),
    "look_up_dominator_node": DOMINATOR_RANGES["look_up_dominator_node"],
    "store_or_push_predicate": (0x39E460, 0x39E4CF),
    "push_opcode": STACK_RANGES["test_push_opcode"],
    "push_size": STACK_RANGES["push_size_switch"],
    "remove_redundant_register_copies": (0x395CF0, 0x39601F),
    "read_copy_registers": (0x3A7980, 0x3A79CB),
    "rewrite_compare_in_common_dominator": (0x3964D0, 0x3966F1),
    "diagnostic_stream_entry": (ERROR_STREAM, 0x273BA5),
    "diagnostic_block_dump_entry": (DUMP_BLOCK, 0x2C56EE),
}
TABLES = ((0x39E31C, 0x39E351), (0x3A79CC, 0x3A79FB))
DOMINATOR_FIXTURES = {
    "entry_parent": ((None, 0, 0), 0),
    "non_entry_parent": ((None, 0, 1, 1), 1),
    "uneven_depth_siblings": ((None, 0, 1, 1, 2), 1),
    "vector_dominates_scalar": ((None, 0, 1), None),
    "scalar_dominates_vector": ((None, 2, 0), None),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x395261, "call", "0x29a280"), (0x395294, "call", "0x292080"),
        (0x3952B3, "cmp", "dword ptr [rdi + 0x10], eax"),
        (0x3952C1, "mov", "rdi, qword ptr [rdi + 8]"),
        (0x395334, "call", "qword ptr [rax + 0x448]"),
        (WIDEN_VECTOR_BLOCK, "call", "0x395a40"), (0x395369, "call", "0x2c56c0"),
        (PRUNE_REGISTER_COPIES, "call", "0x395cf0"), (SCALE_DOMINATING_COMPARE, "call", "0x3964d0"),
        (0x39E4C3, "shr", "rax, 0x14"),
        (0x396565, "call", "qword ptr [rax + 0x160]"), (0x396576, "jne", "0x3966db"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS,
                tables={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                        for start, end in TABLES},
                fixtures=["decoded sibling loops and block counts", "dominator tree construction",
                          "diagnostic output sinks and runtime allocation"],
                successful_path_stops_before=LATE_REWRITE)


class RevectorAdmissionProbe(RevectorBlockProbe):
    stop_stage = LATE_REWRITE

    def __init__(self, image):
        super().__init__(image)
        code = tuple(span for name, span in RANGES.items() if not name.startswith("diagnostic_"))
        callbacks = ((BUILD_DOMINATORS, self.install_tree), (ERROR_STREAM, self.error_stream), (DUMP_BLOCK, self.note_dump))
        map_ranges(self.machine, image, (*code, *TABLES, *((site, site + 1) for site, _ in callbacks)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for site, callback in callbacks:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        for site in (WIDEN_VECTOR_BLOCK, PRUNE_REGISTER_COPIES, SCALE_DOMINATING_COMPARE, LATE_REWRITE):
            self.machine.hook_add(UC_HOOK_CODE, self.note_stage, begin=site, end=site)

    def install_tree(self, uc, address, size, data):
        tree = uc.reg_read(UC_X86_REG_RCX)
        assert self.get(tree + 0x38, "Q") == (self.owner,)
        nodes = tuple(self.reserve(0x50) for _ in self.blocks)
        for index, parent in enumerate(self.parents):
            depth = 0
            ancestor = parent
            while ancestor is not None:
                depth += 1
                ancestor = self.parents[ancestor]
            self.put(nodes[index], "QQI", self.blocks[index], 0 if parent is None else nodes[parent], depth)
        MispredictRegionProbe.seed_map(self, tree + 0x18, tuple(zip(self.blocks, nodes, strict=True)), 16)

    def note_result(self, uc, address, size, data):
        self.stages.append(address)

    def note_stage(self, uc, address, size, data):
        self.stages.append(address)
        if address == SCALE_DOMINATING_COMPARE:
            self.selected_dominator = self.blocks.index(uc.reg_read(UC_X86_REG_RCX))
        if address == self.stop_stage:
            uc.emu_stop()

    def error_stream(self, uc, address, size, data):
        self.stages.append(address)
        uc.reg_write(UC_X86_REG_RAX, 0)

    def note_dump(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.blocks[-2]
        assert uc.reg_read(UC_X86_REG_RDX) == 0
        self.stages.append(address)

    def replay(self, bodies, parents, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.stages, self.visits, self.selected_dominator = [], [], None
        self.parents = parents
        context, self.owner, self.state = (self.reserve(size) for size in (0x480, 0x500, 0x48))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(self.owner + 0xA0, "Q", context)
        self.blocks = tuple(self.reserve(0xD0) for _ in bodies)
        owned = self.reserve(len(self.blocks) * 8)
        self.put(owned, f"{len(self.blocks)}Q", *self.blocks)
        self.put(self.owner + 0x3E0, "Q2I", owned, len(self.blocks), len(self.blocks))
        vector, scalar = self.blocks[-2:]
        for block, rows in zip(self.blocks, bodies, strict=True):
            self.put(block + 0x68, "Q", self.owner)
            self.put(block + 0x98, "Q", 50_000 if block == vector else 500)
            self.write_block_code(block, rows, spare)
        children = tuple(self.make_loop((block,), ()) for block in (vector, scalar))
        loop = self.make_loop((vector, scalar), children)
        for name, (rva, _, _, default) in OPTIONS.items():
            self.put(rva, "B" if name.endswith("-alo") else "I", default)

        self.put(self.stack_pointer, "Q", RETURN)
        for register, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, self.state),
                                (UC_X86_REG_RDX, loop), (UC_X86_REG_R8, context)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(REVECTOR, RETURN, count=300_000)
        stop = self.machine.reg_read(UC_X86_REG_RIP)
        assert stop in (RETURN, self.stop_stage)
        self.status = self.machine.reg_read(UC_X86_REG_RAX) & 0xFF if stop == RETURN else None
        return tuple(self.read_block_code(block) for block in self.blocks)


def expected_replay(probe, rows, common, has_vector_store):
    expected = list(rows)
    stages = [RE_PAIR]
    visits = []
    selected = None
    if common is not None and has_vector_store:
        stages.append(WIDEN_VECTOR_BLOCK)
        (succeeded, output), visits = model_block(probe, rows[-2], model_strides(rows[-2]))
        expected[-2] = output
        if succeeded:
            selected = common
            stages.extend((PRUNE_REGISTER_COPIES, SCALE_DOMINATING_COMPARE))
            compare_opcodes = {"CMP32mi8", "CMP32ri8", "TEST64ri32"}
            compares = [index for index, row in enumerate(rows[common]) if row.opcode in compare_opcodes]
            if compares:
                index = compares[0]
                original = rows[common][index]
                changed = original
                if original.opcode != "TEST64ri32":
                    value = original.operands[-1][1]
                    changed = original._replace(operands=(*original.operands[:-1], (IMMEDIATE, 2 * value)))
                expected[common] = (*rows[common][:index], changed, *rows[common][index + 1:])
                visits.append((original.location, 0))
            if len(compares) <= 1:
                stages.append(LATE_REWRITE)
        else:
            stages.extend((RE_OVERSIZE, ERROR_STREAM, DUMP_BLOCK))
    return tuple(expected), stages, visits, selected


def compare(image):
    probe = RevectorAdmissionProbe(image)
    rax, rcx, eax = map(probe.register, ("RAX", "RCX", "EAX"))
    y0, y1, y2 = map(probe.register, ("YMM0", "YMM1", "YMM2"))
    x0, x1, x2 = map(probe.register, ("XMM0", "XMM1", "XMM2"))
    add = Row("ADD64ri8", 0, (rax, rax, (IMMEDIATE, 32)))
    overflow = add._replace(operands=(rax, rax, (IMMEDIATE, 64)))
    scalar = Row("VADDSSrr", 0, (x0, x1, x2))
    store = Row("VMOVUPSYmr", 0, (*probe.memory(1, 24), y2))
    scalar_store = Row("MOV64mr", 0, (*probe.memory(1, 24), rcx))
    load = Row("VADDPSYrm", 0, (y0, y1, *probe.memory(1, -72)))
    arithmetic = Row("VADDPSYrr", 0, (y0, y1, y2))
    compare = Row("CMP32ri8", 0, (eax, (IMMEDIATE, 64)))
    compare_mem = Row("CMP32mi8", 0, (*probe.memory(2, -24), (IMMEDIATE, 63)))
    test = Row("TEST64ri32", 0, (rax, (IMMEDIATE, 9)))
    cases = {
        "load_only": ((load, add), False),
        "arithmetic_only": ((arithmetic, add), False),
        "scalar_store": ((arithmetic, add, scalar_store), False),
        "vector_store": ((load, add, store), True),
        "store_before_arithmetic": ((store, arithmetic, add), True),
        "immediate_wrap": ((load, overflow, compare, store), True),
        "no_stride": ((load, store), True),
        "prefix_retained": ((load, overflow, Row("NOOP", 0), store), True),
    }
    preheaders = {"no_compare": (), "one_compare": (compare,), "two_compares": (compare, compare_mem),
                  "memory_compare": (compare_mem,), "test_only": (test,), "test_then_compare": (test, compare)}
    totals, samples = Counter(), {}
    for (relation, (parents, common)), (label, (vector, has_store)), (bounds, preheader), spare in product(
        DOMINATOR_FIXTURES.items(), cases.items(), preheaders.items(), (0, 8),
    ):
        preheaders_by_block = [()] * (len(parents) - 2)
        preheaders_by_block[common if common is not None else 0] = preheader
        rows = tuple(tuple(row._replace(location=0x4500 + block * 0x100 + index) for index, row in enumerate(body))
                     for block, body in enumerate((*preheaders_by_block, vector, (scalar,))))
        expected, stages, visits, selected = expected_replay(probe, rows, common, has_store)
        output = probe.replay(rows, parents, spare)
        assert probe.status == (None if LATE_REWRITE in stages else 0)
        assert (output, probe.stages, probe.visits, probe.selected_dominator) == (expected, stages, visits, selected), (
            relation, label, bounds, spare, probe.stages, stages, output, expected, probe.visits, visits)
        totals.update(loop_cases=1, reached_pairing=RE_PAIR in stages, block_rewrite_calls=WIDEN_VECTOR_BLOCK in stages,
                      late_stage=LATE_REWRITE in stages, diagnostic_dumps=DUMP_BLOCK in stages,
                      vector_block_changed=output[-2] != rows[-2],
                      compare_rejection=SCALE_DOMINATING_COMPARE in stages and LATE_REWRITE not in stages)
        if not spare and relation == "non_entry_parent" and bounds in ("one_compare", "two_compares", "test_then_compare"):
            example = dict(stages=[hex(site) for site in stages], common_dominator=selected,
                           vector_opcodes=[row.opcode for row in output[-2]],
                           compare_immediates=[row.operands[-1][1] for row in output[common]])
            if label == "immediate_wrap" and bounds == "one_compare":
                vector_and_preheader = (*output[-2], *output[common])
                emitted = [probe.emit(row) for row in vector_and_preheader]
                values = [decoded.operands[-1].imm for decoded, _ in emitted if decoded.mnemonic in ("add", "cmp")]
                assert values == [-128, -128, -128]
                example["emitted"] = [(decoded.mnemonic, decoded.op_str, raw) for decoded, raw in emitted]
            samples[f"{label}_{bounds}"] = example
    return dict(totals=dict(totals), samples=samples)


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
