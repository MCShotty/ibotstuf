"""Replay the admitted caller through packed calls, restore paths, and branch repair."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_driver_lowering import ADVANCE, INVALIDATE_PLAN, LOWERED
from .audit_intel_vectorizer_final_helper import LOADS, SCANNED_CALLS, VectorizerFinalHelperProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


CODE = (0x345000, 0x841000)
RANGES = {
    "build_the_packed_caller_after_resolving_helpers": (SCANNED_CALLS, 0x346ADC),
    "invalidate_the_active_plan_after_lowering": (LOWERED, 0x347D90),
}
SAVED = ("RCX", "RDI", "RDX", "RSI", "R8", "R10")
CALL_LOCATIONS = (0x130, 0x131, 0x132)
PACKED_OPCODES = (
    "CALL64pcrel32", "CALL64pcrel32", "CALL64pcrel32", "VMOVDQUYrm", "VMULPSYrm", "VMOVAPSYrr", "PHI", "VSUBPSYrr",
    "VFMADD213PSYr", "VMULPSYrr", "VADDPSYrr", "VDIVPSYrr", "VCVTPS2DQYrr", "PHI", "ADD32ri", "ADD64ri32",
    "CMP32rr", "JCC_1",
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x346AC3, "call", "0x33cf80"), (0x347D87, "mov", "rcx, qword ptr [r13 + 0x28]"),
        (0x347D8B, "call", hex(INVALIDATE_PLAN)),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in CODE},
                fixtures=["admitted caller and original final helper from the prior replay",
                          "prior helper relink and count types plus the caller's virtual count type",
                          "native caller emission and the original branch repair worker"])


class VectorizerCallerEmissionProbe(VectorizerFinalHelperProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def record_invalidation(self, uc, address, size, data):
        cache = uc.reg_read(x86.UC_X86_REG_RCX)
        assert cache == self.active_plan and cache != self.plan_cache
        self.invalidations.append(self.get(cache + 8, "I")[0])

    def branches(self, rows, labels):
        branches = []
        for row in rows:
            if row.opcode not in ("JMP_1", "JCC_1"):
                continue
            kind, value = row.operands[0]
            assert kind == SYMBOL
            symbol, = self.get(value + 0x10, "Q")
            condition = None
            if row.opcode == "JCC_1":
                (kind, condition), = row.operands[1:]
                assert kind == IMMEDIATE
            branches.append((labels[symbol], condition))
        return tuple(branches)

    def calls(self, rows):
        locations, targets = [], []
        for row in rows:
            if row.opcode == "CALL64pcrel32":
                (kind, value), = row.operands
                assert kind == SYMBOL
                target, = self.get(value + 0x10, "Q")
                locations.append(row.location)
                targets.append(target)
        assert tuple(locations) == CALL_LOCATIONS and len(set(targets)) == 1
        return targets[0]

    def lower_caller(self, taken_exit, load, *, count_mode="typed"):
        self.check_final_helper(taken_exit, load, count_mode=count_mode)
        self.nested = False
        self.results, self.invalidations, self.materializations = [], [], []
        self.preheader_predecessors, self.stack_ops = [], []
        self.builder_calls.clear()
        source = self.pointer_vector(self.function + 0x3E0)
        self.preheader = source[1]
        source_rows = self.read_block_code(source[2])
        original_symbol = self.calls(source_rows)
        final_symbol, _ = self.registered_symbol(self.final_helper)
        self.active_plan, = self.get(self.state + 0x28, "Q")
        assert self.active_plan != self.plan_cache
        self.machine.ctl_flush_tb()
        self.machine.emu_start(SCANNED_CALLS, ADVANCE, count=12_000_000)
        stop = self.machine.reg_read(x86.UC_X86_REG_RIP)
        assert stop == ADVANCE and not self.locked, (taken_exit, load, hex(stop))
        assert self.results == [1] and self.invalidations == [1]
        assert self.get(self.active_plan + 8, "I") == (0,) and self.get(self.plan_cache + 8, "I") == (1,)
        if count_mode in ("relinked_default", "physical_counter_default"):
            saved, save_sites = SAVED[:4], (0x85240F, 0x8522D0)
            assert not self.preheader_predecessors and not self.builder_calls
            trip = self.register_ids["R10"]
            caller_blocks = 10
        else:
            saved, save_sites = SAVED, (0x85240F,)
            assert self.preheader_predecessors == [1]
            first, second = self.builder_calls
            assert first["source"] == self.register_ids["R10"] and first["inferred_type_bits"] == 64 and first["immediate"] == -1
            assert second["source"] == first["destination"] and second["fixture_type_bits"] == 64 and second["immediate"] == 1
            trip = second["destination"]
            caller_blocks = 9
        saves = [("save", site, register) for site in save_sites for register in saved]
        restores = [("restore", site, register) for site in (0x852D21, 0x852780) for register in reversed(saved)]
        assert self.stack_ops == [*saves, *restores]
        assert self.materializations == [(trip, False), (trip, True)]

        blocks = self.pointer_vector(self.function + 0x3E0)
        assert len(blocks) == caller_blocks and blocks[:4] == source
        assert self.read_block_code(blocks[2]) == source_rows
        packed = self.read_block_code(blocks[-1])
        assert self.calls(packed) == final_symbol and self.calls(packed) != original_symbol
        return blocks, original_symbol, final_symbol

    def check_caller(self, taken_exit, load):
        blocks, original_symbol, final_symbol = self.lower_caller(taken_exit, load)
        assert tuple(row.opcode for row in self.read_block_code(blocks[-1])) == PACKED_OPCODES
        self.repair_branches(self.function)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and not self.locked
        assert blocks == self.pointer_vector(self.function + 0x410)
        labels = {self.get(block + 0x70, "Q")[0]: i for i, block in enumerate(blocks)}
        indices = {block: i for i, block in enumerate(blocks)}
        edges = tuple(tuple(indices[target] for target in self.pointer_vector(block + 0x28)) for block in blocks)
        assert edges == ((1,), (6, 7), (2, 3), (), (6, 5), (3,), (2,), (8,), (4, 8))
        repaired = tuple(self.read_block_code(block) for block in blocks)
        branches = tuple(self.branches(rows, labels) for rows in repaired)
        assert branches == ((), ((6, 6), (7, None)), ((2, 5),), (), ((6, 5),), ((3, None),),
                            ((2, None),), (), ((4, 4), (8, None)))
        assert self.calls(repaired[2]) == original_symbol and self.calls(repaired[-1]) == final_symbol
        return dict(taken_exit=taken_exit, source_helper_load=load, scalar_call_locations=CALL_LOCATIONS,
                    packed_call_locations=CALL_LOCATIONS, packed_opcodes=PACKED_OPCODES, saved_registers=SAVED,
                    restore_paths=2, older_plan_count=1, active_plan_count=0, successors=edges, branches=branches)


def compare(probe):
    witnesses = [probe.check_caller(*args) for args in product((False, True), LOADS)]
    return dict(cases=len(witnesses), scalar_calls=sum(len(row["scalar_call_locations"]) for row in witnesses),
                redirected_calls=sum(len(row["packed_call_locations"]) for row in witnesses),
                repaired_branches=sum(len(branches) for row in witnesses for branches in row["branches"]), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCallerEmissionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
