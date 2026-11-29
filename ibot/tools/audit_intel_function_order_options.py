"""Replay Intel's function-order options, execution count sorting and writer placement."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
    UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import (
    CallGraph, FunctionPlacement, ProfiledFunction, assign_function_indices, execution_count_placement, function_emission_order,
)
from .audit_intel_block_order_options import BUFFER, EVENT, OPTION, SET_MODE, STREAM
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe, ORIGINAL_BASE
from .audit_intel_hfsort_placement import APPLIED, APPLY, CONTEXT, INVALID_INDEX, PASS
from .audit_intel_icp_call_candidates import HEAP, STACK, TLS
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_layout_modes import DEFAULT_FUNCTION_MODE, FUNCTION_DISPATCH, FUNCTION_MODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


FUNCTION_WORKER, RANKED, COMPAT = 0x3824B0, 0x3826E7, 0x381200
REGISTER, REGISTRATION_READY = 0x213BC0, 0x213E92
FUNCTION_OPTION = 0x220A788
PAD_OPTIONS, PAD_HEAD, PAD_TLS_ARRAY, PAD_EPOCH = 0x2223808, EVENT + 0x300, EVENT + 0x380, EVENT + 0x3A0
MODE_NAMES = ("none", "exec-count", "hfsort", "hfsort+", "cdsort", "pettis-hansen", "random", "user")
MODE_ENTRIES = (APPLY, 0x3825FB, 0x382721, 0, 0x38274F, 0x382D38, 0x382D4E, 0x382D6F)
WARNING = ((0x1F9DBF0, 0x39), (0x1FAA9A0, 0x30))
RANGES = {
    "construct_function_order_mode_labels": (REGISTER, REGISTRATION_READY),
    "replace_deprecated_hfsort_plus": (COMPAT, 0x3812EB),
    "select_mode_and_assign_execution_count_order": (FUNCTION_WORKER, 0x382721),
    "small_execution_count_sort": (0x385340, 0x3854CD),
    "buffered_execution_count_sort": (0x3854D0, 0x3855D2),
    "pad_function_option": (0x22B86D, 0x22B8A5),
}
SUPPORT = ((0x290D80, 0x290E1A), (0x37FEA0, 0x37FF50), (0x381350, 0x3813D0), (0x3859F0, 0x385E91),
           (0x3862C0, 0x38665E), (0x386CD0, 0x387228),
           (0x5509F0, 0x550A3E), (0x7E23E0, 0x7E2A78))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x3812CF], 0) == FUNCTION_MODE
    assert instructions[0x3812CF].operands[1].imm == 4
    assert image.get_string_at_rva(rip_target(instructions[0x22B86D], 1)) == b"pad-funcs"
    assert struct.unpack("<8I", read_rva(image, FUNCTION_DISPATCH, 32)) == MODE_ENTRIES
    for site, mnemonic, operands in (
        (0x381204, "cmp", "byte ptr [rdx], 3"), (0x382680, "call", "0x385340"),
        (0x3826C9, "call", "0x3854d0"), (0x3826F3, "cmp", "qword ptr [rdx + 0x1a8], -1"),
        (0x382701, "mov", "dword ptr [rdx + 0x290], eax"), (0x385396, "cmp", "byte ptr [rsi + 0xf9], 0"),
        (0x3853AF, "call", "0x7e23e0"), (0x3853ED, "jbe", "0x385407"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, stop - start)).hexdigest()
                                              for start, stop in SUPPORT},
                default_mode=DEFAULT_FUNCTION_MODE, mode_entries=MODE_ENTRIES,
                components=["layout-modes.json", "hfsort-placement.json", "function-emission-order.json"],
                synthetic_inputs=["decoded function records and profile counts", "empty pad-funcs option and initialized TLS",
                                  "warning stream buffer and option setter", "runtime allocation and byte copying"])


class FunctionOrderOptionsProbe(FunctionEmissionOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.image = image
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (STREAM, STREAM + 1),
                                         (FUNCTION_DISPATCH, FUNCTION_DISPATCH + 32)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((start, start + size) for start, size in WARNING),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(EVENT, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.machine.mem_map(PAD_OPTIONS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(FUNCTION_OPTION, "Q", OPTION)
        self.put(OPTION, "Q", OPTION + 0x20)
        self.put(OPTION + 0x30, "Q", SET_MODE)
        self.put(TLS + 0x10, "Q", STACK)
        self.put(TLS + 0x58, "Q", PAD_TLS_ARRAY)
        self.put(PAD_TLS_ARRAY, "Q", PAD_EPOCH)
        self.put(PAD_HEAD, "3QH", PAD_HEAD, PAD_HEAD, PAD_HEAD, 0x101)
        self.put(PAD_OPTIONS + 0x98, "3Q", PAD_HEAD, 0, 0)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)
        for site, handler in ((STREAM, self.open_warning), (SET_MODE, self.apply_mode)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_count_order, begin=RANKED, end=RANKED)

    def registered_modes(self):
        frame, stack = SP - 0x320, SP - 0x600
        for register, value in ((UC_X86_REG_RBP, frame), (UC_X86_REG_RSP, stack), (UC_X86_REG_RDI, 0)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(REGISTER, REGISTRATION_READY, count=512)
        assert self.machine.reg_read(UC_X86_REG_RIP) == REGISTRATION_READY
        rows = []
        for i in range(len(MODE_NAMES)):
            name, name_bytes, mode, description, description_bytes = self.get(frame + 0x130 + i * 40, "QQI4xQQ")
            rows.append(dict(mode=mode, name=read_rva(self.image, name, name_bytes).decode("ascii"),
                             description=read_rva(self.image, description, description_bytes).decode("ascii")))
        assert tuple((row["mode"], row["name"]) for row in rows) == tuple(enumerate(MODE_NAMES))
        return rows

    def open_warning(self, uc, address, size, data):
        self.warning_calls += 1
        uc.reg_write(UC_X86_REG_RAX, EVENT)

    def apply_mode(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == OPTION
        self.applied_modes.append(self.get(uc.reg_read(UC_X86_REG_RDX), "B")[0])

    def normalize_mode(self, mode):
        self.warning_calls, self.applied_modes = 0, []
        self.put(FUNCTION_MODE, "B", mode)
        self.put(EVENT + 0x18, "2Q", BUFFER + 0x100, BUFFER)
        self.invoke(COMPAT, 0, FUNCTION_MODE)
        result, = self.get(FUNCTION_MODE, "B")
        end, = self.get(EVENT + 0x20, "Q")
        warning = bytes(self.machine.mem_read(BUFFER, end - BUFFER)) if end != BUFFER else b""
        expected = b"".join(read_rva(self.image, start, size) for start, size in WARNING) if mode == 3 else b""
        assert (result, self.warning_calls, self.applied_modes, warning) == (
            (4, 1, [4], expected) if mode == 3 else (mode, 0, [], expected)
        )
        return result, warning.decode("ascii")

    def record_count_order(self, uc, address, size, data):
        start, end = uc.reg_read(UC_X86_REG_RDI), uc.reg_read(UC_X86_REG_RBX)
        self.ranked = tuple(self.get(self.get(row, "Q")[0] + 0x60, "Q")[0] for row in range(start, end, 8))

    def function_order(self, rows, deferred, mode):
        self.cursor, self.allocations = HEAP, {}
        functions = self.seed_functions(rows)
        placement = self.place_prepared_functions(functions, deferred, mode)
        assert not self.allocations
        return functions, placement

    def place_prepared_functions(self, functions, deferred, mode, *, instruction_limit=900_000):
        self.ranked, self.node_count, self.observed = None, 0, None
        for name, pointer in functions.items():
            self.put(pointer + 0xF9, "B", name in deferred)
        self.put(PASS + 0x10, "3Q", 0, 0, 0)
        self.put(CONTEXT + 0x424, "B", 0)
        self.put(FUNCTION_MODE, "B", mode)
        self.run_span(FUNCTION_WORKER, APPLIED, ((UC_X86_REG_RSP, SP - 8), (UC_X86_REG_RCX, PASS), (UC_X86_REG_RDX, 0),
                                               (UC_X86_REG_R8, CONTEXT)), instruction_limit=instruction_limit)
        assert self.get(CONTEXT + 0x424, "B") == (1,)
        indices = {name: self.get(ptr + 0x290, "I")[0] for name, ptr in functions.items()}
        return FunctionPlacement({name: None if index == INVALID_INDEX else index for name, index in indices.items()},
                                 *self.observed)


def compare(image):
    probe = FunctionOrderOptionsProbe(image)
    modes = probe.registered_modes()
    compatibility = tuple(probe.normalize_mode(i) for i in range(len(modes)))
    totals, digest = Counter(), hashlib.sha256()
    rng = Random(0x3825FB)
    for count, mode, writer_order, previous in product((0, 1, 8, 31, 32, 33, 64), (0, 1), (False, True), (False, True)):
        addresses = [ORIGINAL_BASE + 0x1000 + 0x80 * i for i in range(count)]
        rng.shuffle(addresses)
        rows = tuple(ProfiledFunction(address, rng.choice((None, 7, 21)) if previous else None,
                                     rng.choice((0, 1, 1, 7, 90, 1 << 63, None, UNKNOWN_COUNT)),
                                     rng.choice((1.0, 1.0, 0.5, float("nan")))) for address in addresses)
        deferred = {address for address in addresses if rng.randrange(4) == 0}
        records, placed = probe.function_order(rows, deferred, mode)
        if mode == 1:
            order, expected = execution_count_placement(rows, deferred)
            assert probe.ranked == order
        else:
            expected = assign_function_indices(CallGraph((), (), (), ()), (), (), rows)
            assert probe.ranked is None
        assert placed == expected
        emitted = probe.emit(records, deferred, writer_order)
        assert emitted == function_emission_order(placed.indices, deferred, reorder=writer_order)
        totals.update(function_maps=1, functions=count, writer_records=len(emitted.emitted),
                      count_order=mode == 1, buffered_sorts=mode == 1 and count > 32,
                      unknown_counts=sum(row.count in (None, UNKNOWN_COUNT) for row in rows), deferred_functions=len(deferred))
        digest.update(repr((placed, emitted)).encode("ascii"))
    return dict(modes=modes, compatibility=compatibility, totals=dict(totals), result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
