"""Replay Intel's optional function and linker-section order writers."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R15, UC_X86_REG_RAX,
    UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.function_order import (
    CallGraph, ProfiledFunction, assign_function_indices, execution_count_placement, function_order_outputs,
)
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_function_order_file import FunctionOrderFileProbe
from .audit_intel_function_order_options import EVENT
from .audit_intel_hfsort_placement import APPLIED, CONTEXT
from .audit_intel_icp_call_candidates import RETURN
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_user_function_order import ERROR_RETURN, seed_primary_symbol_name
from .audit_intel_x86_shortening import map_ranges


ORDER_OUT, SECTIONS_OUT = 0x220A2C0, 0x220A9D0
PATHS = (b"functions.txt", b"places-for-local-object-sections.txt")
OPEN, CLOSE, SORTED = 0x384DD0, 0x384FA0, 0x3840B5
BUFFER, DESTRUCTOR = 0x60C0000, 0x60C0100
INFO_STREAM = EVENT + 0x600
RANGES = {
    "open_and_emit_function_and_section_orders": (APPLIED, 0x38467F),
    "stable_sort_functions_by_assigned_index": (0x3857C0, 0x3859E2),
    "sort_function_symbol_names": (0x386A10, 0x386AE6),
}
SUPPORT = ((0x385F30, 0x387F80), (0x3B8020, 0x3B8122))
STRINGS = ((0x1EDA734, 1), (0x1EE2B78, 7), (0x1EE33FC, 2), (0x1FA7520, 0x23), (0x1FA7548, 0x1F),
           (0x1FAA940, 0x12), (0x1FA5D98, 0x24), (0x1FA5DC0, 0x2A))
OPEN_ERRORS = (b"BOLT-ERROR: ordered functions file ", b"BOLT-ERROR: link sections file ")
SUCCESS = (b"BOLT-INFO: dumped function order to ", b"BOLT-INFO: dumped linker section order to ")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert (rip_target(instructions[APPLIED], 1), rip_target(instructions[0x383E81], 1)) == (ORDER_OUT, SECTIONS_OUT)
    for site, mnemonic, operands in (
        (0x383D7C, "call", hex(OPEN)), (0x38404E, "call", "0x3857c0"), (0x384097, "call", "0x3858e0"),
        (0x3840D2, "cmp", "dword ptr [rbx + 0x290], -1"), (0x3840DF, "cmp", "qword ptr [rbx + 0x288], 0"),
        (0x38420E, "call", "0x386a10"), (0x38425B, "call", "0x3b8020"), (0x384288, "call", "0x3b8020"),
        (0x3844FB, "call", hex(CLOSE)),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                             for start, end in SUPPORT},
                components=["function-order-file.json", "function-order-options.json", "user-function-order.json"],
                synthetic_inputs=["function symbol names and initial indices", "output stream open, write, close and destroy services",
                                  "runtime allocation and copying"])


class FunctionOrderOutputsProbe(FunctionOrderFileProbe):
    def __init__(self, image):
        super().__init__(image)
        services = ((OPEN, self.open_output), (CLOSE, self.close_output), (0x039250, self.write_c_string),
                    (0x094F30, self.write_bytes), (0x385030, self.write_character))
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((start, start + size) for start, size in STRINGS), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(BUFFER, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.put(BUFFER, "Q", DESTRUCTOR)
        for site, callback in (*services, (DESTRUCTOR, self.destroy_output)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_order, begin=SORTED, end=SORTED)

    def open_output(self, uc, address, size, data):
        stream, option, mode, protection = (uc.reg_read(reg) for reg in
                                             (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        assert (mode, protection) == (2, 0x40) and option in (ORDER_OUT, SECTIONS_OUT)
        assert self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "I") == (1,)
        kind = int(option == SECTIONS_OUT)
        assert self.get_string(option) == PATHS[kind]
        self.attempts.append(kind)
        if kind == self.fail:
            self.release(uc, address, size, data)
            uc.reg_write(UC_X86_REG_RAX, 0)
            return
        self.streams[stream] = kind
        self.put(stream, "Q", BUFFER)
        uc.reg_write(UC_X86_REG_RAX, stream)

    def close_output(self, uc, address, size, data):
        self.closed.append(self.streams[uc.reg_read(UC_X86_REG_RCX)])

    def destroy_output(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        assert uc.reg_read(UC_X86_REG_RDX) == 1
        self.destroyed_outputs.append(self.streams.pop(pointer))
        self.release(uc, address, size, data)

    def append(self, uc, payload):
        stream = uc.reg_read(UC_X86_REG_RCX)
        self.outputs[self.streams[stream]].extend(payload)
        uc.reg_write(UC_X86_REG_RAX, stream)

    def write_c_string(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RDX)
        text = bytearray()
        while byte := self.get(pointer + len(text), "B")[0]:
            text.append(byte)
            assert len(text) < 0x1000
        self.append(uc, text)

    def write_bytes(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_R8)
        self.append(uc, uc.mem_read(uc.reg_read(UC_X86_REG_RDX), length))

    def write_character(self, uc, address, size, data):
        self.append(uc, bytes((uc.reg_read(UC_X86_REG_RDX) & 0xFF,)))

    def record_order(self, uc, address, size, data):
        start, end = (uc.reg_read(reg) for reg in (UC_X86_REG_R15, UC_X86_REG_R12))
        self.sorted_output = tuple(self.get(self.get(pointer, "Q")[0] + 0x60, "Q")[0] for pointer in range(start, end, 8))

    def emit_order_files(self, rows, primary, aliases, plt, mode, requested, fail):
        functions, err = self.prepare_order(rows, (), aliases, {}, {}, 0)
        self.streams, self.outputs = {}, (bytearray(), bytearray())
        self.attempts, self.closed, self.destroyed_outputs = [], [], []
        self.fail, self.sorted_output = fail, None
        for address, function in functions.items():
            seed_primary_symbol_name(self, function, primary[address])
            self.put(function + 0x288, "Q", int(address in plt))
        buf = self.reserve(0x1000)
        self.put(INFO_STREAM + 0x18, "2Q", buf + 0x1000, buf)
        self.put(CONTEXT + 0x410, "Q", INFO_STREAM)
        for i, option in enumerate((ORDER_OUT, SECTIONS_OUT)):
            self.put_string(option, PATHS[i] if i in requested else b"")
        baseline = self.allocations.copy()
        self.put(SP - 8, "Q", RETURN)
        placement = self.place_prepared_functions(functions, (), mode)
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        self.put(frame - 0x10, "Q", ERROR_RETURN)
        self.put(ERROR_RETURN, "Q", 0xFFFFFFFFFFFFFFFF)
        self.machine.emu_start(APPLIED, RETURN, count=2_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) == ERROR_RETURN
        error, = self.get(ERROR_RETURN, "Q")
        if error:
            assert self.get(error + 8, "B") == (1,) and self.get_string(error + 0x10) == b""
            del self.allocations[error]
        assert self.allocations == baseline and not self.streams
        assert self.get(CONTEXT + 0x424, "B") == (1,)
        info_end, = self.get(INFO_STREAM + 0x20, "Q")
        err_end, = self.get(EVENT + 0x20, "Q")
        return placement, tuple(map(bytes, self.outputs)), bytes(self.machine.mem_read(buf, info_end - buf)), bytes(
            self.machine.mem_read(err, err_end - err)), bool(error)


def compare(image):
    probe = FunctionOrderOutputsProbe(image)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    rng = Random(0x3840B5)
    for count, mode in product((0, 9, 36, 62), (0, 1)):
        addresses = tuple(ORIGINAL_BASE + 0x1000 + i * 0x80 for i in range(count))
        rows = tuple(ProfiledFunction(address, rng.choice((None, None, 2, 5)), rng.choice((None, None, 0, 51)), 1.0)
                     for address in addresses)
        primary = {address: f"original_function_{i}".encode() for i, address in enumerate(addresses)}
        aliases = {address: (f"z{i}".encode(), b"shared/2", b"shared/1", b"nested/2/3", b"/3") for i, address in enumerate(addresses)}
        plt = {address for address in addresses if rng.randrange(5) == 0}
        expected = execution_count_placement(rows, ())[1] if mode == 1 else assign_function_indices(CallGraph((), (), (), ()), (), (), rows)
        formatted = function_order_outputs(expected.indices, primary, aliases, plt)
        for requested, fail in (((), None), ((0,), None), ((1,), None), ((0, 1), None), ((0, 1), 0), ((0, 1), 1)):
            placement, outputs, out_log, err_log, failed = probe.emit_order_files(rows, primary, aliases, plt, mode, requested, fail)
            assert placement == expected and failed == (fail is not None)
            assert outputs == tuple(data if i in requested and not failed else b"" for i, data in enumerate(formatted))
            assert out_log == b"".join(SUCCESS[i] + PATHS[i] + b"\n" for i in requested if not failed)
            assert err_log == (OPEN_ERRORS[fail] + PATHS[fail] + b" cannot be opened\n" if failed else b"")
            expected_attempts = [i for i in requested if not failed or i <= fail]
            assert probe.attempts == expected_attempts
            assert probe.destroyed_outputs == [i for i in reversed(expected_attempts) if i != fail]
            assert probe.closed == ([] if failed else expected_attempts)
            if requested and not failed:
                ordered = tuple(sorted(addresses, key=lambda addr: (expected.indices[addr] is None, expected.indices[addr] or 0, addr)))
                assert probe.sorted_output == ordered
            else:
                assert probe.sorted_output is None
            totals.update(runs=1, buffered_sorts=count > 32 and bool(requested) and not failed,
                          function_lines=outputs[0].count(b"\n"), section_lines=outputs[1].count(b"\n"), open_failures=failed)
            digest.update(repr((placement, requested, fail, outputs, out_log, err_log)).encode("ascii"))
            if count == 9 and requested == (0, 1) and not failed:
                examples.append(dict(mode=mode, functions=outputs[0].decode(), sections=outputs[1].decode()))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
    args.out.write_text(json.dumps(dict(sha256=digest, **observe(args.dll, image), comparison=compare(image)), indent=2) + "\n")


if __name__ == "__main__":
    main()
