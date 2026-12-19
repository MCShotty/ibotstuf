"""Replay Intel's explicit function order reader on an emulated byte stream."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_order import ProfiledFunction, function_emission_order, function_order_lines, user_function_placement
from .audit_intel_function_padding import SMALL_VECTOR_STREAM, FunctionPaddingProbe
from .audit_intel_hfsort_placement import CONTEXT, INVALID_INDEX, PASS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_translation_file import TranslationFileProbe
from .audit_intel_user_function_order import (
    ERROR_RETURN, FUNCTION_WORKER, READ_ORDER, UserFunctionOrderProbe, cases as user_cases, expected_warnings,
)
from .audit_intel_x86_shortening import map_ranges


OPEN, GETLINE, LINE_READY = 0x0D4E90, 0x17F370, 0x384935
OPTION, FILE_NAME = 0x220ABC8, b"function-order-fixture.txt"
ERROR_PREFIX, ERROR_SUFFIX = 0x1FA1AC8, 0x1F9D468
FIXTURE = 0x60A0000
STREAM_LAYOUT, LOCALE, FACET, BUFFER = (FIXTURE + offset for offset in (0, 0x30, 0x60, 0x80))
FACET_TABLE, BUFFER_TABLE, SOURCE = (FIXTURE + offset for offset in (0x100, 0x180, 0x1000))
KEEP, RELEASE, WIDEN, PEEK, TAKE = (FIXTURE + offset for offset in (0x200, 0x210, 0x220, 0x230, 0x240))
IOS_OFFSET = 0xB0
RANGES = {
    "read_function_order_lines": (READ_ORDER, 0x384A70),
    "read_until_widened_delimiter_or_eof": (GETLINE, 0x17F62D),
    "prepare_istream_sentry": (0x07E850, 0x07EB3F),
    "format_fatal_read_error": (0x2F6F10, 0x2F6F81),
    "grow_function_order_string_vector": (0x332C50, 0x332DDD),
}
SUPPORT = ((0x034B60, 0x034CD1), (0x0360F0, 0x0361BA), (0x273F50, 0x273FC0), (0x275380, 0x27545A),
           (0x2C0000, 0x2C0110), (0x2C0111, 0x2C2C5D), (0x56FAF0, 0x56FFD2))
DATA = ((0x1753750, 0x1753760), SMALL_VECTOR_STREAM, (ERROR_PREFIX, ERROR_PREFIX + 25), (ERROR_SUFFIX, ERROR_SUFFIX + 19))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x384797], 1) == OPTION
    assert rip_target(instructions[0x3847CB], 1) == ERROR_SUFFIX
    assert rip_target(instructions[0x3847E6], 1) == ERROR_PREFIX
    for site, mnemonic, operands in (
        (0x3847B2, "call", hex(OPEN)), (0x3848F4, "mov", "dl, 0xa"), (0x384930, "call", hex(GETLINE)),
        (0x38493C, "test", "byte ptr [rdx + rax + 0x10], 6"), (0x384973, "call", "0x332c50"),
        (0x17F437, "je", "0x17f50d"), (0x17F43F, "je", "0x17f514"), (0x384830, "call", "0x2f6f10"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                             for start, end in (*SUPPORT, *DATA)},
                components=["user-function-order.json", "function-padding.json", "function-emission-order.json"],
                synthetic_inputs=["decoded byte stream and option path", "ifstream open and destruction, locale and buffer refill",
                                  "runtime allocation and copying"])


class FunctionOrderFileProbe(UserFunctionOrderProbe):
    native_file_reader = True
    get_string = TranslationFileProbe.get_string
    strlen = FunctionPaddingProbe.strlen

    def __init__(self, image):
        super().__init__(image)
        services = ((OPEN, self.open), (0x0563B0, self.close), (0x03E160, self.locale_facet), (0x3B41B0, self.destroy))
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for address in range(*SMALL_VECTOR_STREAM, 8):
            pointer, = self.get(address, "Q")
            self.put(address, "Q", pointer - image.OPTIONAL_HEADER.ImageBase)
        self.machine.mem_map(FIXTURE, 0x4000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        for site, callback in (*services, (KEEP, None), (RELEASE, self.no_delete), (WIDEN, self.widen),
                               (PEEK, self.peek), (TAKE, self.take)):
            self.machine.mem_write(site, b"\xc3")
            if callback is not None:
                self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.put(STREAM_LAYOUT + 4, "i", IOS_OFFSET)
        self.put(LOCALE + 8, "Q", FACET)
        self.put(FACET, "Q", FACET_TABLE)
        self.put(FACET_TABLE + 8, "2Q", KEEP, RELEASE)
        self.put(FACET_TABLE + 0x40, "Q", WIDEN)
        self.put(BUFFER, "Q", BUFFER_TABLE)
        self.put(BUFFER + 0x38, "Q", BUFFER + 0x60)
        self.put(BUFFER + 0x50, "Q", BUFFER + 0x68)
        self.put(BUFFER_TABLE + 8, "2Q", KEEP, KEEP)
        self.put(BUFFER_TABLE + 0x30, "2Q", PEEK, TAKE)
        self.machine.hook_add(UC_HOOK_CODE, self.line_ready, begin=LINE_READY, end=LINE_READY)

    def open(self, uc, address, size, data):
        pointer, option, mode, protection = (uc.reg_read(reg) for reg in
                                             (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        assert option == OPTION and self.get_string(option) == FILE_NAME
        assert (mode, protection) == (1, 0x40) and self.opened is None
        self.opened = pointer
        self.put(pointer, "Q", STREAM_LAYOUT)
        self.put(pointer + IOS_OFFSET + 0x10, "2I", self.open_state, 0)
        self.put(pointer + IOS_OFFSET + 0x40, "3Q", LOCALE, BUFFER, 0)
        self.put(BUFFER + 0x60, "QI", 0, 0)
        uc.reg_write(UC_X86_REG_RAX, pointer)

    def close(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.opened + 0x10
        self.closed += 1

    def locale_facet(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, FACET)

    def no_delete(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FACET
        uc.reg_write(UC_X86_REG_RAX, 0)

    def widen(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FACET
        uc.reg_write(UC_X86_REG_RAX, uc.reg_read(UC_X86_REG_RDX) & 0xFF)

    def destroy(self, uc, address, size, data):
        self.destroyed += 1

    def refill(self, uc, consume):
        assert uc.reg_read(UC_X86_REG_RCX) == BUFFER and self.get(BUFFER + 0x68, "I") == (0,)
        if self.loaded == len(self.source):
            uc.reg_write(UC_X86_REG_RAX, 0xFFFFFFFF)
            return
        first = self.loaded
        self.loaded = min(first + self.chunk, len(self.source))
        self.put(BUFFER + 0x60, "QI", SOURCE + first + consume, self.loaded - first - consume)
        uc.reg_write(UC_X86_REG_RAX, self.source[first])
        self.refills += 1

    def peek(self, uc, address, size, data):
        self.refill(uc, 0)

    def take(self, uc, address, size, data):
        self.refill(uc, 1)

    def line_ready(self, uc, address, size, data):
        stream = uc.reg_read(UC_X86_REG_RAX)
        assert stream == self.opened
        state, = self.get(stream + IOS_OFFSET + 0x10, "I")
        self.states.append(state)
        if not state & 6:
            self.lines.append(self.get_string(uc.reg_read(UC_X86_REG_RBP) + 0xF0))

    def prepare_stream(self, rows, source, names, symbols, resolved, verbosity, *, chunk, open_state=0):
        functions, stream = self.prepare_order(rows, (), names, symbols, resolved, verbosity)
        self.source, self.chunk, self.open_state = source, chunk, open_state
        self.opened, self.loaded, self.refills, self.closed, self.destroyed = None, 0, 0, 0, 0
        self.lines, self.states = [], []
        assert len(source) <= 0x3000
        if source:
            self.machine.mem_write(SOURCE, source)
        self.put_string(OPTION, FILE_NAME)
        return functions, stream

    def fail_open(self, rows, names, symbols, resolved, open_state):
        functions, _ = self.prepare_stream(rows, b"", names, symbols, resolved, 0, chunk=1, open_state=open_state)
        self.put(ERROR_RETURN, "Q", 0)
        before = self.allocations.copy()
        assert self.invoke(FUNCTION_WORKER, PASS, ERROR_RETURN, CONTEXT) == ERROR_RETURN
        error, = self.get(ERROR_RETURN, "Q")
        assert error in self.allocations and self.get(error + 8, "B") == (1,)
        message = self.get_string(error + 0x10)
        self.invoke(0x273C50, error + 0x10)
        del self.allocations[error]
        assert self.allocations == before and self.get(CONTEXT + 0x424, "B") == (0,)
        assert (self.closed, self.destroyed, self.lines, self.states, self.assignments) == (1, 1, [], [], [])
        for row in rows:
            assert self.get(functions[row.address] + 0x290, "I") == (INVALID_INDEX if row.index is None else row.index,)
        return message


def compare(image):
    probe = FunctionOrderFileProbe(image)
    addresses, lines, names, symbols, resolved = tuple(user_cases())[2]
    rows = tuple(ProfiledFunction(address, None, 12 if i % 2 else None, 1.0) for i, address in enumerate(addresses))
    joined = b"\n".join(lines)
    inputs = (b"", b"\n", b"\n\n", b"exact", b"exact\n", b"\nexact\n\nlocal", joined, joined + b"\n",
              b"exact\x00\nexact\r\nexact\x80\n\texact", b"X" * 96 + b"\nexact\n" + b"Y" * 139)
    digest, totals, examples = hashlib.sha256(), Counter(), []
    for source in inputs:
        order = function_order_lines(source)
        expected = user_function_placement(rows, order, names, symbols, resolved)
        for chunk in (1, 7, 256):
            functions, stream = probe.prepare_stream(rows, source, names, symbols, resolved, 1, chunk=chunk)
            placement, warnings = probe.place_prepared_order(functions, stream)
            assert tuple(probe.lines) == order and probe.states[-1] == 3
            assert tuple(probe.candidates) == expected.candidates and tuple(probe.assignments) == expected.assignments
            assert placement == expected.placement and warnings == expected_warnings(expected.diagnostics, 1)
            assert (probe.loaded, probe.closed, probe.destroyed) == (len(source), 1, 1)
            emitted = probe.emit(functions, (), True)
            assert emitted == function_emission_order(placement.indices, ())
            totals.update(runs=1, bytes_read=len(source), refills=probe.refills, lines=len(order), empty_lines=order.count(b""),
                          eof_after_line=probe.states.count(1), long_lines=sum(len(line) > 15 for line in order),
                          writer_records=len(emitted.emitted))
            digest.update(repr((order, probe.states, expected, emitted)).encode("ascii"))
            if chunk == 7 and len(source) < 36:
                examples.append(dict(stream_hex=source.hex(), line_hex=[line.hex() for line in order], states=probe.states))
    for flag in (2, 4):
        error = probe.fail_open(rows, names, symbols, resolved, flag)
        assert error == b'Ordered functions file "' + FILE_NAME + b'" can\'t be opened.'
        totals["open_failures"] += 1
        digest.update(error)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples, file_error=error.decode("ascii"))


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
