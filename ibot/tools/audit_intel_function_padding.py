"""Replay Intel's function-padding option and execution-count comparator."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from random import Random
import re

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.function_order import (
    ProfiledFunction, execution_count_placement, function_emission_order, function_padding, parse_function_padding,
)
from .audit_intel_function_address_list import ERRNO, LOCALE, LOCALE_INITIALIZED, THREAD_DATA
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_function_order_options import PAD_HEAD, PAD_OPTIONS, FunctionOrderOptionsProbe
from .audit_intel_icp_call_candidates import ENTRY_SP, RETURN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_translation_file import TranslationFileProbe
from .audit_intel_x86_shortening import map_ranges


PADDING, MATCH_NAME = 0x7E23E0, 0x29C410
PAD_TABLE = PAD_OPTIONS + 0x98
REGEXP, SPACE_CLASSES, EMPTY_REGEX = 0xBB3940, 0x21EC5C0, 0x222EE70
SMALL_VECTOR_STREAM = (0x1EC5B18, 0x1EC5B60)
MISSING_VALUE, OUT_OF_RANGE = 0x7E2B1A, 0x7E2B0D
HEAP, HEAP_SIZE = 0x7000000, 0x800000
RANGES = {
    "register_function_padding_option": (0x22B86D, 0x22B8A5),
    "parse_and_match_function_padding": (PADDING, 0x7E2B47),
    "anchor_and_match_all_function_names": (MATCH_NAME, 0x29C6AA),
    "select_positive_padding_before_count": (0x385396, 0x3853EF),
    "construct_execute_and_release_regex": (0x57D3F0, 0x57D7B9),
}
SUPPORT = ((0x0360F0, 0x0361BA), (0x273FC0, 0x27402C), (0x283AD0, 0x283D2B), (0x2C0000, 0x2C2C5D),
           (0x273CD0, 0x273D89), (0x3B8020, 0x3B8122), (0x3BAB10, 0x3BAB2E), (REGEXP, 0xBBAC8B),
           (0x16F86E4, 0x16F875A), (0x16FCD6C, 0x16FCDA1), (0x1706344, 0x170661F),
           (0x1709670, 0x1709926), (0x17099E0, 0x1709A8B), (0x170E7A0, 0x170E853), (0x172C660, 0x172C727),
           (0x172D450, 0x172D4CD))
STRINGS = ((0x1E61B50, 0x1E61B54), SMALL_VECTOR_STREAM, (0x1EDA734, 0x1EDA735),
           (0x1EE1BB4, 0x1EE1BC7), (0x1EE2EE0, 0x1EE2EE2), (0x1EF8900, 0x1EF8918), (0x1F4D920, 0x1F4D93D))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x22B86D], 1)) == b"pad-funcs"
    assert rip_target(instructions[0x7E246F], 1) == PAD_OPTIONS + 8
    assert rip_target(instructions[0x7E2476], 1) == PAD_OPTIONS
    assert image.get_string_at_rva(rip_target(instructions[0x29C458], 1)) == b"^"
    assert image.get_string_at_rva(rip_target(instructions[0x29C433], 1)) == b"$"
    for site, mnemonic, operands in (
        (0x7E24AE, "mov", "r8b, 0x3a"), (0x7E2669, "call", "0x170e7a0"),
        (0x7E2825, "mov", "qword ptr [r15 + 0x40], rax"), (0x7E2950, "call", hex(MATCH_NAME)),
        (0x29C524, "call", "0x57d4f0"), (0x29C57E, "call", "0x57d4f0"),
        (0x57D468, "call", hex(REGEXP)), (0x57D687, "call", "0xbb8200"), (0x3853AF, "call", hex(PADDING)),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                             for start, end in (*SUPPORT, *STRINGS)},
                components=["function-order-options.json", "function-emission-order.json"],
                synthetic_inputs=["option strings and function symbol names", "initialized cache and CRT locale state",
                                  "runtime allocation, character length and byte copying"],
                comparison_scope="The fixture expressions use syntax shared by Intel's POSIX regex engine and Python re.")


class FunctionPaddingProbe(FunctionOrderOptionsProbe):
    put_string = TranslationFileProbe.put_string
    get_string = TranslationFileProbe.get_string

    def __init__(self, image):
        super().__init__(image)
        services = ((ERRNO, self.errno), (THREAD_DATA, self.thread_data), (0x1706DC0, self.calloc), (0x172D390, self.strlen))
        map_ranges(self.machine, image, (*tuple(RANGES.values())[1:], *SUPPORT, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, STRINGS, UC_PROT_READ, reuse_pages=True)
        for address in range(*SMALL_VECTOR_STREAM, 8):
            pointer, = self.get(address, "Q")
            self.put(address, "Q", pointer - image.OPTIONAL_HEADER.ImageBase)
        for pointer in (LOCALE, LOCALE_INITIALIZED, EMPTY_REGEX):
            self.machine.mem_map(pointer & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(HEAP, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        for site, callback in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def reserve(self, length):
        pointer = self.cursor
        assert 0 < length < 0x8000 and HEAP <= pointer < pointer + length < HEAP + HEAP_SIZE
        self.cursor = (pointer + length + 15) & -16
        self.allocations[pointer] = length
        self.machine.mem_write(pointer, bytes(length))
        return pointer

    def zero(self, uc, address, size, data):
        destination, fill, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert 0 <= length < 0x8000
        uc.mem_write(destination, bytes((fill & 0xFF,)) * length)
        uc.reg_write(UC_X86_REG_RAX, destination)

    def calloc(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX) * uc.reg_read(UC_X86_REG_RDX)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(length))

    def errno(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.thread + 0x20)

    def thread_data(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.thread)

    def strlen(self, uc, address, size, data):
        start = uc.reg_read(UC_X86_REG_RCX)
        end = start
        while self.get(end, "B")[0]:
            end += 1
            assert end - start < 0x1000
        uc.reg_write(UC_X86_REG_RAX, end - start)

    def prepare(self, specifications, rows, names, *, primary_names=False):
        self.cursor, self.allocations = HEAP, {}
        self.thread, classes, locale = (self.reserve(size) for size in (0x40, 0x210, 16))
        self.put(classes + 2, "256H", *(4 if 48 <= i <= 57 else 8 if i in b" \t\r\n\v\f" else 0 for i in range(256)))
        self.put(locale, "QI", classes + 2, 1)
        self.put(LOCALE, "2Q", locale, 0)
        self.put(SPACE_CLASSES, "Q", classes + 2)
        self.put(PAD_HEAD, "3QH", PAD_HEAD, PAD_HEAD, PAD_HEAD, 0x101)
        self.put(PAD_TABLE, "2Q", PAD_HEAD, 0)
        start = self.reserve(0x20 * len(specifications)) if specifications else 0
        for i, spec in enumerate(specifications):
            self.put_string(start + 0x20 * i, spec)
        end = start + 0x20 * len(specifications)
        self.put(PAD_OPTIONS, "3Q", start, end, end)
        functions = self.seed_functions(rows)
        for address, function in functions.items():
            aliases = names[address]
            self.put(function + 0x30, "QI", 0, 0)
            if primary_names and aliases:
                name, *aliases = aliases
                entry = self.reserve(0x19 + len(name))
                symbol = self.reserve(0x18) + 8
                vector = self.reserve(8)
                self.put(entry, "Q", len(name))
                self.machine.mem_write(entry + 0x18, name + b"\0")
                self.put(symbol - 8, "Q", entry)
                self.put(symbol + 8, "B", 1)
                self.put(vector, "Q", symbol)
                self.put(function + 0x30, "QI", vector, 1)
            first = self.reserve(0x20 * len(aliases)) if aliases else 0
            for i, name in enumerate(aliases):
                self.put_string(first + 0x20 * i, name)
            self.put(function + 0x48, "QI", first, len(aliases))
        return functions

    def cache(self):
        head, count = self.get(PAD_TABLE, "2Q")
        queue = [self.get(head + 8, "Q")[0]]
        values = {}
        while queue:
            row = queue.pop()
            if row == head:
                continue
            assert len(values) < count
            left, _, right = self.get(row, "3Q")
            queue.extend((left, right))
            values[self.get_string(row + 0x20)] = self.get(row + 0x40, "Q")[0]
        assert len(values) == count
        return values

    def padding(self, function):
        return self.invoke(PADDING, function, instruction_limit=600_000)

    def reject(self, function, stop):
        self.put(ENTRY_SP, "Q", RETURN)
        self.run_span(PADDING, stop, ((UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, function)), instruction_limit=100_000)
        return self.get(self.thread + 0x20, "I")[0]


def matches(expression, name):
    try:
        return re.search(expression, name) is not None
    except re.error:
        return False


def cases():
    yield (), ((), (b"hot",), (b"cold",))
    yield (b"skip this", b"hot:0", b"cold:12suffix", b"cold: +14", b"other:-1", b"base:0x20", b"suffix:3:1"), (
        (b"hot",), (b"cold",), (b"other",), (b"base",), (b"suffix",), (b"nosuffix",),
    )
    yield (b".*_skip:0", b"load[0-9]+:16", b"load.*:12", b"exact|tail:8", b"[unclosed:123", b":0"), (
        (b"load0",), (b"load_skip",), (b"almostload0",), (b"exact_more",), (b"withtail",),
        (b"aliases_unmatched", b"load42"), (), (b"",),
    )
    yield (b"(ab|cd){2,4}:35", b"long_name_for_padding.*:20", b"early:18446744073709551615", b"ok:0000000000000000000002"), (
        (b"abab",), (b"cdab",), (b"cd",), (b"long_name_for_padding_long",), (b"early",), (b"ok",),
    )
    yield (b"hot[0-9]+:9", b"w.*:4", b"w.*_skip:0"), tuple((f"{['hot', 'warm', 'cold'][i % 3]}{i}".encode(),) for i in range(43))


def compare(image):
    probe = FunctionPaddingProbe(image)
    rng, digest = Random(PADDING), hashlib.sha256()
    totals, examples = Counter(), []
    for specs, function_names in cases():
        addresses = [ORIGINAL_BASE + 0x1000 + 0x80 * i for i in range(len(function_names))]
        names = dict(zip(addresses, function_names, strict=True))
        options = parse_function_padding(specs)
        expected_padding = {address: function_padding(options, names[address], matches) for address in addresses}
        for variant in range(4):
            rows = tuple(ProfiledFunction(address, None, rng.choice((None, 0, 23, 150)), rng.choice((1.0, 0.5)))
                         for address in addresses)
            deferred = {address for address in addresses if rng.randrange(5) == 0}
            functions = probe.prepare(specs, rows, names, primary_names=bool(variant % 2))
            padding = {address: probe.padding(pointer) for address, pointer in functions.items()}
            assert padding == expected_padding, (specs, padding, expected_padding)
            assert probe.cache() == options
            baseline = probe.allocations.copy()
            placement = probe.place_prepared_functions(functions, deferred, 1, instruction_limit=32_000_000)
            assert probe.allocations == baseline
            padded = {address for address, amount in padding.items() if amount}
            order, expected = execution_count_placement(rows, deferred, padded)
            assert (probe.ranked, placement) == (order, expected)
            emitted = probe.emit(functions, deferred, True)
            assert emitted == function_emission_order(placement.indices, deferred)
            totals.update(runs=1, buffered_sorts=len(rows) > 32, regex_patterns=len(options), function_checks=len(rows),
                          primary_symbol_cases=bool(variant % 2), nonzero_amounts=len(padded), deferred_padded=len(deferred & padded),
                          writer_records=len(emitted.emitted))
            digest.update(repr((specs, padding, order, placement, emitted)).encode("ascii"))
            if variant == 0:
                examples.append(dict(options=[spec.decode() for spec in specs], lookup=list(padding.values()), order=order))
    for spec, release_site, error in ((b"bad:", MISSING_VALUE, 0), (b"bad:+abc", MISSING_VALUE, 0),
                                      (b"bad:18446744073709551616", OUT_OF_RANGE, 34)):
        try:
            parse_function_padding((spec,))
        except (ValueError, OverflowError) as exc:
            assert type(exc) is (OverflowError if error else ValueError)
        else:
            raise AssertionError(spec)
        address = ORIGINAL_BASE + 0x1000
        functions = probe.prepare((spec,), (ProfiledFunction(address, None, None, 1.0),), {address: (b"bad",)})
        assert probe.reject(functions[address], release_site) == error
        totals["invalid_values"] += 1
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
