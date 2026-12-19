"""Replay Intel's native parsing and rebasing of FuncsToBeOptimized."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX

from ..reference.profile_records import BRANCH, U64_MAX
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_decoded_function_filter import TO_REMOVE, FrequencyProbe
from .audit_package_range_counts import COUNTS_READY
from .audit_package_ranges_to_edges import BASE
from .audit_package_translation_handoff import DEFAULT_FREQUENCY


PREFERRED_TEXT = 0x140001000
ERRNO, SEPARATORS = 0x170057C, 0x1EDA40C
THREAD_DATA = 0x16F2140
NO_DIGITS, OUT_OF_RANGE = 0x18E1BC, 0x18E1C8
COOKIE, LOCALE, LOCALE_INITIALIZED = 0x215BEC0, 0x21EC718, 0x224FB1C
RANGES = {
    "read_string_parse_addresses_and_apply_rebase": (COUNTS_READY, 0x182E67),
    "split_space_delimited_tokens": (0x170E460, 0x170E583),
    "parse_unsigned_number": (0x170E7A0, 0x170E853),
    "parse_digits_and_track_overflow": (0x1706344, 0x170661F),
    "classify_characters_in_native_locale": (0x16F86E4, 0x16F875A),
    "test_integer_parser_overflow": (0x16FCD6C, 0x16FCDA1),
    "verify_tokenizer_stack_cookie": (0x3BAB10, 0x3BAB2E),
    "enter_argument_and_range_error_routes": (NO_DIGITS, 0x18E1D4),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x182D3F], 1)) == b" "
    for site, operands in (
        (0x182D00, "rdx, qword ptr [rax + 0xf0]"),
        (0x182DC2, "r8d, 0x10"),
        (0x182DC8, "0x170e7a0"),
        (0x182DCD, "rsi, qword ptr [rbp + 0xb90]"),
        (0x182DD4, hex(NO_DIGITS)),
        (0x182DDB, "dword ptr [r13], 0x22"),
        (0x182DE0, hex(OUT_OF_RANGE)),
        (0x182E2F, "r12, qword ptr [rbp + 0x238]"),
        (0x182E36, "rax, 0xfffffffebffff000"),
        (0x170E7F0, "r9d, r9d"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class AddressListProbe(FrequencyProbe):
    stop_site = TO_REMOVE
    threshold = DEFAULT_FREQUENCY
    frequency = 4096

    def __init__(self, image):
        super().__init__(image)
        services = ((ERRNO, self.errno), (THREAD_DATA, self.thread_data))
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SEPARATORS, SEPARATORS + 2),), UC_PROT_READ, reuse_pages=True)
        for site in (LOCALE, LOCALE_INITIALIZED):
            self.machine.mem_map(site & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, service in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, service, begin=site, end=site)
        self.put(COOKIE, "Q", 0x2B992DDFA232)

    def errno(self, vm, address, size, data):
        vm.reg_write(UC_X86_REG_RAX, self.thread + 0x20)

    def thread_data(self, vm, address, size, data):
        vm.reg_write(UC_X86_REG_RAX, self.thread)

    def connect_module(self, module):
        frame = super().connect_module(module)
        options, = self.get(OPTIONS_GLOBAL, "Q")
        string, setting, debug = self.make_string(self.address_list), self.reserve(0x50), self.reserve(0x38)
        self.machine.mem_write(setting + 0x30, bytes(self.machine.mem_read(string, 0x20)))
        self.put(options + 0xF0, "Q", setting)
        self.put(options + 0x1C8, "Q", debug)
        self.put(frame + 0x238, "Q", BASE + self.loaded_text_rva)
        self.thread = self.reserve(0x28)
        classes, locale = self.reserve(0x200), self.reserve(16)
        self.put(classes, "256H", *(8 if byte in b"\t\n\v\f\r " else 0 for byte in range(256)))
        self.put(locale, "QI", classes, 1)
        self.put(LOCALE, "2Q", locale, 0)
        return frame

    def offsets(self, vector):
        first, last, _ = self.get(self.frame + vector, "3Q")
        values = self.get(first, f"{(last - first) // 8}Q") if first != last else ()
        return tuple(value - BASE for value in values)

    def replay(self, text_rva, text, expected_addresses, functions, branches, hot):
        self.loaded_text_rva, self.address_list = text_rva, text
        self.observations = []
        self.check("control.exe", branches, b"", functions, [])
        actual = self.offsets(0xD40)
        assert actual == expected_addresses, (text, actual, expected_addresses)
        excluded = self.offsets(0xC00)
        assert excluded == tuple(start for start, _, _, _ in functions
                                 if start not in hot or (actual and start not in actual))
        return dict(text=text, addresses=actual, excluded=excluded)

    def rejected(self, text_rva, text, expected_error, previous_addresses, functions, branches):
        self.loaded_text_rva, self.address_list = text_rva, text
        self.observations = []
        self.stop_site = expected_error
        try:
            self.check("control.exe", branches, b"", functions, [])
        finally:
            self.stop_site = TO_REMOVE
        assert self.offsets(0xD40) == previous_addresses and self.offsets(0xC00) == ()
        expected_errno = 34 if expected_error == OUT_OF_RANGE else 0
        assert self.get(self.thread + 0x20, "I") == (expected_errno,)
        return dict(text=text, error_rva=expected_error, errno=expected_errno, addresses=previous_addresses)


def compare(probe):
    branches, functions, hot = [], [], []
    for start, count in ((0x8040, 19), (0x8080, 21), (0x80C0, 42), (0x8100, 90)):
        layout = ((start, start + 8, start + 6), (start + 8, start + 16, start + 13))
        functions.append((start, start + 16, layout, ((1,), ())))
        branches.append(BRANCH.pack(0, 0, start + 6, start + 8, count, 1))
        if count > DEFAULT_FREQUENCY:
            hot.append(start)
    branches = b"".join(branches)
    examples = []
    for text_rva in (0x1000, 0x8000):
        cold, first, second, third, inside = (f"{PREFERRED_TEXT + start - text_rva:x}" for start in
                                              (0x8040, 0x8080, 0x80C0, 0x8100, 0x8081))
        wrapped = ((U64_MAX + BASE + text_rva - PREFERRED_TEXT) & U64_MAX) - BASE
        cases = (
            ("", ()), ("    ", ()), (first, (0x8080,)), (f"0X{second.upper()}", (0x80C0,)),
            (f"+0x{third}", (0x8100,)), (f"   {second}     {first} {second}  ", (0x80C0, 0x8080, 0x80C0)),
            (f"{cold} {first}", (0x8040, 0x8080)), (inside, (0x8081,)),
            (f"{first},{second}", (0x8080,)), (f"{first}\t{second}", (0x8080,)),
            (f"\t{third}  {first}zz", (0x8100, 0x8080)),
            (f"0{first} {third}", (0x8080, 0x8100)),
            ("FFFFFFFFFFFFFFFF", (wrapped,)), ("-1", (wrapped,)),
        )
        accepted = [probe.replay(text_rva, text, addresses, functions, branches, hot) for text, addresses in cases]
        rejected = [probe.rejected(text_rva, text, error, before, functions, branches) for text, error, before in (
            ("xyz", NO_DIGITS, ()), (f"{first} 10000000000000000", OUT_OF_RANGE, (0x8080,)),
        )]
        examples.append(dict(loaded_text=BASE + text_rva, cases=accepted, rejected=rejected))
    return examples


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    samples = compare(AddressListProbe(image))
    cases = [case for sample in samples for case in sample["cases"]]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, preferred_text=PREFERRED_TEXT, samples=samples,
                comparison=dict(strings=len(cases), parsed_addresses=sum(len(case["addresses"]) for case in cases),
                                decisions=4 * len(cases), rejected=sum(len(sample["rejected"]) for sample in samples)),
                fixtures=["setting string and loaded code address stored in the translation context",
                          "C locale whitespace flags and thread-local errno storage", "decoded CFGs"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
