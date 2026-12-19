"""Verify the native profile and frequency setting passed into Translator."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP

from ..reference.function_frequency import DEFAULT_EXE_FREQUENCY as DEFAULT_FREQUENCY
from ..reference.profile_records import BRANCH, RANGE, profile_vectors
from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_application_presets import NAME_EQUAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files, read_module
from .audit_package_profile_records import RecordAttachmentProbe


SELECT, SELECTED = 0xA3CD5, 0xA3E78
INVOKE, METHOD, ATTACHED = 0xA40AD, 0x180100, 0x180BE4
BUILD_INPUT, INPUT_READY = 0x180F8C, 0x180FB4
TRANSLATOR, CALLBACK = 0x1EC3998, 0x1ECB5A8
RANGES = {
    "select_module_frequency": (SELECT, SELECTED),
    "copy_module_names": (0xA11B0, 0xA12A9),
    "invoke_translator_on_section_profile": (INVOKE, 0xA4192),
    "save_translation_entry_inputs": (METHOD, 0x18017F),
    "borrow_profile_and_owner": (0x180B94, ATTACHED),
    "publish_profile_and_frequency": (BUILD_INPUT, INPUT_READY),
    "default_module_frequency_vector": (0x65299, 0x6532A),
    "default_executable_frequency_value": (0x659A9, 0x659E5),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    locator = struct.unpack("<Q", read_rva(image, TRANSLATOR - 8, 8))[0] - base
    type_name = struct.unpack("<I", read_rva(image, locator + 12, 4))[0] + 16
    assert image.get_string_at_rva(type_name) == b".?AVTranslator@@"
    assert struct.unpack("<Q", read_rva(image, TRANSLATOR + 8, 8))[0] - base == METHOD
    assert rip_target(code[0xA40BE], 1) == CALLBACK
    assert code[0xA4190].op_str == "rax" and code[0xA3E42].op_str == hex(NAME_EQUAL)
    assert image.get_string_at_rva(rip_target(code[0x652EA], 1)) == b"Settings::TargetImageFuncFreq"
    assert image.get_string_at_rva(rip_target(code[0x659C8], 1)) == b"Settings::TargetExeFuncFreq"
    assert code[0x659B0].operands[1].imm == DEFAULT_FREQUENCY
    assert code[0x652A3].op_str == "xmmword ptr [rbp + 0x1290], xmm0"
    assert code[0x652AA].operands[1].imm == 0
    return ranges


class TranslationHandoffProbe(RecordAttachmentProbe):
    def __init__(self, image):
        super().__init__(image)
        dynamic = {role: span for role, span in RANGES.items() if not role.startswith("default_")}
        map_ranges(self.machine, image, dynamic.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def connect(self, names, frequencies, filename, default, expected):
        vm = self.machine
        self.put(self.output + 8, "2I", 1, 1)
        opts = self.reserve(0x1D8)
        named, numbered, fallback, empty = (self.reserve(0x50) for _ in range(4))
        self.put(OPTIONS_GLOBAL, "Q", opts)
        for displacement, pointer in ((0x108, empty), (0x150, named), (0x158, numbered), (0x1D0, fallback)):
            self.put(opts + displacement, "Q", pointer)
        self.put(empty + 0x30, "16x2Q", 0, 15)
        self.put(fallback + 0x30, "I", default)
        if names:
            begin = self.reserve(32 * len(names))
            for index, name in enumerate(names):
                text = self.make_string(name)
                vm.mem_write(begin + 32 * index, bytes(vm.mem_read(text, 32)))
            end = begin + 32 * len(names)
            self.put(named + 0x30, "3Q", begin, end, end)
        if frequencies:
            begin = self.reserve(4 * len(frequencies))
            self.put(begin, f"{len(frequencies)}I", *frequencies)
            end = begin + 4 * len(frequencies)
            self.put(numbered + 0x30, "3Q", begin, end, end)
        table, translator, context = self.reserve(16), self.reserve(0xC0), self.reserve(0x40)
        self.put(table + 8, "Q", METHOD)
        self.put(translator, "Q", table)
        self.put(context + 0x30, "Q", translator)
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        self.put(frame + 0x890, "Q", self.make_string(filename))
        self.put(frame + 0x880, "Q", context)
        self.put(frame + 0x8A0, "Q", self.output)
        self.put(frame + 0x788, "Q", self.output + 0x10)
        self.put(frame + 0x540, "Q", 0x31)
        self.put(frame + 0x550, "Q", 0x73)
        vm.reg_write(UC_X86_REG_RSP, stack)
        vm.reg_write(UC_X86_REG_RBP, frame)
        vm.emu_start(SELECT, SELECTED, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == SELECTED
        assert vm.reg_read(UC_X86_REG_RDI) & 0xFFFFFFFF == expected
        vm.emu_start(INVOKE, ATTACHED, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == ATTACHED
        inner = vm.reg_read(UC_X86_REG_RBP)
        assert self.get(inner + 0xAE8, "Q") == (frame + 0x6D8,)
        assert self.get(inner + 0xBC8, "Q") == (translator,)
        pair, = self.get(inner + 0xBF8, "Q")
        assert pair == frame + 0x400
        assert self.get(pair, "2Q") == (self.output + 0x10, self.output)
        assert self.get(self.output + 8, "2I") == (2, 1)
        assert vm.reg_read(UC_X86_REG_RSI) == self.output + 0x10
        assert vm.reg_read(UC_X86_REG_RDI) == self.output
        vm.emu_start(BUILD_INPUT, INPUT_READY, count=30)
        assert vm.reg_read(UC_X86_REG_RIP) == INPUT_READY
        assert self.get(inner + 0x2A8, "2Q") == (self.output + 0x10, self.output)
        assert self.get(inner + 0x2B8, "B3xI") == (1, expected)
        return inner


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = TranslationHandoffProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    witnesses = {}
    for name, file in sorted(files.items()):
        profile = (members / file["member"]).read_bytes()
        assert profile[4:8] == b"BTF0" and len(profile) == file["size_bytes"]
        root, = struct.unpack_from("<I", profile)
        module_vector = _target(profile, _fields(profile, root, (4, 4))[1])
        module, = (read_module(profile, _target(profile, slot)) for slot in _vector(profile, module_vector))
        filename = module["file_name"]
        branches, intervals = profile_vectors(profile, root)
        branches, intervals = branches[:16 * BRANCH.size], intervals[:16 * RANGE.size]
        variants = (
            (("nvwgf2umx.dll",), (), DEFAULT_FREQUENCY, DEFAULT_FREQUENCY),
            (("absent.dll", filename.swapcase()), (11,), 73, 73),
            (("absent.dll", filename.swapcase()), (11, 0x80000001), 73, 0x80000001),
            ((filename.lower(), filename.upper()), (0, 17, 99), 73, 0),
            ((), (99,), 0xFFFFFFFF, 0xFFFFFFFF),
        )
        for names, values, default, expected in variants:
            outgoing, incoming, spans = probe.attach(branches, intervals, (0x180000000,), 0, 0x180000000, 0x100000000)
            probe.connect(names, values, filename, default, expected)
            assert probe.read_tree(probe.output + 0x20) == outgoing
            assert probe.read_tree(probe.output + 0x30) == incoming
            first, last = probe.get(probe.output + 0x40, "2Q")
            assert list(struct.iter_unpack("<3Q", probe.machine.mem_read(first, last - first))) == spans
        witnesses[name] = dict(module=filename, frequency_values=[variant[-1] for variant in variants])
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, translator_vtable=TRANSLATOR, translator_method=METHOD,
                defaults={"TargetExeFuncFreq": DEFAULT_FREQUENCY, "TargetImageFuncFreq": []}, profiles=witnesses,
                comparison=dict(profiles=len(witnesses), handoffs=len(witnesses) * len(variants)),
                fixtures=["resolved executable section and native profile records", "settings objects and an idle native translator",
                          "runtime allocation and byte movement"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("tables", type=Path)
    cli.add_argument("--members", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")


if __name__ == "__main__":
    main()
