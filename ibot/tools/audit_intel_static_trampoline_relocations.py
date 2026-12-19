"""Compare native StaticBT trampoline fixups on private translated image buffers."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_call_candidates import ENTRY_SP, RETURN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import BASE, ENTRY, INITIAL, RuntimeRelocationProbe, fixup


ASSERTION = 0xE203A
RANGES = {
    "static_writer_passes_image_relative_coordinates": (0xC36F4, 0xC3717),
    "link_static_trampoline_to_first_matching_layout_relocation": (0xE1F90, 0xE2024),
    "report_unencodable_static_trampoline_displacement": (ASSERTION, 0xE2054),
    "initialize_static_translation_setting": (0x674E2, 0x675EC),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x67510], 1)) == b"Settings::StaticBT"
    assert code[0x6756C].operands[1].imm == 0
    assert code[0xE204E].op_str == "0x1703b58"
    for site, operands in (
        (0xC3704, "rdx, rbx"), (0xC3707, "r8d, r8d"), (0xC370A, "0xe1ba0"),
        (0xE1F9C, "0xe1f0e"), (0xE1FDD, "dword ptr [r10 + 0x14], esi"), (0xE1FE4, "dword ptr [r10 + 8], 1"),
        (0xE1FF0, "r10d, -2"), (0xE1FFE, "r9, -5"), (0xE2008, "0xe203a"),
        (0xE200F, "byte ptr [r11 + r10], 0xe9"), (0xE2019, "byte ptr [r11 + r10 + 5], 0x90"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class StaticRelocationProbe(RuntimeRelocationProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.note_assertion, begin=ASSERTION, end=ASSERTION)

    def note_assertion(self, vm, address, size, data):
        vm.emu_stop()

    def invoke_relocator(self, translated, original):
        self.put(ENTRY_SP, "Q", RETURN)
        vm = self.machine
        for register, value in ((UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, WRITER),
                                (UC_X86_REG_RDX, translated), (UC_X86_REG_R8, original)):
            vm.reg_write(register, value)
        vm.emu_start(ENTRY, RETURN, count=350_000)
        location = vm.reg_read(UC_X86_REG_RIP)
        if location == ASSERTION:
            return None
        assert location == RETURN
        return bool(vm.reg_read(UC_X86_REG_RAX) & 0xFF)


def fixtures():
    first = fixup(1, 0x130, 0x52, 4)
    second = fixup(1, 0x130, 0x7A, 8)
    trampoline = fixup(0, 0x940, 0x130)
    section = 0x200000
    yield "unmatched_trampoline", (), (trampoline,), section
    yield "matching_layout", (first,), (trampoline,), section
    yield "unrelated_layout_target", (fixup(1, 0x131, 0x52, 4),), (trampoline,), section
    yield "another_kind_matches_the_address", (fixup(3, 0x130, 0x120, 4),), (trampoline,), section
    yield "first_of_two_layout_pairs", (first, second), (trampoline,), section
    yield "reversed_layout_pairs", (second, first), (trampoline,), section
    yield "repeat_trampoline_overwrites_displacement", (first,), (trampoline, fixup(0, 0x400, 0x130)), section
    yield "normal_external_rel32_unchanged", (first,), (trampoline, fixup(1, 0x400, 0x230, 4)), section
    yield "replacement_starts_at_zero", (fixup(1, 0x130, 2, 4),), (trampoline,), section
    for displacement in (-(1 << 31) - 1, -(1 << 31), (1 << 31) - 1, 1 << 31):
        target = trampoline[3] + (0x80000000 if displacement > 0 else 0)
        translated = target - (first[5] - 2) - 5 - displacement
        yield "direct_jump_displacement_limit", (first, second), (fixup(0, target, trampoline[5]),), translated


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = StaticRelocationProbe(image)
    results = []
    for mode, (name, layout, trampolines, section) in product((0, 1, 0x80), fixtures()):
        original = 0 if mode else BASE
        translated = section + original
        actual_status, actual = probe.apply(layout, trampolines, original, translated, static=mode, exception=0)
        expected = bytearray(INITIAL)
        try:
            accepted = apply_runtime_relocations(expected, layout, trampolines, original, translated, static=bool(mode))
        except OverflowError:
            accepted = None
        assert actual_status == accepted and actual == expected
        writes = [(position, byte) for position, (old, byte) in enumerate(zip(INITIAL, actual, strict=True)) if old != byte]
        results.append(dict(case=name, static_mode=mode, layout=layout, trampolines=trampolines,
                            original_base=original, translated_base=translated,
                            result="assertion" if accepted is None else accepted, writes=writes))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(runs=len(results), static_runs=sum(bool(case["static_mode"]) for case in results),
                                assertions=sum(case["result"] == "assertion" for case in results)),
                fixtures=["separate buffer for original writer bytes", "native relocation vectors and synthetic bases",
                          "static option controls with the exception-table phase disabled"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
