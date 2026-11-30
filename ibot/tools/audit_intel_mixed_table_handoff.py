"""Verify the native writer handoff for accepted and rejected switch-table relocations."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_profile_attachment import FRAME, SP
from .audit_intel_mixed_table_output import FORMATS, MixedTableWriter
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_lowering import TableRecord
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_static_image_emission import StaticEmissionProbe, pe_fixture
from .audit_intel_x86_shortening import map_ranges


NORMAL, THUNK_CALL, FAILED, FAILED_STOP = 0xC3936, 0xC3966, 0xC3ED9, 0xC3EDB
RANGES = {
    "normal_driver_tests_relocation_result": (NORMAL, THUNK_CALL + 5),
    "normal_driver_clears_result_on_failure": (FAILED, FAILED_STOP),
    "static_driver_tests_relocation_before_copy": (0xC36EF, 0xC3727),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0xC3947, "0xe1ba0"), (0xC394E, "0xc3ed9"), (THUNK_CALL, "0xdad40"),
        (FAILED, "ebx, ebx"), (0xC370A, "0xe1ba0"), (0xC3722, "0xd87a0"),
    ):
        assert instructions[site].op_str == operands, hex(site)
    return ranges


class NormalTableHandoff(RuntimeRelocationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((FAILED, FAILED_STOP + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for stop in (THUNK_CALL, FAILED_STOP):
            self.machine.hook_add(UC_HOOK_CODE, lambda vm, *_: vm.emu_stop(), begin=stop, end=stop)

    def invoke_relocator(self, translated, original):
        self.put(FRAME + 0x1280, "Q", original)
        self.put(FRAME + 0x1290, "Q", WRITER)
        for register, value in (
            (x86.UC_X86_REG_RSP, SP), (x86.UC_X86_REG_RBP, FRAME),
            (x86.UC_X86_REG_RDI, translated), (x86.UC_X86_REG_RBX, 0x8123456),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(NORMAL, 0, count=20000)
        stop = self.machine.reg_read(x86.UC_X86_REG_RIP)
        if stop == THUNK_CALL:
            registers = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8)
            assert tuple(self.machine.reg_read(register) for register in registers) == (WRITER, translated, original)
            return True
        assert stop == FAILED_STOP and self.machine.reg_read(x86.UC_X86_REG_RBX) == 0
        return False


def compare(image):
    tables, normal, static = MixedTableWriter(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for order, prefix, flag in product(permutations(FORMATS), (0, 16), (0, 1)):
        records = tuple(TableRecord(TABLE_RVA + 0x80 * i, cases, cases, bias, pic)
                        for i, form in enumerate(order) for cases, bias, pic in (FORMATS[form],))
        body, rows, positions = tables.write(records, prefix, 0x100, flag)
        for base in BASES:
            translated = base + 0x10000
            accepted, output = normal.apply(rows, (), base, translated, body=body)
            expected = bytearray(body)
            assert accepted == apply_runtime_relocations(expected, rows, (), base, translated) == bool(flag)
            assert output == expected
            totals.update(normal_handoffs=1, normal_rejections=not accepted, thunk_call_boundaries=accepted,
                          rejected_with_earlier_writes=not accepted and output != body)
            digest.update(output)
        for section_count, alignment, raw_alignment in ((1, 0x1000, 0x200), (7, 0x2000, 0x400)):
            source, rva, raw = pe_fixture(section_count, alignment, raw_alignment, b"table-overlay")
            result = static.write_image(source, body, rva, raw, raw_alignment, alignment, False, fixups=(rows, ()))
            assert result["status"] == ("appended" if flag else "fixups_rejected")
            totals.update(static_images=1, static_rejections=not flag, reserved_sections_without_payload=not flag,
                          static_appends=bool(flag))
            digest.update(bytes.fromhex(result["file_sha256"]))
            snapshot = dict(order=order, table_offsets=positions, flag=flag, layout_rows=rows, static=result,
                            normal_reached_thunk_call=bool(flag))
            witnesses.setdefault(f"{'_'.join(order)}_{flag}", snapshot)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["mixed-table-output.json", "runtime-relocations.json", "static-image-emission.json"],
                  fixtures=["raw mixed table output and native relocation queue",
                            "normal writer branch through the thunk call boundary or failure path",
                            "private PE output with two section layouts and a retained overlay"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
