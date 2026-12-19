"""Verify the default terminal-trap policy used by Intel's CFG cleanup."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ

from .audit_intel_icp_builders import OPCODE_INDEX, OPCODE_TEXT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_profile_branch_cleanup import BranchCleanupProbe, RET, TERMINAL_TRAP
from .audit_intel_x86_shortening import DESCRIPTORS, OPCODE_COUNT, map_ranges


TRAPS = {"TRAP": 0x1334, "UD1Lm": 0x1363, "UD1Lr": 0x1364, "UD1Qm": 0x1365, "UD1Qr": 0x1366,
         "UD1Wm": 0x1367, "UD1Wr": 0x1368}
RANGES = {"initialize_terminal_trap": (0x20BEF0, 0x20BFBF), "use_trap_descriptor_as_terminator": (0x30E30E, 0x30E350)}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x20BF78], 1)) == b"terminal-trap"
    assert rip_target(code[0x20BFB8], 0) == rip_target(code[0x30E30E], 0) == TERMINAL_TRAP
    assert code[0x20BFB8].operands[1].imm == 1
    assert code[0x30E323].operands[1].imm == 1 << 38
    trap_descriptors = {}
    for opcode in range(OPCODE_COUNT):
        flags, = struct.unpack("<Q", read_rva(image, DESCRIPTORS - 32 * opcode + 0x10, 8))
        if flags & (1 << 38):
            index, = struct.unpack("<I", read_rva(image, OPCODE_INDEX + opcode * 4, 4))
            trap_descriptors[image.get_string_at_rva(OPCODE_TEXT + index).decode("ascii")] = opcode
    assert trap_descriptors == TRAPS
    return ranges, trap_descriptors


class TerminalTrapProbe(BranchCleanupProbe):
    def __init__(self, image):
        super().__init__(image)
        descriptors = tuple(DESCRIPTORS - 32 * opcode for opcode in TRAPS.values())
        map_ranges(self.machine, image, tuple((rva, rva + 32) for rva in descriptors), UC_PROT_READ, reuse_pages=True)

    def instruction(self, form):
        if form in TRAPS:
            return TRAPS[form], ()
        return super().instruction(form)


def compare(image):
    probe = TerminalTrapProbe(image)
    witnesses = []
    for form, enabled, trailing, successors in product((*TRAPS, "int3", "mov", "return", "branch"),
                                                       (False, True), (False, True), (0, 1)):
        forms = ("mov", form, *(("cfi",) if trailing else ()))
        before, after, _ = probe.clean(forms, 1, 1, 0, 0, successors, 1, terminal_trap=enabled)
        expected = before.copy()
        if not successors and (form == "mov" or form in TRAPS and not enabled):
            expected.append((RET, []))
        if successors == 1 and form == "branch":
            expected.pop(1)
        assert after == expected
        witnesses.append(dict(opcode=form, terminal_trap=enabled, trailing_pseudo=trailing, successors=successors,
                              final=[opcode for opcode, _ in after]))
    return dict(cases=len(witnesses), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges, descriptors = observe(args.dll, image)
    result = dict(dll_sha256=digest, ranges=ranges, option=dict(name="terminal-trap", default=True),
                  trap_descriptors=descriptors, comparison=compare(image),
                  fixtures=["decoded CFG and opcode fixtures for descriptor-based classification"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
