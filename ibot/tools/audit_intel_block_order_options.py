"""Replay Intel's block-order option registration, reverse mode and cache+ compatibility."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.block_order import ext_tsp_inputs, precise_tsp_order
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.ext_tsp import solve_ext_tsp
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, DefaultBlockOrderProbe, profile_graph
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BLOCK_MODE, BLOCK_TABLES, DEFAULT_BLOCK_MODE, DEFAULT_SMALL_THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


REGISTER_VALUES, VALUES_READY = 0x20DCC0, 0x20DF92
REVERSE, COMPAT, STREAM = 0x816C60, 0x32F680, 0x2C1BD0
MODE_OPTION = 0x22058B8
NAMES = ("none", "reverse", "normal", "branch-predictor", "cache", "cache+", "ext-tsp", "cluster-shuffle")
MESSAGES = ((0x1F473B8, 0x3C), (0x1FAA9D8, 0x27))
RANGES = {
    "construct_block_order_mode_labels": (REGISTER_VALUES, VALUES_READY),
    "reverse_nonentry_layout": (REVERSE, 0x816D46),
    "replace_deprecated_cache_plus": (COMPAT, 0x32F77D),
}
EVENT, BUFFER, OPTION, SET_MODE = (0x5810000 + n for n in (0, 0x100, 0x200, 0x280))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operand in (
        (0x32F684, "cmp", "byte ptr [rdx], 5"), (0x32F68D, "call", hex(STREAM)),
        (0x32F775, "call", "qword ptr [rax + 0x10]"), (0x816CCB, "mov", "ecx, dword ptr [rdi + 0x418]"),
        (0x816D13, "sub", "rdi, 8"), (0x816D2A, "jne", "0x816cf0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operand), (hex(site), inst.mnemonic, inst.op_str)
    assert rip_target(instructions[0x32F761], 0) == BLOCK_MODE
    assert instructions[0x32F761].operands[1].imm == DEFAULT_BLOCK_MODE
    assert struct.unpack("<2Q", read_rva(image, BLOCK_TABLES[1], 16)) == tuple(
        image.OPTIONAL_HEADER.ImageBase + site for site in (REVERSE, RELEASE)
    )
    return dict(ranges=ranges, native_receipts=["layout-modes.json", "default-block-order.json"],
                synthetic_inputs=["decoded functions and profiles", "option destination and preallocated warning stream"])


class BlockOrderOptionsProbe(DefaultBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (STREAM, STREAM + 1)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((address, address + length) for address, length in MESSAGES),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(EVENT, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.put(BLOCK_TABLES[1], "2Q", REVERSE, RELEASE)
        self.put(MODE_OPTION, "Q", OPTION)
        self.put(OPTION, "Q", OPTION + 0x20)
        self.put(OPTION + 0x30, "Q", SET_MODE)
        for site, callback in ((STREAM, self.open_warning), (SET_MODE, self.set_mode)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_layout_call, begin=REVERSE, end=REVERSE)

    def open_warning(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, EVENT)
        self.warnings += 1

    def set_mode(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == OPTION
        self.replacements.append(self.get(uc.reg_read(UC_X86_REG_RDX), "B")[0])

    def modes(self):
        stack = self.stack_pointer - 0x608
        frame = stack + 0x200
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_RDI, 0)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(REGISTER_VALUES, VALUES_READY, count=500)
        assert self.machine.reg_read(UC_X86_REG_RIP) == VALUES_READY
        records = []
        for i in range(len(NAMES)):
            name, namesize, value, description, descriptionsize = self.get(frame + 0x130 + 40 * i, "QQI4xQQ")
            records.append(dict(value=value, name=read_rva(self.image, name, namesize).decode("ascii"),
                                description=read_rva(self.image, description, descriptionsize).decode("ascii")))
        assert tuple((row["value"], row["name"]) for row in records) == tuple(enumerate(NAMES))
        return records

    def normalize_mode(self, mode):
        self.put(BLOCK_MODE, "B", mode)
        self.put(EVENT + 0x18, "2Q", BUFFER + 0x100, BUFFER)
        self.warnings, self.replacements = 0, []
        self.call(COMPAT, ((UC_X86_REG_RDX, BLOCK_MODE),), count=2048)
        output = self.get(BLOCK_MODE, "B")[0]
        stop, = self.get(EVENT + 0x20, "Q")
        warning = bytes(self.machine.mem_read(BUFFER, stop - BUFFER)) if stop != BUFFER else b""
        deprecated = mode == 5
        assert self.warnings == int(deprecated) and self.replacements == ([DEFAULT_BLOCK_MODE] if deprecated else [])
        assert output == (DEFAULT_BLOCK_MODE if deprecated else mode)
        expected = b"".join(read_rva(self.image, address, length) for address, length in MESSAGES) if deprecated else b""
        assert warning == expected
        return output, warning.decode("ascii")


def compare(image):
    probe, encoder, fixups, padding = BlockOrderOptionsProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    modes = probe.modes()
    compatibility = [probe.normalize_mode(i) for i in range(len(modes))]
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, mode, right, (samples, quality) in product((4, 10, 11), (0, 1, 5), (False, True),
                                                         ((100, 1.0), (UNKNOWN_COUNT, 1.0), (100, 0.5))):
        rows, sizes, counts = probe.prepare(count, right, False, quality)
        probe.put(probe.caller + 0x1A8, "Q", samples)
        effective, _ = probe.normalize_mode(mode)
        chosen, changed = probe.run_reorder(rows, instruction_limit=8_000_000)
        expected, visits = tuple(range(count)), []
        if effective == 1:
            expected, visits = (0, *range(count - 1, 0, -1)), [REVERSE, INSTALL, RELEASE]
        if effective == DEFAULT_BLOCK_MODE and samples != UNKNOWN_COUNT and quality == 1.0:
            graph = profile_graph(rows)
            if count <= DEFAULT_SMALL_THRESHOLD:
                expected, visits = precise_tsp_order(graph), [SOLVE, INSTALL, RELEASE]
            else:
                expected = solve_ext_tsp(ext_tsp_inputs(graph, sizes, counts)).order
                visits = [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]
        assert chosen == expected and probe.layout_calls == visits
        compiled, _, _, _ = probe.repair_and_align(rows)
        body, blocks, _ = encode_inputs(compiled, encoder, probe.opcodes)
        encoded, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, reverse_reorders=changed and mode == 1, changed_layouts=changed,
                      unprofiled_reverse=mode == 1 and (samples == UNKNOWN_COUNT or quality != 1.0),
                      cache_plus_reorders=changed and mode == 5, verified_branch_targets=len(branches))
        digest.update(bytes((mode, effective)) + bytes(chosen) + len(encoded).to_bytes(4, "little") + encoded)
        if count == 11 and not right and chosen != tuple(range(count)) and quality == 1.0:
            witnesses.append(dict(requested=NAMES[mode], effective=NAMES[effective], known_count=samples != UNKNOWN_COUNT,
                                  order=chosen, branches=branches))
    return dict(modes=modes, compatibility=compatibility, totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
