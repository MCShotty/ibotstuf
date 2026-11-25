"""Replay Intel's liveness transfer for calls without a callee summary."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_icp_aggressive_index import EAX, RAX, RCX, RDX
from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE, SYMBOL
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_live_transfer import (
    ABI_OPTION, ANALYSIS, ENTRY, EXIT, EXIT_WORDS, FIXTURES, PRESERVED_ROOTS, REGISTER_COUNT, RETURN_ROOTS,
    TRANSFER, LiveTransferProbe,
)
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER


CONSTRUCT = 0x821E80
CALL_ANALYSIS, MRI = FIXTURES + 0x500, FIXTURES + 0x600
ARGUMENT_ROOTS = (0x3C, 0x37, RDX, RCX, 0x77, 0x78)
RSP, SSP = 0x3D, 0x45
METHODS = {
    "use_argument_registers": (VTABLE, 0x610, 0x39F910),
    "is_conditional_branch": (VTABLE, 0x20, 0x39A080),
    "descriptor_is_conditional_branch": (ANALYSIS_VTABLE, 0x20, 0x2DB630),
}
RANGES = {
    "construct_register_analysis": (CONSTRUCT, 0x8223A7),
    "get_call_summary": (0x8223C0, 0x822527),
    "get_modified_registers": (0x822530, 0x822538),
    "is_unknown_mask": (0x822540, 0x822698),
    "fill_unknown_mask": (0x8227C0, 0x822981),
    "is_full_mask": (0x821C00, 0x821C51),
    "set_all_bits": (0x6BDBC0, 0x6BDC44),
    "use_argument_registers": (0x39F910, 0x39FA23),
    "is_conditional_branch": (0x39A080, 0x39A08B),
    "descriptor_is_conditional_branch": (0x2DB630, 0x2DB653),
    "replace_unknown_modified_mask": (0x35E990, 0x35EB59),
    "replace_unknown_used_mask": (0x35EC9E, 0x35ED23),
    "clear_call_flags_use": (0x35EFFD, 0x35F06A),
}
NEW_PAGES = (0x6BD000, 0x821000, 0x822000)
PATHS = {
    0x35EA23: "return_mask",
    0x35EA48: "abi_clobbers",
    0x35ECCA: "argument_mask",
    0x35F033: "clear_flags_from_uses",
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x821F06], 0) == ABI_OPTION
    for site, mnemonic, operands in (
        (0x821F0D, "setne", "al"), (0x821F10, "mov", "dword ptr [rsi + 0x40], eax"),
        (0x82242B, "je", "0x822507"), (0x82250D, "call", "0x8227c0"),
        (0x35E9A7, "call", "0x822540"), (0x35EA35, "call", "qword ptr [rax + 0x628]"),
        (0x35EA8A, "call", "qword ptr [rax + 0x618]"), (0x35ECDC, "call", "qword ptr [rax + 0x610]"),
        (0x35ED1D, "call", "qword ptr [rax + 0x628]"), (0x35F031, "jne", "0x35f06a"),
        (0x35F063, "btr", "rax, r8"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, body in METHODS.values():
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + body
    roots = []
    for site, register in zip((0x39F956, 0x39F978, 0x39F997, 0x39F9B6, 0x39F9D5, 0x39F9F4), ARGUMENT_ROOTS):
        assert instructions[site].operands[1].imm == register
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * register, 4))
        roots.append(image.get_string_at_rva(REGISTER_TEXT + offset).decode())
    return dict(ranges=ranges, methods=METHODS, argument_roots=roots,
                synthetic_inputs=["no call graph", "live-out mask", "register alias caches", "CRT services"])


class LiveCallProbe(LiveTransferProbe):
    def __init__(self, image):
        super().__init__(image)
        for page in NEW_PAGES:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        for table, slot, body in METHODS.values():
            self.put(table + slot, "Q", body)
        for address in PATHS:
            self.machine.hook_add(UC_HOOK_CODE, self.note_path, begin=address, end=address)

    def note_path(self, uc, address, size, data):
        self.paths.append(PATHS[address])

    def setup_call_analysis(self, abi):
        self.setup_analysis(abi)
        self.put(MRI + 8, "I", REGISTER_COUNT)
        self.put(BC + 0x3F0, "Q", MRI)
        self.put(BUILDER + 0x60, "Q", MRI)
        assert self.invoke(CONSTRUCT, CALL_ANALYSIS, BC, BC + 0xB0, 0) == CALL_ANALYSIS
        assert self.get(CALL_ANALYSIS + 0x40, "I") == (int(abi),)
        assert self.get(CALL_ANALYSIS + 0x10, "Q") == (0,)
        self.put(ANALYSIS + 0x80, "Q", CALL_ANALYSIS)

    def call_transfer(self, opcode, name, abi, tail, indirect, live):
        self.setup_call_analysis(abi)
        target = (REGISTER, 0x7A) if indirect else (SYMBOL, 0)
        conditional = name == "JCC_1"
        operands = (target, (IMMEDIATE, 4)) if conditional else (target,)
        trailer = ((MARKER, 0), (IMMEDIATE, TAIL_CALL)) if tail else ()
        self.prepare_instruction(SOURCE, OPERANDS, opcode, (*operands, *trailer))
        before = self.instruction(SOURCE)
        assert before[0] == name and before[2] == LOCATION
        self.put_mask(EXIT, EXIT_WORDS, live)
        self.paths = []
        assert self.invoke(TRANSFER, ANALYSIS, ENTRY, SOURCE, EXIT) == ENTRY
        expected_paths = ["return_mask"]
        if abi:
            expected_paths.append("abi_clobbers")
        expected_paths.append("argument_mask")
        if not conditional:
            expected_paths.append("clear_flags_from_uses")
        assert self.paths == expected_paths, (name, abi, self.paths, expected_paths)

        returns = set().union(*(self.use_aliases[reg] for reg in RETURN_ROOTS))
        preserved = set().union(*(self.use_aliases[reg] for reg in PRESERVED_ROOTS))
        generated = returns | set().union(*(self.use_aliases[reg] for reg in ARGUMENT_ROOTS))
        if not tail:
            generated |= self.use_aliases[RSP] | self.use_aliases[SSP]
        if indirect:
            generated |= self.use_aliases[target[1]]
        if conditional:
            generated.add(EFLAGS)
        surviving = set(live) - returns
        if abi:
            surviving &= preserved
        expected = surviving | generated
        self.check_mask(ENTRY, expected)
        self.check_mask(EXIT, live)
        assert self.instruction(SOURCE) == before
        return expected


def compare(probe):
    shapes = (
        (0x454, "CALL64pcrel32", False, False), (0x455, "CALL64r", False, True),
        (0x7AD, "JMP_4", True, False), (0x7A7, "JMP64r", True, True),
        (0x797, "JCC_1", True, False),
    )
    live_sets = ((), (EFLAGS,), (RAX, EAX, 0x34, EFLAGS), (130,), tuple(range(REGISTER_COUNT)),
                 (0x7B, REGISTER_COUNT - 1))
    counts = dict(direct_call=0, indirect_call=0, direct_tail_call=0, indirect_tail_call=0, conditional_tail_call=0)
    examples = {}
    for alias in (False, True):
        probe.seed_aliases(alias, (*ARGUMENT_ROOTS, RSP, SSP, 0x7A))
        for (opcode, name, tail, indirect), abi, live in product(shapes, (False, True), live_sets):
            expected = probe.call_transfer(opcode, name, abi, tail, indirect, live)
            key = ("indirect" if indirect else "direct") + ("_tail_call" if tail else "_call")
            counts["conditional_tail_call" if name == "JCC_1" else key] += 1
            if alias and not tail and indirect and live == (EFLAGS,):
                examples[str(abi).lower()] = dict(eflags_in=EFLAGS in expected, size=len(expected))
    return dict(cases=counts, flags_live_out_example=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(LiveCallProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
