"""Replay Intel's Aligner callback and feed its block decisions to both writers."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.alignment import (
    AlignmentBlock, AlignmentOptions, FunctionAlignmentOptions, select_block_alignments, select_function_alignment,
)
from ibot.reference.function_splitting import fragment_emission_offsets
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, NOP_BYTES, BlockAlignmentProbe
from .audit_intel_block_alignment_selection import (
    ARENA, CONTEXT, FUNCTION, INSTRUCTIONS, PASS_CALLBACK, STATS, BlockAlignmentSelectionProbe,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS, ALIGN_SECONDARY, FragmentEmissionProbe
from .audit_intel_x86_emission import ENCODER, ENCODER_VTABLE
from .audit_intel_x86_shortening import map_ranges


FUNCTION_ALIGNMENT, SKIP_FUNCTION = 0x398AE0, 0x399040
CREATE_CONTEXT, CREATE_OBJECT, DESTROY_CONTEXT = 0x285F10, 0x291240, 0x2869D0
FUNCTION_LIMIT = 0x220C340
OPTION_SITES = (
    ("align-funcs", 0x220C500, 0x2167A8, 0x2167E0, 7, "B", 0),
    ("use-compact-aligner", 0x220C180, 0x2166A8, 0x2166E0, 7, "B", 1),
    ("align-functions", 0x2216DF8, 0x21CD7B, 0x21CDB3, 10, "I", 64),
    ("align-functions-max-bytes", 0x220C5E0, 0x21648B, 0x2164C3, 10, "I", 32),
    ("aligner-func-max", FUNCTION_LIMIT, 0x2168AB, 0x2168EB, 10, "I", 0),
    ("align-blocks", ALIGN_BLOCKS, 0x22B648, 0x22B680, 7, "B", 1),
    ("preserve-blocks-alignment", ALIGN_SECONDARY, 0x2091F8, 0x209188, 7, "B", 0),
)
CODE = {
    "alignment_callback": (PASS_CALLBACK, 0x39900C),
    "compact_function_alignment": (FUNCTION_ALIGNMENT, 0x398E54),
    "check_alignment_function_limit": (SKIP_FUNCTION, 0x399063),
}
RANGES = {
    **CODE,
    "schedule_alignments": (0x3988A9, 0x3989C7),
    **{f"name_{name}": (label, label + 7) for name, _, label, _, _, _, _ in OPTION_SITES},
    **{f"initialize_{name}": (init, init + length) for name, _, _, init, length, _, _ in OPTION_SITES},
}
CALLBACK, PREDICATE, TARGET, OBJECT, OBJECT_TABLE, ENCODER_FACTORY, OBJECT_DROP, ENCODER_DROP = (
    ARENA + n for n in (0x1000, 0x1040, 0x1100, 0x1200, 0x1300, 0x1400, 0x1410, 0x1420)
)
INITIAL_FUNCTION = (4, 3, 5)
ENCODED = {"r": "c3", "m": "4889c8", "a": "4883c0fd", "w": "48b80807060504030201", "n": "90", "p": ""}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    defaults = {}
    for name, option, label, init, _, width, value in OPTION_SITES:
        assert image.get_string_at_rva(rip_target(instructions[label], 1)) == name.encode("ascii")
        assert rip_target(instructions[init], 0) == option and instructions[init].operands[1].imm == value
        defaults[name] = dict(rva=option, initializer=init, value=value, width=struct.calcsize(width))
    assert rip_target(instructions[0x3988DD], 1) == 0x1B6EEC0
    assert struct.unpack("<Q", read_rva(image, 0x1B6EED0, 8)) == (image.OPTIONAL_HEADER.ImageBase + SKIP_FUNCTION,)
    for site, mnemonic, operands in (
        (0x3989BA, "mov", "edx, 2"), (0x3989C2, "call", "0x3208d0"),
        (0x398F67, "call", "0x398ae0"), (0x398FB4, "call", "0x398450"),
        (0x398B6D, "cmp", "dword ptr [rax + 0xbc], r12d"),
        (0x398E00, "mov", "word ptr [r8 + 0x88], ax"),
        (0x398E1A, "mov", "word ptr [r8 + 0x8a], ax"), (0x398E34, "mov", "word ptr [r8 + 0x8c], ax"),
        (0x39905B, "jbe", "0x399060"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, defaults=defaults,
                native_receipts=["block-alignment-selection.json", "block-alignment.json", "split-fragment-emission.json"],
                synthetic_inputs=["decoded x86 functions, profile counts and fragment assignments",
                                  "target object and encoder factories, lifetime callbacks and allocation"])


class AlignmentPipelineProbe(BlockAlignmentSelectionProbe):
    def __init__(self, image):
        super().__init__(image)
        services = {CREATE_CONTEXT: self.create_context, CREATE_OBJECT: self.create_object,
                    DESTROY_CONTEXT: self.destroy_context}
        map_ranges(self.machine, image, (*CODE.values(), *((a, a + 1) for a in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(CALLBACK, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        for (address, callback) in (*services.items(), (ENCODER_FACTORY, self.create_encoder),
                                    (OBJECT_DROP, self.destroy_object), (ENCODER_DROP, self.destroy_encoder)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for page in {option & -0x1000 for _, option, *_ in OPTION_SITES} - {0x220C000}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(CALLBACK + 8, "2Q", CONTEXT, STATS)
        self.put(PREDICATE + 8, "Q", STATS)
        self.put(CONTEXT + 0x388, "Q", TARGET)
        self.put(OBJECT, "Q", OBJECT_TABLE)
        self.put(OBJECT_TABLE, "Q", OBJECT_DROP)
        self.put(ENCODER_VTABLE, "Q", ENCODER_DROP)

    def create_context(self, uc, address, size, data):
        self.mc_context = uc.reg_read(UC_X86_REG_RCX)
        assert self.allocations[self.mc_context] == 0x970
        uc.reg_write(UC_X86_REG_RAX, self.mc_context)
        self.lifetime.append("context")

    def create_object(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (TARGET, self.mc_context)
        uc.reg_write(UC_X86_REG_RAX, OBJECT)
        self.lifetime.append("object")

    def create_encoder(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == self.mc_context
        uc.reg_write(UC_X86_REG_RAX, ENCODER)
        self.lifetime.append("encoder")

    def destroy_context(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.mc_context
        assert self.get(self.mc_context + 0xC8, "Q") == (OBJECT,)
        self.lifetime.append("release context")

    def destroy_object(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (OBJECT, 1)
        assert self.mc_context not in self.allocations
        self.lifetime.append("release object")

    def destroy_encoder(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (ENCODER, 1)
        self.lifetime.append("release encoder")

    def align(self, rows, fragments, profile, block_options, func_options, align_blocks, preserve, factory, prior):
        blocks = self.prepare_function(rows, *profile)
        layout, = self.get(FUNCTION + 0x410, "Q")
        self.put(FUNCTION + 0x3E0, "QI", layout, len(blocks))
        self.put(FUNCTION + 0x88, "3H", *INITIAL_FUNCTION)
        for block, fragment in zip(blocks, fragments, strict=True):
            self.put(block + 0xBC, "I", fragment)
            self.put(block + 0x90, "2I", *prior)
        self.set_block_options(block_options, 19)
        for (_, option, _, _, _, width, _), value in zip(
            OPTION_SITES, (*func_options, 0, align_blocks, preserve), strict=True,
        ):
            self.put(option, width, value)
        self.put(TARGET + 0x90, "Q", ENCODER_FACTORY if factory else 0)
        original_allocations = self.allocations.copy()
        self.lifetime = []
        self.call(PASS_CALLBACK, ((UC_X86_REG_RCX, CALLBACK), (UC_X86_REG_RDX, FUNCTION)), count=50_000)
        expected_lifetime = ["context", "object"]
        if factory:
            expected_lifetime += ["encoder", "release encoder"]
        assert self.lifetime == expected_lifetime + ["release context", "release object"]
        assert self.allocations == original_allocations
        return self.get(FUNCTION + 0x88, "3H"), *self.read_block_alignments(blocks)

    def skip(self, count, maximum):
        self.put(STATS + 0x40, "Q", count)
        self.put(FUNCTION_LIMIT, "I", maximum)
        return bool(self.call(SKIP_FUNCTION, ((UC_X86_REG_RCX, PREDICATE),)) & 0xFF)


def compare_fragment_writer(fragment_writer, layout, fragments, primary, preserve):
    groups = tuple(tuple(group) for _, group in groupby(zip(fragments, layout, strict=True), key=lambda row: row[0]))
    rows = tuple(tuple((boundary, limit, 0, tuple(INSTRUCTIONS[token][:2] for token in code))
                       for _, (boundary, limit, code) in group) for group in groups)
    actual = fragment_writer.emit(rows, align_primary=primary, align_secondary=preserve)
    padding = records = 0
    for group, (offsets, stream) in zip(groups, actual, strict=True):
        code = tuple("".join(ENCODED[token] for token in row[2]) for _, row in group)
        sizes = tuple((len(data) // 2, row[0], row[1]) for data, (_, row) in zip(code, group, strict=True))
        end, positions = fragment_emission_offsets(sizes, align=primary or preserve)
        assert offsets == (0, end, *positions)
        assert "".join(fragment[1] for fragment in stream if len(fragment) == 2) == "".join(code)
        observed_records = tuple(fragment for fragment in stream if len(fragment) == 3)
        expected_records = []
        running = 0
        for (size, alignment, maximum), position in zip(sizes, positions, strict=True):
            if (primary or preserve) and alignment > 1:
                boundary = 1 << (alignment.bit_length() - 1)
                expected_records.append((running, boundary, maximum or boundary))
            running = position + size
        assert observed_records == tuple(expected_records)
        records += len(observed_records)
        padding += end - sum(len(data) // 2 for data in code)
    return padding, records


def compare_byte_writer(byte_writer, layout):
    running = padding = jumps = 0
    for boundary, budget, code in layout:
        size = sum(INSTRUCTIONS[token][2] for token in code)
        gap = (-running) % boundary if boundary else 0
        suppressed = budget and gap > size
        if suppressed:
            gap = 0
        position, native_gap, effective = byte_writer.place(
            running, 0, size, boundary, optional=budget, shortened=False,
        )
        assert (position, native_gap, effective) == (running + gap, gap, 1 if suppressed else boundary)
        data = byte_writer.pad(running, threshold=DEFAULT_THRESHOLD, reserved=0)
        branch = bytes((0xEB, gap - 2)) if gap > DEFAULT_THRESHOLD else b""
        full, remainder = divmod(gap - len(branch), 10)
        assert data == branch + NOP_BYTES[10] * full + NOP_BYTES[remainder]
        running = position + size
        padding += gap
        jumps += bool(branch)
    return padding, jumps


def compare(image):
    probe = AlignmentPipelineProbe(image)
    fragment_writer, byte_writer = FragmentEmissionProbe(image), BlockAlignmentProbe(image)
    fixtures = (
        ((), ()),
        (((1001, "p", None), (1001, "mww", 101), (1001, "wr", None)), (0, 0, 0)),
        (((10, "aw", None), (1001, "rrrr", 0), (1500, "ww", 100), (1000, "rn", 12)), (0, 0, 1, 1)),
        (((10, "mww", None), (1600, "wwwwa", 0), (1900, "ar", 75), (1001, "p", 200)), (0, 0, 2, 3)),
        (((1001, "w", None), (1001, "ap", 101), (1500, "wwww", 0)), (1, 1, 1)),
    )
    function_options = (FunctionAlignmentOptions(), FunctionAlignmentOptions(True), FunctionAlignmentOptions(True, False),
                        FunctionAlignmentOptions(True, True, 0x10040, 0x10010))
    block_options = (AlignmentOptions(), AlignmentOptions(24), AlignmentOptions(64))
    totals = Counter(replays=0, block_changes=0, function_changes=0, fragment_alignments=0,
                     fragment_padding=0, writer_padding=0, writer_jumps=0, function_limit_checks=0)
    digest = hashlib.sha256()
    for (rows, fragments), align, function, (primary, preserve), factory, profiled in product(
        fixtures, block_options, function_options, tuple(product((False, True), repeat=2)),
        (False, True), (False, True),
    ):
        profile = (100, 1.0, profiled)
        prior = (16, 0) if preserve else (1, 0)
        model_blocks = tuple(AlignmentBlock(count, tuple(INSTRUCTIONS[token][2] for token in code), edge)
                             for count, code, edge in rows)
        selected = select_block_alignments(model_blocks, *profile, align) if primary and not preserve else (None,) * len(rows)
        expected = tuple(prior if item is None else item for item in selected)
        function_sizes = tuple((fragment, sum(block.instruction_sizes))
                               for fragment, block in zip(fragments, model_blocks, strict=True))
        expected_function = select_function_alignment(INITIAL_FUNCTION, function_sizes, function)
        actual_function, actual_blocks, counter = probe.align(
            rows, fragments, profile, align, function, primary, preserve, factory, prior,
        )
        changes = sum(item is not None for item in selected)
        assert (actual_function, actual_blocks, counter) == (expected_function, expected, 19 + bool(changes))
        layout = tuple((boundary, budget, code) for (boundary, budget), (_, code, _) in zip(actual_blocks, rows, strict=True))
        fragment_padding, alignments = compare_fragment_writer(fragment_writer, layout, fragments, primary, preserve)
        writer_padding, writer_jumps = compare_byte_writer(byte_writer, layout)
        totals.update(replays=1, block_changes=changes, function_changes=actual_function != INITIAL_FUNCTION,
                      fragment_alignments=alignments, fragment_padding=fragment_padding,
                      writer_padding=writer_padding, writer_jumps=writer_jumps)
        digest.update(json.dumps((actual_function, layout, counter, fragment_padding, writer_padding, writer_jumps)).encode())
    for count, limit in product((0, 9, 10, 11, 0x100000000), (0, 10, 0xFFFFFFFF)):
        skip = probe.skip(count, limit)
        assert skip == (limit != 0 and count > limit)
        totals["function_limit_checks"] += 1
        digest.update(bytes((skip,)))
    return dict(**totals, result_sha256=digest.hexdigest())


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
