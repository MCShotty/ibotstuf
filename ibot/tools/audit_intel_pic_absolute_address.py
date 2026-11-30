"""Recover native absolute PIC guard address binding and relocation diagnostics."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_branch_fixup import ASSEMBLER, BOUND, FRAGMENT, BranchFixupProbe
from .audit_intel_branch_layout import BUILDER
from .audit_intel_decoded_jump_guards import DecodedJumpGuards
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_selection import DecodedJumpSelection
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_function_data import BINARY_CONTEXT, CONTROLLER
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, RELOCATION_FLAG, RESOLVE, RESOLVED, SECOND_SYMBOL_MAP, WRITER
from .audit_intel_guard_absolute_relocation import MOV64RI, OriginalAddressAnnotationReader
from .audit_intel_guard_address_annotation import BooleanAnnotationOwner
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_jump_targets import JumpTargetProbe
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_promotion_guard_execution import STATIC_RVA
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


NAME = b"Mov64ImmToReg"
BUILDER_LITERAL, WRITER_LITERAL, TAG = 0x1F3EC38, 0x1ED4986, 0x76
STAGE, STAGED = 0x154FF2, 0x1543DB
APPEND_CHECK, OFFSET_CHECK = 0x157163, 0x158AFB
RANGES = {
    "mark_local_case_address_materialization": (0x3B0A55, 0x3B0A90),
    "recognize_absolute_move_during_staging": (STAGE, 0x15527E),
    "recognize_absolute_move_during_binding": (APPEND_CHECK, 0x157441),
    "conditionally_validate_absolute_move_target_offset": (0x158A6C, 0x158B05),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, literal in ((0x3B0A5C, BUILDER_LITERAL), (0x155010, WRITER_LITERAL),
                          (0x157227, WRITER_LITERAL), (0x158A81, WRITER_LITERAL)):
        assert rip_target(instructions[site], 1) == literal and image.get_string_at_rva(literal) == NAME
    for site, mnemonic, operands in (
        (0x3B0A86, "call", "0x2aa530"), (0x3B0A8B, "mov", "byte ptr [rax], 1"),
        (0x15505E, "jmp", "0x15520b"), (0x157275, "jmp", "0x157412"),
        (OFFSET_CHECK, "call", "0x11f020"), (0x158B00, "jmp", "0x158d42"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return ranges


class NativeJumpTargetProbe(BooleanAnnotationOwner, JumpTargetProbe):
    annotation_name = NAME
    annotation_name_rva = BUILDER_LITERAL
    annotation_tag = TAG

    def __init__(self, image):
        super().__init__(image)
        self.install_boolean_annotations(image)


class NativeAnnotatedJumpGuards(DecodedJumpGuards):
    target_builder_class = NativeJumpTargetProbe


class AbsoluteJumpWriter(OriginalAddressAnnotationReader, BranchFixupProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_address_annotation_reader(image)
        ranges = (RANGES["recognize_absolute_move_during_binding"], RANGES["conditionally_validate_absolute_move_target_offset"])
        map_ranges(self.machine, image, ranges, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        names = (WRITER_LITERAL, 0x1ED1E4D, 0x1ED5641)
        literals = tuple((rva, rva + len(image.get_string_at_rva(rva)) + 1) for rva in names)
        map_ranges(self.machine, image, literals, UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.check_offset, begin=OFFSET_CHECK, end=OFFSET_CHECK)

    def check_offset(self, vm, address, size, data):
        self.checked.append((vm.reg_read(x86.UC_X86_REG_RCX), vm.reg_read(x86.UC_X86_REG_RDX)))

    def write(self, prime, code, fixup, source, base, placement, target, *, registered, tagged, tag_value, flag):
        self.cursor, self.allocations, self.locked = HEAP, {}, False
        self.diagnostics, self.checked, self.local_resolutions = [], [], 0
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x2B0, "2Q", placement, base)
        self.put(CONTROLLER + 0x90, "Q", base)
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP, 0)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        self.seed_name(registered, name=NAME, tag=TAG, literal=WRITER_LITERAL)
        self.put(BINARY_CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(RELOCATION_FLAG, "B", flag)
        if tagged:
            owner = self.reserve(0x10)
            self.put(owner, "QB", 0x1753EC8, tag_value)
            prime += ((MARKER, 0), (IMMEDIATE, (TAG << 56) | owner))
        symbol = self.reserve(0x28)
        inst, descriptor = self.prepare_relative_instruction(MOV64RI, symbol, code, fixup.offset, fixup.kind, fixup.addend,
                                                             instruction_operands=prime)
        self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, target)
        for head in (FIRST_SYMBOL_MAP, SECOND_SYMBOL_MAP):
            put_address_tree(self, head, ())
        index = self.reserve(NODE_SIZE)
        put_address_tree(self, index, ())
        self.put(CONTROLLER + 0x358, "2Q", index, 0)
        self.put(CONTROLLER + 0x300, "3Q", 0, 0, 0)
        self.put(FRAME + 0x288, "Q", CONTROLLER + 0x300)
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        self.put(FRAME + 0x3B8, "Q", source)
        self.put(FRAME + 0x3C8, "Q", inst)
        self.put(FRAME + 0x3D8, "Q", descriptor)
        self.run_span(STAGE, STAGED, ((x86.UC_X86_REG_RSI, fixup.kind), (x86.UC_X86_REG_R13, FRAME + 0x2A0)))
        staging_diagnostics = tuple(self.diagnostics)
        assert self.get(FRAME + 0x3B8, "Q") == (source + len(code),)
        assert self.read_tree(index) == {inst: descriptor}
        assert self.pointers(CONTROLLER + 0x300) == (inst,)
        self.run_span(APPEND_CHECK, BOUND, ((x86.UC_X86_REG_RSI, inst), (x86.UC_X86_REG_R12, descriptor),
                                            (x86.UC_X86_REG_R13, source), (x86.UC_X86_REG_R15, 0)))
        binding_diagnostics = tuple(self.diagnostics[len(staging_diagnostics):])
        assert self.machine.reg_read(x86.UC_X86_REG_R13) == source
        field, = self.get(descriptor, "Q")
        assert self.get(field + 8, "Q") == (placement + source + fixup.offset,)
        queue, = self.get(CONTROLLER + 0x300, "Q")
        self.run_span(RESOLVE, RESOLVED, ((x86.UC_X86_REG_RAX, queue), (x86.UC_X86_REG_RDX, 0),
                                        (x86.UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert not self.locked
        late_diagnostics = tuple(self.diagnostics[len(staging_diagnostics) + len(binding_diagnostics):])
        output, length = self.get(descriptor + 0x10, "2Q")
        assert length == len(code)
        rows = (self.data_rows(WRITER + 0xF0), self.data_rows(WRITER + 0xD8))
        return bytes(self.machine.mem_read(output, length)), (staging_diagnostics, binding_diagnostics, late_diagnostics), rows


class AbsolutePicReplay:
    def __init__(self, image):
        self.builder = NativeAnnotatedJumpGuards(image)
        self.encoder = EmissionProbe(image)
        self.writer = AbsoluteJumpWriter(image)
        self.disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.disassembly.detail = True
        self.totals, self.witnesses, self.digest = Counter(), {}, hashlib.sha256()

    def replay(self, transfer, index, _count, targets, _ranked, selected, by_target, _instructions, _source):
        if not by_target:
            return
        builder = self.builder.target_builder
        for relative in (False, True):
            blocks = self.builder.build_target_guards(transfer, index, selected, relative)
            for (symbol, case), (_, (load, _, _)), value in zip(
                ((group.symbol, targets[group.indices[0]]) for group in selected), blocks[:-1], builder.annotation_values, strict=True,
            ):
                assert builder.get(value, "B") == (1,)
                assert load[3][-2:] == ((MARKER, 0), (IMMEDIATE, (TAG << 56) | (value - 8)))
                self.totals.update(relative_annotations=relative, absolute_annotations=not relative)
                if relative:
                    assert builder.symbol_value(load[3][4]) == symbol
                    continue
                prime = load[3][:2]
                assert builder.symbol_value(prime[1]) == symbol
                self.encoder.set_instruction(MOV64RI, (prime[0], (SYMBOL, EXPRESSION)))
                code, fixup = self.encoder.encode()
                assert (fixup.kind, fixup.offset, fixup.addend, len(code)) == (4, 2, 0, 10)
                for base, (registered, tagged, tag_value, flag) in product(BASES, (
                    (True, True, True, True), (True, True, False, True), (True, True, True, False),
                    (False, True, True, True), (True, False, False, True),
                )):
                    source = load[2]
                    placement, target = base + STATIC_RVA, base + STATIC_RVA + case
                    actual, diagnostics, rows = self.writer.write(prime, code, fixup, source, base, placement, target,
                                                                  registered=registered, tagged=tagged, tag_value=tag_value, flag=flag)
                    recognized = registered and tagged
                    assert diagnostics == (() if recognized else (0x1550DE,), () if recognized else (0x157361,),
                                           () if recognized and flag else (0x158CB9,)), diagnostics
                    assert self.writer.checked == ([(target, base)] if recognized and flag else [])
                    assert actual == code[:fixup.offset] + struct.pack("<Q", target)
                    assert rows == ([], [])
                    insn, = self.disassembly.disasm(actual, placement + source)
                    assert insn.mnemonic == "movabs" and insn.operands[1].imm == target
                    self.totals.update(writes=1, offset_checks=len(self.writer.checked), prep_diagnostics=len(diagnostics[0]),
                                       binding_diagnostics=len(diagnostics[1]), late_diagnostics=len(diagnostics[2]),
                                       relocation_rows=sum(map(len, rows)))
                    snapshot = dict(registered=registered, tagged=tagged, tag_value=tag_value, flag=flag, placement=placement,
                                    target=target, source=source, bytes=actual.hex(), diagnostic_returns=diagnostics, rows=rows)
                    self.digest.update(repr(snapshot).encode("ascii"))
                    self.witnesses.setdefault(f"{registered}_{tagged}_{tag_value}_{flag}", snapshot)


def compare(image):
    replay = AbsolutePicReplay(image)
    selection = DecodedJumpSelection(image, on_selection=replay.replay)
    labels = DecodedJumpLabels(image, on_binding=selection.replay)
    discovery = DecodedJumpTables(image, on_discovery=labels.replay)
    for registers, swapped, targets in product(REGISTER_SETS[:2], (False, True), TARGET_PATTERNS):
        discovery.replay(registers, swapped, True, False, 0, 9, targets)
    assert replay.totals["relative_annotations"] == replay.totals["absolute_annotations"]
    assert replay.totals["writes"] == 10 * replay.totals["absolute_annotations"] > 0
    return dict(totals=dict(replay.totals), witnesses=replay.witnesses, result_sha256=replay.digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["pic-target-execution.json", "guard-address-annotation.json"],
                  fixtures=["copied native target guard and staged local symbol address",
                            "native boolean marker insertion with name interning and owner storage supplied by the fixture",
                            "flag controls, supplied placement addresses and returning diagnostic callbacks"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
