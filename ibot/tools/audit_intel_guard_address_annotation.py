"""Recover the native annotation on absolute indirect-call comparison addresses."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_decoded_call_promotion import FORMS, compare as compare_selection
from .audit_intel_icp_index_vector import DESTINATIONS, IMMEDIATE, MARKER, OPERANDS, REGISTER, SOURCE
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL, SECOND_SYMBOL
from .audit_intel_icp_target_vector import ANNOTATE, ANNOTATION_VALUES, R10, R11, TargetVectorProbe, compare_blocks
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


NAME = b"NeedOriginalAddress"
NAME_PTR, WRITER_NAME_PTR = 0x1EFFE98, 0x1ED2A29
TAG = 0x73
RANGES = {
    "create_and_attach_boolean_annotation": (ANNOTATE, 0x2AA686),
    "find_annotation_tag_on_instruction": (0x310A10, 0x310A6D),
    "set_absolute_guard_original_address_flag": (0x3B0A21, 0x3B0A55),
    "writer_find_original_address_annotation": (0x1585CA, 0x15867F),
}
SERVICES = {"intern_name": 0x16D9A0, "get_arena": 0x172950, "allocate_owner": 0x281FF0}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, pointer in ((0x3B0A21, NAME_PTR), (0x1585F3, WRITER_NAME_PTR)):
        assert rip_target(instructions[site], 1) == pointer and image.get_string_at_rva(pointer) == NAME
    for site, operand in ((0x2AA668, "0x172c00"), (0x3B0A4B, "0x2aa530"), (0x3B0A50, "byte ptr [rax], 1"),
                          (0x1585DA, "qword ptr [rcx + rdx], rax"), (0x158619, "0x1424f0"),
                          (0x158638, "0x310a10"), (0x15866D, "0x11f020")):
        assert instructions[site].op_str == operand, hex(site)
    return ranges


class BooleanAnnotationOwner:
    annotation_name = NAME
    annotation_name_rva = NAME_PTR
    annotation_tag = TAG

    def install_boolean_annotations(self, image):
        self.machine.hook_del(self.annotation_hook)
        map_ranges(self.machine, image, (RANGES["create_and_attach_boolean_annotation"], RANGES["find_annotation_tag_on_instruction"],
                                         *((entry, entry + 1) for entry in SERVICES.values())),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for name, entry in SERVICES.items():
            self.machine.mem_write(entry, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=entry, end=entry)
        self.machine.hook_add(UC_HOOK_CODE, self.record_flag, begin=0x2AA685, end=0x2AA685)

    def intern_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        assert (pointer, length) == (self.annotation_name_rva, len(self.annotation_name))
        uc.reg_write(UC_X86_REG_RAX, self.annotation_tag)

    def get_arena(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (BUILDER, 0)
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION_VALUES)

    def allocate_owner(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (
            ANNOTATION_VALUES, 16, 8,
        )
        assert len(self.annotation_values) < 3
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION_VALUES + 16 * len(self.annotation_values))

    def record_flag(self, uc, address, size, data):
        flag = uc.reg_read(UC_X86_REG_RAX)
        assert flag == ANNOTATION_VALUES + 16 * len(self.annotation_values) + 8
        assert self.get(flag - 8, "QB") == (0x1753EC8, 0)
        self.annotation_values.append(flag)


class GuardAnnotationProbe(BooleanAnnotationOwner, TargetVectorProbe):
    def __init__(self, image, *, on_annotation=None):
        super().__init__(image)
        self.install_boolean_annotations(image)
        self.totals, self.witnesses = Counter(), {}
        self.on_annotation = on_annotation

    def replay(self, decoded, opcode, operands, block_count, candidates, admitted):
        identities = {FIRST_SYMBOL: DESTINATIONS, SECOND_SYMBOL: DESTINATIONS + 0x40, 0: 0}
        targets = tuple((identities[row.symbol], row.address) for row in admitted)
        self.put_instruction(SOURCE, OPERANDS, opcode, 0, decoded.address, operands)
        scratch_exhausted = {R10, R11} <= {value for kind, value in operands if kind == REGISTER}
        for relative in (False, True):
            blocks = self.run_targets(targets, (), relative)
            self.totals["runs"] += 1
            if scratch_exhausted:
                assert not blocks and not self.annotation_values
                self.totals["scratch_exhausted"] += 1
                continue
            compare_blocks(self, blocks, targets, operands, (), tail=False, relative=relative, location=decoded.address)
            pointers = iter(self.annotation_values)
            for index, (symbol, _) in enumerate(targets):
                operands_written = blocks[2 * index][1][0][3]
                if symbol and not relative:
                    flag = next(pointers)
                    assert operands_written[2:] == ((MARKER, 0), (IMMEDIATE, (TAG << 56) | (flag - 8)))
                    assert self.get(flag, "B") == (1,)
                    if self.on_annotation is not None:
                        self.on_annotation(decoded, operands_written, admitted[index])
                    self.totals["original_address_annotations"] += 1
                    self.witnesses.setdefault("absolute_symbol", dict(source=decoded, opcode="MOV64ri", tag=TAG, value=1))
                else:
                    assert all(kind != MARKER for kind, _ in operands_written)
                    self.totals["relative_symbols" if symbol else "numeric_addresses"] += 1
            assert next(pointers, None) is None


def compare(image):
    probe = GuardAnnotationProbe(image)
    selection = compare_selection(image, forms=(*FORMS, "41ffd2", "43ff54daa0"), on_selection=probe.replay)
    return dict(totals=dict(probe.totals), witnesses=probe.witnesses, selection_sha256=selection["result_sha256"])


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["decoded-promotion-guards.json"],
                  fixtures=["simulated annotation name interning and owner allocation",
                            "native creation and insertion of instruction annotations"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
