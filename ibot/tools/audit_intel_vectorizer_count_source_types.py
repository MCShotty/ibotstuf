"""Trace the x86 register classes used to type a forward-vectorizer count source."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack_from

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_driver_lowering import VectorizerDriverLoweringProbe
from .audit_intel_vectorizer_entry_values import REGISTER_TYPE, TYPE_OFFSETS, VectorizerEntryValueProbe
from .audit_intel_vectorizer_latch_count_types import TYPE_RESOLVED
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


INITIALIZE = (0x2DB7E5, 0x2DB81F)
RANGES = {
    "initialize_x86_register_class_storage": INITIALIZE,
    "count_builder_source_and_table": (0x3A5A1C, TYPE_RESOLVED + 3),
    "narrow_source_id_before_calling_the_builder": (0x115E85C, 0x115E891),
    "look_up_integer_type_in_four_register_classes": (REGISTER_TYPE, 0x3A117D),
    "x86_virtual_register_threshold": (0x3A7150, 0x3A715B),
}
WIDTHS = (8, 16, 32, 64)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x2DB814], 1) == REG_CLASS_TABLE
    assert (instructions[0x2DB81B].mnemonic, instructions[0x2DB81B].op_str) == ("mov", "qword ptr [rcx + 0x18], rax")
    for address, mnemonic, operands in (
        (0x3A5A23, "movzx", "esi, r9w"), (0x3A5A2A, "jne", "0x3a5a41"),
        (0x3A5A38, "call", "qword ptr [rax + 0x568]"), (0x115E887, "movzx", "r9d, bp"),
        (0x3A1179, "xor", "eax, eax"), (0x3A7150, "cmp", "rdx, 0x190"),
    ):
        assert (instructions[address].mnemonic, instructions[address].op_str) == (mnemonic, operands)
    assert unpack_from("<Q", read_rva(image, VTABLE + 0x568, 8))[0] == image.OPTIONAL_HEADER.ImageBase + REGISTER_TYPE
    return ranges


def check_class_table(image):
    probe = VectorizerEntryValueProbe(image)
    probe.heap_cursor, probe.allocations = probe.heap_base, {}
    module, context, compiler_state = probe.prepare_register_context(REGISTER_COUNT)
    compiler, = probe.get(module + 0x1D0, "Q")
    info, = probe.get(context + 0x3F0, "Q")
    probe.put(info + 8, "I", 0)
    probe.put(info + 0x18, "Q", 0)
    map_ranges(probe.machine, image, (INITIALIZE,), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    probe.machine.reg_write(x86.UC_X86_REG_RSP, probe.stack_pointer)
    probe.machine.reg_write(x86.UC_X86_REG_RCX, info)
    probe.machine.emu_start(*INITIALIZE, count=40)
    assert probe.machine.reg_read(x86.UC_X86_REG_RIP) == INITIALIZE[1]
    assert probe.get(info + 8, "I") == (REGISTER_COUNT,) and probe.get(info + 0x18, "Q") == (REG_CLASS_TABLE,)

    members = {rva: ids for rva, _, _, _, ids in register_classes(image)}
    by_register, class_rows = {}, []
    for width, (delta, type_offset) in zip(WIDTHS, TYPE_OFFSETS, strict=True):
        row = REG_CLASS_TABLE + delta
        data = read_rva(image, row, 32)
        mask_rva = unpack_from("<Q", data, 8)[0] - image.OPTIONAL_HEADER.ImageBase
        mask = read_rva(image, mask_rva, unpack_from("<H", data, 22)[0])
        ids = sorted(members[row])
        assert ids == [i for i in range(8 * len(mask)) if mask[i // 8] & (1 << (i % 8))]
        assert not by_register.keys() & set(ids)
        by_register.update((register, (width, compiler_state + type_offset)) for register in ids)
        class_rows.append(dict(width=width, descriptor_rva=row, mask_rva=mask_rva, mask_bytes=len(mask),
                               mask_sha256=hashlib.sha256(mask).hexdigest(), register_ids=ids))

    counts, bytes_by_id = Counter(), bytearray()
    for register in range(1 << 16):
        width, pointer = by_register.get(register, (0, 0))
        actual = probe.call(REGISTER_TYPE, ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, register),
                                            (x86.UC_X86_REG_R8, compiler), (x86.UC_X86_REG_R9, info)))
        assert actual == pointer, register
        counts[width] += 1
        bytes_by_id.append(width)
    assert max(by_register) == 371 and sum(counts.values()) == 65536
    return dict(installed_table_rva=REG_CLASS_TABLE, physical_descriptors=REGISTER_COUNT, classes=class_rows,
                native_lookups=len(bytes_by_id), inferred_width_counts=dict(sorted(counts.items())),
                maximum_typed_id=max(by_register), width_by_id_sha256=hashlib.sha256(bytes_by_id).hexdigest())


class BoundSourceProbe(VectorizerDriverLoweringProbe):
    def __init__(self, image):
        super().__init__(image)
        self.lookup_sources = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_info, begin=REGISTER_TYPE, end=REGISTER_TYPE)

    def prepare_plan_loop(self, *args, entry_rows=(), **kwargs):
        base, bound, *following = entry_rows
        if self.source != "MOV64rr":
            bound = Row(self.source, bound.location, (bound.operands[0], (IMMEDIATE, 16)))
        return super().prepare_plan_loop(*args, entry_rows=(base, bound, *following), **kwargs)

    def record_info(self, machine, address, size, user_data):
        if self.lookup_pending:
            info = machine.reg_read(x86.UC_X86_REG_R9)
            compiler = machine.reg_read(x86.UC_X86_REG_R8)
            assert self.get(info + 8, "I") == (REGISTER_COUNT,)
            assert self.get(info + 0x18, "Q") == (REG_CLASS_TABLE,)
            assert self.get(compiler, "Q")[0] + 0x860 == self.integer_type
            self.lookup_sources.append(machine.reg_read(x86.UC_X86_REG_EDX))

    def check_source(self, source_opcode, bound, taken_exit):
        self.source = source_opcode
        self.lookup_sources.clear()
        self.run_driver(bound, taken_exit, "untyped")
        source = self.register_ids[bound]
        first, second = self.builder_calls
        temporary = first["destination"]
        assert self.lookup_sources == [source, temporary] and temporary == 400
        assert (first["fixture_type_bits"], first["inferred_type_bits"]) == (None, 64)
        assert (second["fixture_type_bits"], second["inferred_type_bits"]) == (None, None)
        assert second["destination"] == 404 and self.machine.reg_read(x86.UC_X86_REG_RIP) == TYPE_RESOLVED
        return dict(bound_register=bound, preheader_opcode=self.source, taken_exit=taken_exit,
                    bound_immediate=None if self.source == "MOV64rr" else 16, loop_checks=len(self.gates),
                    native_backedge_count=self.counts[0], lookup_sources=self.lookup_sources.copy(),
                    builder_calls=self.builder_calls.copy())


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
    ranges = observe(args.dll, image)
    table = check_class_table(image)
    probe = BoundSourceProbe(image)
    witnesses = [probe.check_source(*case) for case in
                 product(("MOV64rr", "MOV64ri32", "MOV64ri"), ("R8", "R10"), (False, True))]
    result = dict(sha256=digest, ranges=ranges, class_table=table, loop_count=len(witnesses),
                  fixtures=["original x86 class-table initialization stores and four integer class masks",
                            "component calls for every distinct 16-bit immediate-builder source",
                            "selected decoded counted loops with addition flattening disabled to measure both type lookups",
                            "read-only observation through the original second type lookup return"],
                  witnesses=witnesses)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
