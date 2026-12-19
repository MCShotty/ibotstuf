"""Replay Intel's guarded non-temporal loop with native CFG and branch construction."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, Uc
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_early_cfg import NativeEarlyCFG
from .audit_intel_icp_block_materialization import RANGES as BLOCK_RANGES
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_fetch import RANGES as INSERT_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL, TEMP_LABEL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_mispredict_conditional_lowering import RANGES as CONDITIONAL_RANGES
from .audit_intel_mispredict_region_entry import RANGES as REGION_RANGES
from .audit_intel_ntstore import CONVERSIONS, CREATE_CLONE, DEFAULT_THRESHOLD, LOOP, THRESHOLD_RVA, NtStoreProbe, control_rows
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_emission import BranchFixup, EmissionProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


METHODS = ((0x58, 0x39A0F0), (0x150, 0x39D120), (0x900, 0x3AE060), (0x910, 0x3AE200),
           (0x920, 0x39DE90), (0x938, 0x39D4D0), (0x940, 0x39DE20))
RANGES = {
    "create_and_adopt_fallback_block": (CREATE_CLONE, 0x337DB4),
    "destroy_unadopted_fallback": (0x337210, 0x3372A8),
    "build_store_alignment_test": (0x39D120, 0x39D1FC),
    "build_alignment_branch": (0x3AE060, 0x3AE12A),
    "adopt_block_after_loop": (0x29DD20, 0x29DF0E),
    "insert_block_into_layout": (0x2C2F20, 0x2C3114),
    "refresh_fragment_ordinals": (0x2C33A0, 0x2C3415),
    "make_room_in_owned_blocks": (0x28EF90, 0x28F14C),
    "copy_grown_block_vector": BLOCK_RANGES["copy_grown_block_vector"],
    "fill_pointer_slots": (0x2AF310, 0x2AF382),
    "initialize_inserted_pointer_slots": (0x2AF390, 0x2AF3F0),
    "find_pointer": (0x3B8340, 0x3B843C),
    "invert_branch_and_swap_edges": (0x2AD040, 0x2AD183),
    "can_invert_branch": (0x39A0F0, 0x39A103),
    "reverse_branch_condition_and_target": (0x3AE200, 0x3AE2A1),
    "swap_successors_and_counts": (0x2C4340, 0x2C4373),
    "append_jump_to_target_block": (0x2C4380, 0x2C447C),
    "dynamic_branch_predicate": (0x30EE10, 0x30EE6A),
    "read_default_condition": CONDITIONAL_RANGES["get_default_x86_predicate"],
    "reverse_condition": CONDITIONAL_RANGES["invert_x86_predicate"],
    **{name: REGION_RANGES[name] for name in ("read_x86_condition", "is_x86_jcc_opcode")},
    **{name: INSERT_RANGES[name] for name in ("insert_instruction", "copy_instruction", "move_instruction")},
}
DATA = ((0x1B6E6E0, 0x1B6E6F0), (0x1754148, 0x1754150), (0x1EE21E8, 0x1EE21EB), (0x39DF10, 0x39DF50))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    assert struct.unpack("<2d", read_rva(image, 0x1B6E6E0, 16)) == (0.1, 0.9)
    for site, mnemonic, operands in (
        (0x337C83, "call", "0x29dd20"), (0x29DE92, "call", "0x2c2f20"),
        (0x39D12F, "mov", "qword ptr [rbp - 0x20], 0x1318"), (0x39D181, "mov", "qword ptr [rbp - 0x28], 0x1f"),
        (0x3AE06D, "mov", "dword ptr [rdx], 0x797"), (0x2AD126, "call", "0x2c4340"),
        (0x2AD164, "call", "qword ptr [rax + 0x910]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, methods=METHODS, profile_factors=[0.1, 0.9],
                fixtures=["decoded single-block natural loop and surrounding CFG", "assembler symbols, allocation and locks"])


class NtStoreLoopProbe(NativeEarlyCFG, NativeInlineBlocks, NtStoreProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.clone_provider)
        self.install_native_blocks(image)
        self.install_early_cfg(image)
        map_ranges(self.machine, image, (*RANGES.values(), (0x172C660, 0x172C661)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(0x2218000, 0x1000, UC_PROT_READ)
        self.put(THRESHOLD_RVA, "I", DEFAULT_THRESHOLD)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        self.machine.hook_del(self.service_hooks[TEMP_LABEL])
        for address, callback in ((TEMP_LABEL, self.no_reusable_label), (0x172C660, self.compare_bytes)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def no_reusable_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.mc_context
        uc.reg_write(UC_X86_REG_RAX, 0)

    def compare_bytes(self, uc, address, size, data):
        left, right, length = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        a, b = bytes(uc.mem_read(left, length)), bytes(uc.mem_read(right, length))
        uc.reg_write(UC_X86_REG_RAX, ((a > b) - (a < b)) & 0xFFFFFFFF)

    def expression_for(self, label):
        address = self.reserve(0x20)
        self.put(address, "B7xQQ", 2, 0, label)
        return address

    def replay(self, code, counts, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.new_labels = False, []
        self.context, self.mc_context, self.function, loop, owned, state = (
            self.reserve(size) for size in (0x480, 0x800, 0x500, 0x48, 8, 0x30)
        )
        expressions, asm_info, subtarget, jump_tables = (self.reserve(size) for size in (0x600, 0x40, 0x40, 0x40))
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x380, "Q", subtarget)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        put_address_tree(self, jump_tables, ())
        self.put(self.function + 0x3A8, "Q", jump_tables)
        labels = tuple(self.reserve(0x28) for _ in range(3))
        entry_count, body_count, backedge_count, exit_count = counts
        entry, self.source, leave = self.setup_function(self.function, labels, entry_count, 1.0)
        for block, count in ((entry, entry_count), (self.source, body_count), (leave, exit_count)):
            self.put(block + 0x98, "Q", count)
        preheader = (Row("TEST64ri32", 0x3000, ((REGISTER, self.registers.index("R8")), (IMMEDIATE, 0))),)
        branch = Row("JCC_1", 0x4080, ((SYMBOL, self.expression_for(labels[1])), (IMMEDIATE, 5)))
        self.write_block_code(entry, preheader, spare)
        self.write_block_code(self.source, (*code, branch), 0)
        self.write_block_code(leave, (Row("RET64", 0x5000),), 0)
        self.add_edge(entry, self.source, entry_count, 7)
        self.add_edge(self.source, self.source, backedge_count, 9)
        self.add_edge(self.source, leave, exit_count, 11)
        self.put(owned, "Q", self.source)
        self.put(loop + 0x20, "3Q", owned, owned + 8, owned + 8)
        returned = self.call(LOOP, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, loop), (UC_X86_REG_R8, self.context)), count=360_000)
        assert returned & 0xFF == 1 and self.get(state + 0x10, "I") == (1,) and not self.locked
        blocks = self.pointer_vector(self.function + 0x3E0)
        assert len(blocks) == 4 and (blocks[0], blocks[1], blocks[3]) == (entry, self.source, leave)
        assert self.pointer_vector(self.function + 0x410) == blocks
        assert len(self.new_labels) == 1 and self.get(blocks[2] + 0x70, "Q") == tuple(self.new_labels)
        assert tuple(self.get(block + 0xA0, "2I") for block in blocks) == tuple((i, i) for i in range(4))
        assert all(self.get(block + 0x90, "I") == (16,) for block in blocks[1:3])
        return self.describe_graph(blocks, ())


def compare(image):
    probe = NtStoreLoopProbe(image)
    encoder = EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    selector = Uc(UC_ARCH_X86, UC_MODE_64)
    start = 0x10000
    selector.mem_map(start, 0x1000)
    vstore, wstore = control_rows(probe.registers)[2][0]
    vload, vcopy = control_rows(probe.registers)[4][0]
    arithmetic = control_rows(probe.registers)[10][0][1:5]
    aligned = wstore._replace(operands=(*wstore.operands[:3], (IMMEDIATE, 0), *wstore.operands[4:]))
    aligned_offset = aligned._replace(location=0x4030, operands=(*aligned.operands[:3], (IMMEDIATE, 32), *aligned.operands[4:]))
    cases = {
        "aligned_shared_base": (aligned, aligned_offset),
        "two_bases_with_offset": (vstore, wstore),
        "reversed_stores": (wstore, vstore),
        "loads_and_copies": (vload, vcopy),
        "trailing_load": (wstore, vload),
        "trailing_store": (vload, wstore),
        "arithmetic_and_stores": (vstore, *arithmetic, wstore),
    }
    profiles = ((31000, 130000, 90001, 301), (3, 100000, 7, 2), (0, 100000, UNKNOWN_COUNT, 0),
                (0xFEDCBA9876543210, 1 << 63, (1 << 63) - 1, 1), (UNKNOWN_COUNT,) * 4)
    totals, witnesses = Counter(), {}
    for (case, code), counts, spare in product(cases.items(), profiles, (0, 4)):
        actual = probe.replay(code, counts, spare)
        selected = code[-1].operands[0][1]
        assert actual == expected_graph(code, counts, selected, probe.registers.index("R8")), (case, counts, actual)
        layout, decoded, encodings = encode_graph(actual, encoder, decoder, probe.opcodes)
        register = probe.registers[selected]
        expected_register = {"XMM0": "RAX", "YMM1": "RCX"}.get(register, register)
        guard, branch = decoded[0][-2:]
        assert guard.mnemonic == "test" and guard.reg_name(guard.operands[0].reg).upper() == expected_register
        assert guard.operands[1].imm == 31 and branch.mnemonic == "jne" and branch.operands[0].imm == layout[2]
        assert layout[1] >= branch.address + branch.size
        selector.mem_write(start, encodings[0])
        selector.ctl_remove_cache(start, start + 0x1000)
        for value, destination in ((0x2000, layout[1]), (0x2008, layout[2])):
            unrelated = value ^ 8
            selector.reg_write(UC_X86_REG_RAX, value if expected_register == "RAX" else unrelated)
            selector.reg_write(UC_X86_REG_RCX, value if expected_register == "RCX" else unrelated)
            selector.emu_start(start, start + 0x1000, count=3)
            assert selector.reg_read(UC_X86_REG_RIP) == start + destination
        stores = tuple((row, row.operands[0].mem) for row in decoded[1] if row.mnemonic == "vmovntdq")
        expected_stores = tuple(row for row in code if row.opcode in CONVERSIONS)
        for (instruction, address), row in zip(stores, expected_stores, strict=True):
            assert instruction.reg_name(address.base).upper() == probe.registers[row.operands[0][1]]
            assert address.disp == row.operands[3][1]
        totals.update(cases=1, fallback_blocks=1, non_temporal_stores=len(stores), fixed_branches=4, selector_executions=2,
                      vector_register_guards=expected_register != register)
        if counts == profiles[0] and spare == 0:
            witnesses[case] = dict(
                selected_register=register, test=guard.op_str, test_bytes=bytes(guard.bytes).hex(),
                entry_branch_bytes=bytes(branch.bytes).hex(), block_offsets=layout,
                block_bytes=[data.hex() for data in encodings],
                stores=[row.op_str for row, _ in stores], block_counts=[block[0] for block in actual],
                edges=[block[2] for block in actual],
            )
    return dict(comparison=dict(totals), witnesses=witnesses)


def expected_graph(code, counts, selected, entry_register):
    entry_count, body_count, reentries, exit_count = counts
    entry = (Row("TEST64ri32", 0x3000, ((REGISTER, entry_register), (IMMEDIATE, 0))),
             Row("TEST64ri32", 0, ((REGISTER, selected), (IMMEDIATE, 31))),
             Row("JCC_1", 0, ((SYMBOL, 2), (IMMEDIATE, 5))))
    rewritten = tuple(row._replace(opcode=CONVERSIONS.get(row.opcode, row.opcode)) for row in code)
    temporal = (*code, Row("JCC_1", 0x4080, ((SYMBOL, 2), (IMMEDIATE, 5))))
    non_temporal = (*rewritten, Row("JCC_1", 0x4080, ((SYMBOL, 1), (IMMEDIATE, 5))),
                    Row("JMP_1", 0, ((SYMBOL, 3),)))
    return (
        (entry_count, entry, ((2, int(entry_count * 0.1), 0), (1, int(entry_count * 0.9), 0)), ()),
        (body_count, non_temporal, ((1, reentries, 9), (3, exit_count, 11)), (0, 1)),
        (int(body_count * 0.1), temporal, ((2, int(reentries * 0.1), 0), (3, exit_count, 0)), (2, 0)),
        (exit_count, (Row("RET64", 0x5000),), (), (1, 2)),
    )


def encode_graph(graph, encoder, decoder, opcodes):
    def encode(row):
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
        encoder.set_instruction(opcodes[row.opcode], operands)
        return encoder.encode()

    layout = []
    end = 0
    for number, (_, rows, _, _) in enumerate(graph):
        offset = (end + 15) & -16 if number in (1, 2) else end
        layout.append(offset)
        end = offset + sum(len(encode(row)[0]) for row in rows)
    decoded, encodings = [], []
    for offset, (_, rows, _, _) in zip(layout, graph, strict=True):
        block = bytearray()
        result = []
        for row in rows:
            address = offset + len(block)
            data, fixup = encode(row)
            target = next((layout[value] for kind, value in row.operands if kind == SYMBOL), None)
            assert (fixup is None) == (target is None)
            if not data:
                assert row.opcode == "PHI" and fixup is None
                continue
            if fixup:
                delta = target - address - len(data)
                assert fixup == BranchFixup(6, 1, -1) and -128 <= delta <= 127
                data = encoder.apply_fixup(delta)
            instruction, = decoder.disasm(data, address)
            assert instruction.size == len(data)
            if fixup:
                assert instruction.operands[0].imm == target
            result.append(instruction)
            block.extend(data)
        decoded.append(tuple(result))
        encodings.append(bytes(block))
    return layout, decoded, encodings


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
