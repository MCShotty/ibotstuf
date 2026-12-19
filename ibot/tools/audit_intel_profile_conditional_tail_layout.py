"""Verify how native conditional-tail blocks enter ownership and layout lists."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_ntstore_loop import RANGES as LAYOUT_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profile_conditional_tail import ADOPT_BLOCKS, ENTRY, ConditionalTailProbe
from .audit_intel_split_function_order import FILL, ISA_FEATURES
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "adopt_pending_conditional_tail_blocks": (ADOPT_BLOCKS, 0x2A6D14),
    "release_pending_block_storage": (0x2AB670, 0x2AB6FF),
    **{name: LAYOUT_RANGES[name] for name in ("insert_block_into_layout", "refresh_fragment_ordinals",
                                          "make_room_in_owned_blocks", "copy_grown_block_vector",
                                          "fill_pointer_slots", "initialize_inserted_pointer_slots", "find_pointer")},
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x2A6BDA, "edi, dword ptr [rcx + 0xa0]"), (0x2A6BE7, hex(0x28EF90)),
        (0x2A6C1E, "qword ptr [rax + r9*8], rdx"), (0x2A6C4A, "dword ptr [rcx + 0xa0], esi"),
        (0x2A6C89, "r10, qword ptr [r15 + rdi*8]"), (0x2A6CEB, hex(0x2C2F20)),
        (0x2A6CF7, hex(0x2C33A0)), (0x2A6D01, hex(0x2AB670)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ConditionalTailLayoutProbe(ConditionalTailProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (FILL, FILL + 1)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((ISA_FEATURES, ISA_FEATURES + 4),), UC_PROT_READ, reuse_pages=True)
        self.put(ISA_FEATURES, "I", 0)
        self.machine.mem_write(FILL, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=FILL, end=FILL)

    def fill(self, vm, address, size, data):
        output, value, count = (vm.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert value == 0 and 0 <= count <= 0x1000
        if count:
            vm.mem_write(output, bytes(count))
        vm.reg_write(UC_X86_REG_RAX, output)

    def read_vector(self, object, offset):
        begin, count, capacity = self.get(object + offset, "QII")
        assert count <= capacity
        return begin, self.get(begin, f"{count}Q")

    def adopt(self, order, selected, spare_owned, spare_layout):
        function = self.setup_tail_fixture(0x3F800000, 301)
        size = len(order)
        blocks = tuple(self.reserve(0xD0) for _ in order)
        owned_capacity, layout_capacity = size + spare_owned, size + spare_layout
        owned, layout = self.reserve(8 * owned_capacity), self.reserve(8 * layout_capacity)
        fragments, fragment = self.reserve(8), self.reserve(0x20)
        self.put(function + 0x3E0, "QII", owned, size, owned_capacity)
        self.put(function + 0x400, "QIIQII", fragments, 1, 1, layout, size, layout_capacity)
        self.put(owned, f"{size}Q", *blocks)
        self.put(layout, f"{size}Q", *(blocks[i] for i in order))
        self.put(fragments, "Q", fragment)
        self.put(fragment, "QIII", function + 0x400, 0, 0, size)
        sources = []
        for i, block in enumerate(blocks):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x80, "I", 0x18 + 16 * i)
            self.put(block + 0xA0, "3I", i, order.index(i), 41 + i)
            form = "conditional_tail" if i in selected else "branch"
            source = self.seed_source(block, 0x5400100 + 16 * i, form, 0x40 + 4 * i, 17 + i, 8 + i, bool(i & 1))
            sources.append(source)
            successors, profiles = self.reserve(16), self.reserve(32)
            self.put(block + 0x28, "QIIQII", successors, 0, 2, profiles, 0, 2)
        self.call(ENTRY, function)
        assert not self.locked and len(self.labels) == len(selected)
        final_owned, owned_list = self.read_vector(function, 0x3E0)
        final_layout, layout_list = self.read_vector(function, 0x410)
        assert owned_list[:size] == blocks and len(owned_list) == len(layout_list) == size + len(selected)
        assert (final_owned != owned) == (len(selected) > spare_owned)
        assert (final_layout != layout) == (len(selected) > spare_layout)
        added = owned_list[size:]
        before = tuple(blocks[i] for i in order)
        index = order.index(size - 1) + 1
        assert layout_list == (*before[:index], *added, *before[index:])
        assert self.get(fragment + 0x0C, "2I") == (0, len(layout_list))
        for i, block in enumerate(owned_list):
            assert self.get(block + 0xA0, "I") == (i,)
        for i, block in enumerate(layout_list):
            assert self.get(block + 0xA4, "I") == (i,)
            assert self.get(block + 0xBC, "I") == (0,)
        for src, new_block, label in zip(selected, added, self.labels, strict=True):
            assert self.normalized(sources[src])[1][0] == (SYMBOL, label)
            assert self.get(new_block + 0x70, "Q") == (label,)
            instruction, = self.get(new_block, "Q")
            assert self.normalized(instruction)[1][0] == (SYMBOL, 0x5400100 + 16 * src)
            assert self.get(new_block + 0x98, "Q") == (17 + src,)
            _, successors = self.read_vector(blocks[src], 0x28)
            assert successors == (new_block,)
        return [owned_list.index(block) for block in layout_list]


def compare(image):
    probe = ConditionalTailLayoutProbe(image)
    witnesses = []
    for (order, selected), spare_owned, spare_layout in product(
        (((0,), ()), ((0,), (0,)), ((0, 1, 2, 3), (0, 2)), ((2, 3, 1, 0), (0, 2)), ((2, 3, 1, 0), (1, 3)),
         ((3, 0, 1, 2), (0, 1, 2, 3)), ((3, 0, 1, 2), ())), (0, 1, 8), (0, 1, 8),
    ):
        final = probe.adopt(order, selected, spare_owned, spare_layout)
        witnesses.append(dict(original_layout=order, outlined_sources=selected, spare_owned=spare_owned,
                              spare_layout=spare_layout, final_layout=final))
    return dict(cases=len(witnesses), adopted_blocks=sum(len(row["outlined_sources"]) for row in witnesses), witnesses=witnesses)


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
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded function and one fragment", "temporary labels, symbol expressions and allocation"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
