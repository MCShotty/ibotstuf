"""Continue the changed caller through the original vectorizer driver's return."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_caller_emission import VectorizerCallerEmissionProbe
from .audit_intel_vectorizer_driver_discovery import CODE as CLEANUP_CODE, DATA, EXIT_RANGE
from .audit_intel_vectorizer_driver_lowering import ADVANCE
from .audit_intel_vectorizer_driver_prefix import DONE
from .audit_intel_vectorizer_final_helper import LOADS
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges


VISIT, SELECTED = 0x3470B0, 0x347127
RANGES = {"advance_after_mutating_the_function_tree": (ADVANCE, DONE), "release_the_compiler_and_return": EXIT_RANGE}
CODE = (*CLEANUP_CODE, 0x517000)
METHODS = {0x1BF3230: 0x500E30, 0x1BF32E0: 0x51E5F0}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x347E58, "je", hex(VISIT)), (0x347E66, "mov", "qword ptr [r15], 0"),
        (0x347E7A, "call", "0x82f0f0"), (0x347E9A, "call", "0x5a0df0"), (0x347EA7, "mov", "rax, r15"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, cleanup_methods=METHODS,
                support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in (*CODE, *DATA)},
                fixtures=["same changed caller and final helper as the caller emission replay",
                          "continue the existing driver frame before invoking any separate branch repair",
                          "original tree iteration, output store, and compiler cleanup"])


class VectorizerDriverReturnProbe(VectorizerCallerEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in DATA), UC_PROT_READ, reuse_pages=True)
        image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        pages = set(CODE) | set(DATA)
        for block in image.DIRECTORY_ENTRY_BASERELOC:
            for entry in block.entries:
                if entry.type == 10 and entry.rva & -0x1000 in pages:
                    absolute, = unpack("<Q", read_rva(image, entry.rva, 8))
                    self.put(entry.rva, "Q", absolute - image.OPTIONAL_HEADER.ImageBase)
        for site in self.service_hooks:
            if site & -0x1000 in pages:
                self.machine.mem_write(site, b"\xc3")
        for address, target in METHODS.items():
            self.put(address, "Q", target)
        for site in (VISIT, SELECTED):
            self.machine.hook_add(UC_HOOK_CODE, self.record_visit, begin=site, end=site)

    def record_visit(self, uc, address, size, data):
        node = uc.reg_read(x86.UC_X86_REG_RSI)
        key, = self.get(node + 0x20, "Q")
        if address == VISIT:
            self.visited.append(key)
        else:
            self.selected.append(key)

    def check_return(self, taken_exit, load, *, count_mode="typed"):
        self.visited, self.selected = [], []
        blocks, original_symbol, final_symbol = self.lower_caller(taken_exit, load, count_mode=count_mode)
        helper_blocks = self.pointer_vector(self.final_helper + 0x3E0)
        rows = tuple(self.read_block_code(block) for block in (*blocks, *helper_blocks))
        edges = tuple(self.pointer_vector(block + 0x28) for block in (*blocks, *helper_blocks))
        compiler, = self.get(self.module + 0x1D0, "Q")
        impl, = self.get(compiler, "Q")
        frame = self.machine.reg_read(x86.UC_X86_REG_RBP)
        output, = self.get(frame + 0x28, "Q")
        assert self.get(output, "Q") == (MASK64,)
        assert self.allocations[self.module] == 0x1E8 and self.allocations[impl] == 0xC28
        allocated = set(self.allocations)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(ADVANCE, RETURN, count=5_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and not self.locked
        assert self.machine.reg_read(x86.UC_X86_REG_RSP) == self.stack_pointer + 8
        assert self.machine.reg_read(x86.UC_X86_REG_RAX) == output and self.get(output, "Q") == (0,)
        assert self.visited == [0x500, 0x602] and self.selected == [0x500]
        assert self.module not in self.allocations and impl not in self.allocations
        assert self.pointer_vector(self.function + 0x3E0) == blocks
        assert self.pointer_vector(self.final_helper + 0x3E0) == helper_blocks
        assert tuple(self.read_block_code(block) for block in (*blocks, *helper_blocks)) == rows
        assert tuple(self.pointer_vector(block + 0x28) for block in (*blocks, *helper_blocks)) == edges
        assert self.calls(self.read_block_code(blocks[2])) == original_symbol
        assert self.calls(self.read_block_code(blocks[-1])) == final_symbol
        head, count = self.get(self.context + 0xB0, "2Q")
        assert count == 2 and set(self.read_tree(head)) == {0x500, 0x602}
        assert self.get(head + 0x10, "Q")[0] + 0x28 == self.final_helper
        return dict(taken_exit=taken_exit, source_helper_load=load, visited=self.visited, selected=self.selected,
                    result_word=0, caller_blocks=len(blocks), helper_blocks=len(helper_blocks), compiler_released=True,
                    module_released=True, tracked_releases=len(allocated - self.allocations.keys()))


def compare(probe):
    witnesses = [probe.check_return(*args) for args in product((False, True), LOADS)]
    return dict(returns=len(witnesses), visited_functions=sum(len(row["visited"]) for row in witnesses),
                selected_functions=sum(len(row["selected"]) for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverReturnProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
