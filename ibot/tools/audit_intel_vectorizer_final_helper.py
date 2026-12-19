"""Replay nested body emission, final helper registration, and cache reuse."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_callee_recurrence import NESTED_RETURN, VectorizerCalleeRecurrenceProbe
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_x86_shortening import map_ranges


FINAL_READY, CACHE_HIT, SCANNED_CALLS = 0x34412B, 0x3443DC, 0x346AAB
RANGES = {
    "save_the_generated_body_for_the_nested_caller": (0x346CCA, 0x346CF3),
    "register_the_final_helper_after_nested_lowering": (NESTED_RETURN, 0x3446FC),
    "filter_rows_from_the_selected_body": (0x34477B, 0x34481A),
    "append_the_final_return": (0x344977, 0x3449BD),
    "erase_the_working_clone": (0x344A16, 0x344AA0),
    "publish_and_reuse_the_final_helper": (0x3443A4, 0x3443E5),
}
CODE = (0x11C000, 0x11D000, 0x279000, 0x2B2000, 0x338000, 0x82B000, 0x84B000, 0x84C000,
        0x84E000, 0x850000, 0x851000)
REBASED_SLOTS = {0x17533D8: 0x274340, 0x17535A0: 0x2796A0, 0x17535B8: 0x278B90}
BUILDER_METHODS = {0x1BA5070: 0x3A70D0, 0x1BA50A0: 0x3A7240}
LOADS = ("MOV64rm", "VMOVSSrm")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x346CD7, 0x344B00), (0x3446F7, 0x2FA710), (0x344A9B, 0x3380C0),
                         (0x3443BA, 0x82A420)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target)), hex(site)
    assert (instructions[0x346CEF].mnemonic, instructions[0x346CEF].op_str) == ("mov", "qword ptr [r12], rax")
    assert image.get_string_at_rva(rip_target(instructions[0x34468D], 1)) == b"FinalVectorFUNCat"
    image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocations = {entry.rva for block in image.DIRECTORY_ENTRY_BASERELOC for entry in block.entries if entry.type == 10}
    for slot, target in (REBASED_SLOTS | BUILDER_METHODS).items():
        assert slot in relocations and unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, relocated_slots=REBASED_SLOTS, builder_methods=BUILDER_METHODS,
                support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in CODE},
                fixtures=["original signature with three calls to a helper with 16 RIP-relative loads",
                          "matched integer and scalar floating-point helper inputs",
                          "the previous control relinks the latch and supplies both count types",
                          "resume original code through body emission, final registration, and call lookup"])


class VectorizerFinalHelperProbe(VectorizerCalleeRecurrenceProbe):
    heap_size = 0x1000000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site in self.service_hooks:
            if site & -0x1000 in CODE:
                self.machine.mem_write(site, b"\xc3")
        for slot, target in (REBASED_SLOTS | BUILDER_METHODS).items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", target)
        for site, callback in ((NESTED_RETURN, self.record_body), (FINAL_READY, self.record_final_helper),
                               (CACHE_HIT, self.record_hit)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def prepare_signature(self, mode, taken_exit):
        function, blocks = super().prepare_signature(mode, taken_exit)
        if self.helper_load == "VMOVSSrm":
            source, = self.pointer_vector(self.helper + 0x3E0)
            rows = self.read_block_code(source)
            destination = (REGISTER, self.register_ids["XMM0"])
            loads = tuple(row._replace(opcode=self.helper_load, operands=(destination, *row.operands[1:])) for row in rows[:-1])
            self.write_block_code(source, (*loads, rows[-1]), 0)
        return function, blocks

    def record_nested_call(self, uc, address, size, data):
        if not self.nested:
            self.body_slot, = self.get(uc.reg_read(x86.UC_X86_REG_RSP) + 0x20, "Q")
        super().record_nested_call(uc, address, size, data)

    def record_body(self, uc, address, size, data):
        assert uc.reg_read(x86.UC_X86_REG_RAX) & 255 == 1 and not self.body_rows
        blocks = self.pointer_vector(self.clone + 0x3E0)
        self.body, = self.get(self.body_slot, "Q")
        assert len(blocks) == 9 and self.body == blocks[-1]
        self.body_rows = self.read_block_code(self.body)

    def record_final_helper(self, uc, address, size, data):
        assert not self.final_helper and self.get(self.state + 0x38, "Q") == (0,)
        self.final_helper = uc.reg_read(x86.UC_X86_REG_RAX)

    def record_hit(self, uc, address, size, data):
        assert uc.reg_read(x86.UC_X86_REG_RBP) == self.helper and self.final_helper
        head, count = self.get(self.state + 0x30, "2Q")
        assert count == 1 and self.read_tree(head) == {self.helper: self.final_helper}
        self.cache_hits += 1

    def check_final_helper(self, taken_exit, load, *, count_mode="typed"):
        self.helper_load = load
        self.body_rows, self.final_helper, self.cache_hits = (), 0, 0
        self.check_nested(taken_exit, count_mode)
        self.preheader = self.pointer_vector(self.clone + 0x3E0)[0]
        self.preheader_predecessors, self.stack_ops = [], []
        self.machine.ctl_flush_tb()
        self.machine.emu_start(SCAFFOLD_RETURN, SCANNED_CALLS, count=12_000_000)
        stop = self.machine.reg_read(x86.UC_X86_REG_RIP)
        assert stop == SCANNED_CALLS and not self.locked, (load, taken_exit, hex(stop), self.cache_hits)
        assert self.requests == 1 and self.cache_hits == 2
        assert self.lift_order == [self.helper, self.function, self.clone, self.final_helper]
        head, count = self.get(self.context + 0xB0, "2Q")
        assert count == 2 and set(self.read_tree(head)) == {0x500, 0x602}
        tail, = self.get(head + 0x10, "Q")
        assert self.final_helper == tail + 0x28 and self.get(self.final_helper + 0x2B, "B") == (2,)
        assert self.get(self.final_helper + 0x58, "3Q") == (0x40, 0x602, 0x40)
        symbol, name = self.registered_symbol(self.final_helper)
        assert name == "FinalVectorFUNCat0x602"
        destination, = self.pointer_vector(self.final_helper + 0x3E0)
        helper_rows = self.read_block_code(destination)
        assert not self.pointer_vector(destination + 0x28)
        assert tuple(row.opcode for row in self.body_rows[-2:]) == ("CMP32rr", "JCC_1")
        assert helper_rows == (*self.body_rows[:-2], Row("RET64", 0))
        if load == "MOV64rm":
            assert helper_rows[:-1] == (Row("PHI", 0),) * 16
        else:
            ymm0 = (REGISTER, self.register_ids["YMM0"])
            rip = (REGISTER, self.register_ids["RIP"])
            for broadcast, move in zip(helper_rows[0:-1:2], helper_rows[1:-1:2], strict=True):
                assert broadcast.opcode == "VBROADCASTSSYrm" and broadcast.operands[1] == rip
                assert broadcast.operands[4][0] == SYMBOL
                assert move == Row("VMOVDQUYrr", 0, (ymm0, broadcast.operands[0]))
            assert len(helper_rows) == 33
        assert symbol
        counts = Counter(row.opcode for row in helper_rows)
        return dict(taken_exit=taken_exit, source_opcode=load, helper=name, registered_address=0x602,
                    removed_working_address=0x601, nested_body_rows=len(self.body_rows), final_rows=dict(counts),
                    cache_misses=self.requests, cache_hits=self.cache_hits)


def compare(probe):
    witnesses = [probe.check_final_helper(*args) for args in product((False, True), LOADS)]
    return dict(cases=len(witnesses), registered_helpers=len(witnesses),
                cache_hits=sum(row["cache_hits"] for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerFinalHelperProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
