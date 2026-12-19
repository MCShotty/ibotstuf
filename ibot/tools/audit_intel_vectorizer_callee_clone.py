"""Replay the native driver through creation and lift of a vector helper clone."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE, Row
from .audit_intel_inline_multiblock import FILL, LOCK, MAKE_LABEL, UNLOCK
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_callee import CONSTANTS
from .audit_intel_vectorizer_driver_context import VISIT
from .audit_intel_vectorizer_loop_filter import GATES, SURVIVORS
from .audit_intel_vectorizer_lowering_recurrences import CALLOC, STRLEN
from .audit_intel_vectorizer_opcode_tables import ATEXIT
from .audit_intel_vectorizer_signature_driver import VectorizerSignatureDriverProbe
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges


CLONE_REQUEST, CLONE_READY, NESTED_LOWER = 0x344126, 0x344480, 0x34464C
INSERT_CALL_SYMBOL = 0x2AE7A0
RANGES = {
    "look_up_and_create_a_vector_callee": (0x344090, 0x3441E4),
    "name_and_register_the_working_clone": (0x343090, 0x3431A4),
    "copy_one_source_block": (0x343219, 0x3432D7),
    "insert_entry_and_initialize_the_loop_counter": (0x343836, 0x34396D),
    "emit_increment_and_latch_compare": (0x343B26, 0x343C5A),
    "discover_lift_and_lower_the_synthetic_loop": (0x34453A, 0x344651),
}
CODE = (
    0x141000, 0x216000, 0x291000, 0x298000, 0x299000, 0x2A9000, 0x2AA000, 0x2AE000,
    0x2B8000, 0x2C2000, 0x2C5000, 0x2EF000, 0x2FA000, 0x2FE000, 0x2FF000, 0x303000,
    0x304000, 0x30D000, 0x311000, 0x337000, 0x346000, 0x39A000, 0x3A2000, 0x3AC000,
    0x453000, 0x481000, 0x4AE000, 0x4C2000, 0x4EE000, 0x501000, 0x502000, 0x505000,
    0x51A000, 0x53E000, 0x55D000, 0x5C4000, 0x613000, 0x7D1000, 0x826000, 0x828000,
    0x82A000, 0x82E000, 0x82F000, 0x831000, 0x832000, 0x833000, 0x837000, 0x838000,
    0x839000, 0x83B000, 0xAD7000, 0xB1D000, 0xB5A000, 0xB5B000,
)
DATA = (0x1753000, 0x1EFD000, 0x1F5F000, 0x1F9A000)
METHODS = {0x1BA4F98: 0x3A5790, 0x1BA5580: 0x3AC090}
ZERO_PAGE = 0x2202000


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((CLONE_REQUEST, 0x344440), (0x343187, 0x2FA710), (0x34322E, 0x29CA60),
                         (0x343886, 0x29CA60), (0x344558, 0x299AE0), (0x3445B0, 0x82A420),
                         (NESTED_LOWER, 0x346770)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target)), hex(site)
    for site, expected in ((0x3430DD, b"0x"), (0x3430EB, b"VectorFUNCat")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == expected
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    section = image.get_section_by_rva(ZERO_PAGE)
    delta = ZERO_PAGE - section.VirtualAddress
    assert section.SizeOfRawData <= delta and delta + 0x1000 <= section.Misc_VirtualSize
    return dict(ranges=ranges, methods=METHODS, support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest()
                                                     for page in (*CODE, *DATA)}, zero_page=ZERO_PAGE, fixtures=[
        "original pass construction and admitted decoded signature from the vectorizer driver replay",
        "section lookup, assembler name storage, and mutable symbol map for native function registration",
        "one source helper with a straight-line body and a return, referenced three times by the selected loop",
        "both caller branch polarities and two source helper addresses and profile counts",
    ])


class VectorizerCalleeCloneProbe(VectorizerSignatureDriverProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in DATA), UC_PROT_READ, reuse_pages=True)
        for site in (*self.service_hooks, FILL, LOCK, UNLOCK, MAKE_LABEL, CALLOC, STRLEN, ALIGNED_ALLOCATE,
                     ALLOCATION_FREE, ATEXIT):
            if site & -0x1000 in CODE:
                self.machine.mem_write(site, b"\xc3")
        for slot, target in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", target)
        self.machine.mem_map(ZERO_PAGE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, callback in ((CLONE_REQUEST, self.record_request), (CLONE_READY, self.record_clone),
                               (NESTED_LOWER, self.record_nested_call)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def stop_empty(self, uc, address, size, data):
        if address == SURVIVORS:
            self.admitted = True
        else:
            super().stop_empty(uc, address, size, data)

    def prepare_registration(self, *, section_rva=0x400, section_bytes=None):
        names = self.reserve(0x48)
        self.put(self.context + 0x88, "2Q", names, 0)
        self.put(names, "3QH", names, names, names, 0x101)
        size = 0x1000 if section_bytes is None else len(section_bytes)
        sections, objects, section, data, triple = (self.reserve(n) for n in (0xA0, 0xA0, 0xF0, size, 0x40))
        if section_bytes is not None:
            self.machine.mem_write(data, section_bytes)
        put_address_tree(self, sections, ((section_rva, section),))
        put_address_tree(self, objects, ())
        self.put(self.context + 0x78, "2Q", sections, 1)
        self.put(self.context + 0x2D8, "2Q", objects, 0)
        self.put(section, "Q", self.context)
        self.put(section + 0x38, "4Q", data, size, section_rva, size)
        self.put(section + 0x68, "I", 4)
        self.put(self.context + 0x380, "Q", triple)
        self.put(triple + 0x20, "I", 0x26)
        self.put(triple + 0x34, "I", 3)
        self.put(self.mc_context + 0x5D8, "Q", self.mc_context + 0xE0)

        table = self.context + 0x2E8
        sentinel, = self.get(table + 8, "Q")
        initial_bucket, = self.get(table + 0x18, "Q")
        last, first = self.get(initial_bucket, "2Q")
        associations = tuple(self.get(node + 0x10, "2Q") for node in (first, last))
        buckets, result, argument = (self.reserve(n) for n in (0x80, 0x10, 8))
        self.put(table, "f4x7Q", 1.0, sentinel, 0, buckets, buckets + 0x80, buckets + 0x80, 7, 8)
        self.put(sentinel, "2Q", sentinel, sentinel)
        self.put(buckets, "16Q", *((sentinel,) * 16))
        for symbol, owner in associations:
            self.put(argument, "Q", symbol)
            self.call(INSERT_CALL_SYMBOL, ((x86.UC_X86_REG_RCX, table), (x86.UC_X86_REG_RDX, result),
                                           (x86.UC_X86_REG_R8, argument)), count=10_000)
            entry, added = self.get(result, "QB")
            assert added and self.get(entry + 0x10, "2Q") == (symbol, 0)
            self.put(entry + 0x18, "Q", owner)

    def record_lowering(self, uc, address, size, data):
        self.lifted = self.read_tree(self.get(self.module, "Q")[0])[self.function]
        self.function_analysis, = self.get(self.function + 0xB0, "Q")
        loop_info, = self.get(self.function + 0xA8, "Q")
        loop, = self.read_vector(loop_info + 0x18)
        self.caller_args = (self.state, loop, self.module)
        self.setup_backend = 0
        super().record_lowering(uc, address, size, data)

    def record_request(self, uc, address, size, data):
        assert self.admitted and self.get(self.state + 0x38, "Q") == (0,)
        args = tuple(uc.reg_read(register) for register in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX,
                                                           x86.UC_X86_REG_R8, x86.UC_X86_REG_R9))
        target, = self.get(self.module + 0x1E0, "Q")
        assert args == (self.state, self.helper, self.module, target)
        self.requests += 1

    def record_clone(self, uc, address, size, data):
        self.clone = uc.reg_read(x86.UC_X86_REG_RAX)

    def registered_symbol(self, function):
        cell, = self.get(function + 0x30, "Q")
        symbol, = self.get(cell, "Q")
        entry, = self.get(symbol - 8, "Q")
        length, = self.get(entry, "Q")
        return symbol, bytes(self.machine.mem_read(entry + 0x18, length)).decode("ascii")

    def record_nested_call(self, uc, address, size, data):
        assert uc.reg_read(x86.UC_X86_REG_RCX) == self.state and uc.reg_read(x86.UC_X86_REG_R8) == self.module
        assert uc.reg_read(x86.UC_X86_REG_R9) & 255 == 1
        self.nested_loop = uc.reg_read(x86.UC_X86_REG_RDX)
        uc.emu_stop()

    def check_clone(self, taken_exit, address, profile, *, zero_option=None, expected_counter=400, expected_bound=404):
        self.lift_order, self.differences = [], []
        self.admitted, self.requests, self.clone, self.nested_loop = False, 0, 0, 0
        self.gates.clear()
        self.counts.clear()
        self.load = "VMOVSSrm"
        self.seed_arithmetic_defaults(zero_option)
        self.function, blocks = self.prepare_signature("exact", taken_exit)
        source, = self.pointer_vector(self.helper + 0x3E0)
        source_body = self.read_block_code(source)
        self.put(source + 0x98, "Q", profile)
        self.put(self.helper + 0x58, "3Q", 0x40, address, 0x40)
        self.prepare_registration()
        self.put(CONSTANTS, "3Q", 0, 0, 0)
        self.state, output = self.create_pass_state(), self.reserve(8)
        self.put(output, "Q", MASK64)
        self.put(self.stack_pointer, "Q", RETURN)
        self.module, _, self.main = self.setup_native_module(self.context, self.stack_pointer, state=self.state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, NESTED_LOWER + 5, count=5_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NESTED_LOWER and self.requests == 1 and not self.locked
        assert tuple(name for _, name in self.gates) == tuple(GATES.values())
        assert self.counts == [("add", (MASK64, ("register", "R10")))]
        assert self.lift_order == [self.helper, self.function, self.clone]
        assert self.get(self.state + 0x38, "Q") == (0,) and self.get(output, "Q") == (MASK64,)
        assert self.read_block_code(source) == source_body

        clone_address = address + 1
        head, functions = self.get(self.context + 0xB0, "2Q")
        registered, = self.get(head + 0x10, "Q")
        assert functions == 2 and self.clone == registered + 0x28 and self.get(registered + 0x20, "Q") == (clone_address,)
        assert self.get(self.clone + 0x58, "3Q") == (0x40, clone_address, 0x40)
        assert self.get(self.clone + 0x2B, "B") == (2,)
        symbol, name = self.registered_symbol(self.clone)
        assert name == f"VectorFUNCat0x{clone_address:x}"
        table = self.context + 0x2E8
        sentinel, length = self.get(table + 8, "2Q")
        assert length == 3
        node, = self.get(sentinel, "Q")
        symbols = {}
        for _ in range(length):
            assert node != sentinel
            key, owner = self.get(node + 0x10, "2Q")
            symbols[key] = owner
            node, = self.get(node, "Q")
        assert node == sentinel and symbols[symbol] == self.clone

        cloned = self.pointer_vector(self.clone + 0x3E0)
        assert len(cloned) == 4 and source not in cloned
        indexes = {block: i for i, block in enumerate(cloned)}
        edges = tuple(tuple(indexes[target] for target in self.pointer_vector(block + 0x28)) for block in cloned)
        assert edges == ((1,), (2,), (1, 3), ())
        assert self.read_vector(self.nested_loop + 0x20) == cloned[1:3]
        generated = tuple(self.read_block_code(block) for block in cloned)
        assert generated[1] == source_body[:-1] and generated[3] == (Row("RET64", 0),)
        counter, bound = (REGISTER, expected_counter), (REGISTER, expected_bound)
        assert generated[0] == (Row("XOR32rr", 0, (counter, counter, counter)),)
        increment, compare, backedge = generated[2]
        assert increment == Row("ADD32ri", 0, (counter, counter, (IMMEDIATE, 1)))
        assert compare == Row("CMP32rr", 0, (counter, bound))
        label, = self.get(cloned[1] + 0x70, "Q")
        assert backedge.opcode == "JCC_1" and backedge.operands[0][0] == SYMBOL and backedge.operands[1] == (IMMEDIATE, 5)
        assert self.get(backedge.operands[0][1] + 0x10, "Q") == (label,)
        clone_count, = self.get(cloned[1] + 0x98, "Q")
        assert clone_count == (0 if profile == MASK64 else profile)

        native_lifts = self.read_tree(self.get(self.module, "Q")[0])
        backend, cache = self.get(self.state + 0x20, "2Q")
        assert set(native_lifts) == set(self.lift_order) and backend != self.backend
        assert self.get(cache, "5Q") == (0, 0, 0, backend, self.module)
        source_calls = self.read_block_code(blocks[2])[:3]
        assert all(row.opcode == "CALL64pcrel32" and row.operands == source_calls[0].operands for row in source_calls)
        return dict(taken_exit=taken_exit, source_address=address, generated_address=clone_address, generated_name=name,
                    source_profile=None if profile == MASK64 else profile, copied_profile=clone_count,
                    cloned_instructions=len(generated[1]), successors=edges, loop_blocks=(1, 2),
                    counter_register=counter[1], bound_register=bound[1], still_source_calls=len(source_calls))


def compare(probe):
    witnesses = [probe.check_clone(*args) for args in product((False, True), (0x600, 0x6AC), (MASK64, 9600))]
    return dict(cases=len(witnesses), cloned_functions=len(witnesses), nested_lowering_calls=len(witnesses),
                copied_instructions=sum(witness["cloned_instructions"] for witness in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCalleeCloneProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
