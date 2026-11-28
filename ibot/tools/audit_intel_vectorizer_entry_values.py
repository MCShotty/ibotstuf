"""Replay native abstract block initialization and entry register values."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lift_order import VectorizerLiftOrderProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT, decode_aliases
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


INIT_BLOCK, BIND_BLOCK, ENTRY_REGISTER = 0x828ED0, 0x8273C0, 0x829610
REGISTER_TYPE, STRLEN = 0x3A10B0, 0x172D390
TYPE_OFFSETS = ((0, 0x818), (0xE0, 0x830), (0x460, 0x848), (0x900, 0x860))
DEFAULT_TYPE = 0x6E0
RANGES = {
    "allocate_abstract_block_fields": (INIT_BLOCK, 0x82902A),
    "attach_source_block_and_seed_registers": (BIND_BLOCK, 0x82754D),
    "create_or_reuse_entry_register": (ENTRY_REGISTER, 0x8298C0),
    "initialize_abstract_register_value": (0x824D80, 0x824F37),
    "select_abstract_type_from_x86_class": (REGISTER_TYPE, 0x3A117D),
}
SUPPORT = (
    (0x4861D0, 0x4861FD), (0x481C10, 0x481C30), (0x486340, 0x4863A7),
    (0x4C12C0, 0x4C12CA), (0x4C13A0, 0x4C13DA), (0x824F40, 0x825006),
    (0x365530, 0x365671), (STRLEN, STRLEN + 1),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x8273FD, "call", "0x2c5210"), (0x82741D, "call", "0x829610"), (0x82745B, "call", "0x365530"),
        (0x8296B1, "call", "0x4861d0"), (0x8296DD, "call", "0x824d80"),
        (0x8296ED, "mov", "dword ptr [rdi + 0x110], eax"), (0x8296F7, "mov", "dword ptr [rdi + 0x114], eax"),
        (0x829721, "mov", "byte ptr [rdi + 0xe8], 1"), (0x8297B6, "mov", "word ptr [rsi + r15], 0x305f"),
        (0x82983C, "call", "qword ptr [rax + 0x568]"), (0x829872, "mov", "qword ptr [rax], rdi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x568, 8))[0] == image.OPTIONAL_HEADER.ImageBase + REGISTER_TYPE
    return dict(ranges=ranges, fixtures=["binary block records with ordered entry labels", "compiler context storage",
                                         "runtime allocation, copy, fill, and string length"])


class VectorizerEntryValueProbe(VectorizerLiftOrderProbe):
    heap_base = 0x7100000
    heap_size = 0x100000
    module_size = 0x1D8
    compiler_state_size = 0x900

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((REGISTER_TEXT, REGISTER_DESCS + 24 * REGISTER_COUNT),), UC_PROT_READ,
                   reuse_pages=True)
        self.machine.mem_write(STRLEN, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.strlen, begin=STRLEN, end=STRLEN)
        self.put(VTABLE + 0x568, "Q", REGISTER_TYPE)
        self.names = decode_aliases(image)[0]
        class_members = {rva: frozenset(registers) for rva, _, _, _, registers in register_classes(image)}
        self.types = []
        base = image.OPTIONAL_HEADER.ImageBase
        for delta, type_offset in TYPE_OFFSETS:
            row = REG_CLASS_TABLE + delta
            data = read_rva(image, row, 32)
            mask = struct.unpack_from("<Q", data, 8)[0] - base
            length, = struct.unpack_from("<H", data, 22)
            map_ranges(self.machine, image, ((row, row + 32), (mask, mask + length)), UC_PROT_READ, reuse_pages=True)
            self.put(row + 8, "Q", mask)
            self.types.append((class_members[row], type_offset))

    def strlen(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, bytes(uc.mem_read(pointer, 64)).index(0))

    def read_string(self, storage):
        length, capacity = self.get(storage + 0x10, "2Q")
        assert length <= capacity
        start = self.get(storage, "Q")[0] if capacity > 15 else storage
        return bytes(self.machine.mem_read(start, length)).decode("ascii")

    def expected_type(self, register):
        return next((offset for ids, offset in self.types if register in ids), DEFAULT_TYPE)

    def check_value(self, node, register, compiler_state):
        assert self.get(node, "B") == (0x1D,)
        assert self.get(node + 4, "I") == (0x40000001,)
        assert self.get(node + 8, "Q") == (compiler_state + self.expected_type(register),)
        assert self.get(node + 0xE8, "B") == (1,) and self.get(node + 0x110, "2I") == (register, register)
        name = self.names[register]
        assert self.read_string(node + 0xF0) == name
        assert self.read_string(node + 0x40) == name + "_0"
        operands, = self.get(node - 8, "Q")
        assert self.get(operands, "4Q") == (0, 0, 0, node)

    def read_vector(self, address):
        begin, end, limit = self.get(address, "3Q")
        assert begin <= end <= limit
        return self.get(begin, f"{(end - begin) // 8}Q") if begin else ()

    def prepare_register_context(self, count):
        module, context, compiler_context, compiler_state, info = (
            self.reserve(n) for n in (self.module_size, 0x480, 8, self.compiler_state_size, 0x80)
        )
        self.put(info, "QI", REGISTER_DESCS, count)
        self.put(info + 0x18, "Q", REG_CLASS_TABLE)
        self.put(info + 0x40, "Q", REGISTER_TEXT)
        self.put(compiler_context, "Q", compiler_state)
        self.put(module + 0x1D0, "Q", compiler_context)
        self.put(context + 0x3E8, "2Q", BUILDER, info)
        return module, context, compiler_state

    def replay_seeds(self, count, order, extra, visit_order):
        self.heap_cursor, self.allocations = self.heap_base, {}
        edges = ((1,), (2,), ())
        owner, blocks = self.prepare_graph(edges, ((), (0,), (1,)), order, extra)
        abstract, head = self.reserve(0x198), self.reserve(0x30)
        module, context, compiler_state = self.prepare_register_context(count)
        self.put(abstract + 0x188, "2Q", module, owner)
        self.put(abstract + 0x130, "2Q", head, 0)
        self.put(head, "3QH", head, head, head, 0x101)
        seed, attachments = None, 0
        for i in visit_order:
            lifted = self.reserve(0x148)
            assert self.call(INIT_BLOCK, ((UC_X86_REG_RCX, lifted),), count=2000) == lifted
            self.call(BIND_BLOCK, ((UC_X86_REG_RCX, lifted), (UC_X86_REG_RDX, context),
                                  (UC_X86_REG_R8, blocks[i]), (UC_X86_REG_R9, abstract)), count=1_500_000)
            assert self.get(lifted, "Q") == (blocks[i],) and self.get(lifted + 0x130, "Q") == (abstract,)
            for mask in (lifted + 0x98, lifted + 0xE0):
                buffer, size, capacity = self.get(mask, "QII")
                assert size == (count + 63) // 64 and size <= capacity
                assert self.get(mask + 0x40, "I") == (count,)
                assert self.get(buffer, f"{size}Q") == (0,) * size
            initial, current = self.read_vector(lifted + 0x28), self.read_vector(lifted + 0x40)
            assert initial == current
            expected_count = count if i == order[0] or i in extra else 0
            assert len(initial) == expected_count
            if expected_count:
                attachments += 1
                if seed is None:
                    seed = initial
                    assert len(set(seed)) == count
                    for register, pointer in enumerate(seed):
                        self.check_value(pointer, register, compiler_state)
                else:
                    assert initial == seed
            assert self.get(abstract + 0x138, "Q") == (count if seed is not None else 0,)
        return len(seed or ()), attachments


def compare(probe):
    totals = Counter()
    for count, order, with_secondary, visit in product(
        (0, 1, 8, 64, 65, 384, REGISTER_COUNT), ((0, 1, 2), (2, 1, 0)), (False, True), ((0, 1, 2), (2, 1, 0)),
    ):
        values, entries = probe.replay_seeds(count, order, (1,) if with_secondary else (), visit)
        totals.update(cases=1, attached_blocks=len(visit), distinct_values=values, value_reuses=values * max(0, entries - 1))
    names = ("RAX", "EAX", "AX", "AL", "RSP", "EFLAGS", "XMM0", "YMM0")
    return dict(totals=dict(totals), types={name: probe.expected_type(probe.names.index(name)) for name in names})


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerEntryValueProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
