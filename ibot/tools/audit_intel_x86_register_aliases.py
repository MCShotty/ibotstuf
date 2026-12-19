"""Rebuild Intel's x86 register alias caches from its native register metadata."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_aggressive_index import REGISTER_COUNT, SUPER_REGISTERS, SUPER_REGISTERS_END
from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_vector import HEAP, HEAP_SIZE
from .audit_intel_icp_jump_validation import ENTRY_SP, RETURN
from .audit_intel_icp_live_solver import GRAPHS, SolverProbe
from .audit_intel_icp_live_transfer import ALL_ALIASES, DEFINED_ALIASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER


INIT_REGISTERS, INIT_ALIASES = 0x2DB7C0, 0x30EF40
GET_ALIASES, LIST_ALIASES = 0x30EF10, 0x784180
REG_UNIT_ROOTS, REG_UNIT_COUNT = 0x1803330, 0xDD
RANGES = {
    "initialize_register_info": (INIT_REGISTERS, 0x2DBA41),
    "initialize_alias_bitvectors": (INIT_ALIASES, 0x30F3DA),
    "get_alias_bitvector": (GET_ALIASES, 0x30EF36),
    "build_alias_list_from_register_units": (LIST_ALIASES, 0x78474E),
    "sort_alias_list": (0x784FC0, 0x7853FC),
    "choose_sort_pivot": (0x785400, 0x78554A),
    "update_alias_list_storage": (0x5966B0, 0x59674C),
}
CALL_SITE = (0x399DA1, 0x399DA9)
DATA = {
    "register_deltas": (SUPER_REGISTERS, SUPER_REGISTERS_END),
    "register_names": (REGISTER_TEXT, REGISTER_DESCS),
    "register_descriptors": (REGISTER_DESCS, REG_UNIT_ROOTS),
    "register_unit_roots": (REG_UNIT_ROOTS, REG_UNIT_ROOTS + 4 * REG_UNIT_COUNT),
}
MRI, RAW_ALIASES, READ_LIST = 0x1430000, 0x1430200, 0x1433000
ALIAS_ROW_SIZE, LIST_ROW_SIZE = 72, 24


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {**RANGES, "builder_calls_alias_init": CALL_SITE})
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x608, 8))[0] == base + GET_ALIASES
    for site, target in ((0x2DB7F3, REGISTER_DESCS), (0x2DB829, SUPER_REGISTERS), (0x2DB866, REG_UNIT_ROOTS)):
        assert rip_target(instructions[site], 1) == target
    for site, mnemonic, operands in (
        (0x399DA4, "call", "0x30ef40"), (0x2DB7EC, "mov", "dword ptr [rcx + 0x24], 0xdd"),
        (0x30F18E, "call", "0x784180"), (0x30F232, "mov", "edx, dword ptr [rax + rcx*8 + 4]"),
        (0x30F369, "or", "qword ptr [r8], rdx"), (0x784236, "shr", "rcx, 0xc"),
        (0x78423A, "and", "edx, 0xfff"), (0x784554, "call", "0x784fc0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    data = {name: hashlib.sha256(read_rva(image, begin, end - begin)).hexdigest()
            for name, (begin, end) in DATA.items()}
    return dict(ranges=ranges, metadata=data, register_count=REGISTER_COUNT, register_units=REG_UNIT_COUNT,
                storage_fixtures=["alias list vector storage", "alias bitvector capacity", "CRT services"])


def decode_aliases(image):
    assert REG_UNIT_ROOTS - REGISTER_DESCS == REGISTER_COUNT * 24
    descriptors = tuple(struct.iter_unpack("<6I", read_rva(image, REGISTER_DESCS, REGISTER_COUNT * 24)))
    names = tuple(image.get_string_at_rva(REGISTER_TEXT + row[0]).decode("ascii") for row in descriptors)
    deltas = tuple(value for value, in struct.iter_unpack(
        "<h", read_rva(image, SUPER_REGISTERS, SUPER_REGISTERS_END - SUPER_REGISTERS),
    ))
    roots = tuple(struct.iter_unpack("<HH", read_rva(image, REG_UNIT_ROOTS, 4 * REG_UNIT_COUNT)))

    def decode(start, offset):
        result = []
        while deltas[offset]:
            start += deltas[offset]
            offset += 1
            result.append(start)
        return result

    uses, defines = {0: {0}}, {0: {0}}
    for register, (_, sub, _, _, encoded_units, _) in enumerate(descriptors[1:], start=1):
        start, diff = encoded_units & 0xFFF, encoded_units >> 12
        uses[register] = {register}
        for unit in (start, *decode(start, diff)):
            for root in roots[unit]:
                if root:
                    uses[register].update((root, *decode(root, descriptors[root][2])))
        defines[register] = {register, *decode(register, sub)}
    for register in range(REGISTER_COUNT):
        assert defines[register] <= uses[register]
        assert all(register in uses[alias] for alias in uses[register])
    return names, uses, defines


class RegisterAliasProbe(SolverProbe):
    heap_size = 0x50000
    register_cache_heap = HEAP + HEAP_SIZE

    def __init__(self, image):
        super().__init__(image)
        for page in (0x596000, 0x784000, 0x785000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for page in (0x1800000, 0x1801000, 0x1802000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ)
        for begin, end in (*RANGES.values(), *DATA.values()):
            self.machine.mem_write(begin, read_rva(image, begin, end - begin))
        self.machine.mem_map(MRI, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def build(self):
        self.heap_cursor = self.register_cache_heap
        self.allocations = {}
        raw_end = RAW_ALIASES + LIST_ROW_SIZE * REGISTER_COUNT
        self.put(MRI + 0xC8, "QQQ", RAW_ALIASES, raw_end, raw_end)
        self.put(ENTRY_SP + 0x28, "I", 0x3A)
        self.invoke(INIT_REGISTERS, MRI, 0)
        assert self.get(MRI, "QI") == (REGISTER_DESCS, REGISTER_COUNT)
        assert self.get(MRI + 0x28, "QQ") == (REG_UNIT_ROOTS, SUPER_REGISTERS)
        self.put(BUILDER + 0x60, "Q", MRI)
        for offset, base in ((0x1A8, ALL_ALIASES), (0x1C0, DEFINED_ALIASES)):
            self.put(BUILDER + offset, "QQQ", base, base, base + ALIAS_ROW_SIZE * REGISTER_COUNT)
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(UC_X86_REG_RCX, BUILDER)
        self.machine.emu_start(INIT_ALIASES, RETURN, count=3_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        self.names, self.use_aliases, self.def_aliases = decode_aliases(self.image)
        for offset, base, expected in (
            (0x1A8, ALL_ALIASES, self.use_aliases), (0x1C0, DEFINED_ALIASES, self.def_aliases),
        ):
            assert self.get(BUILDER + offset + 8, "Q") == (base + ALIAS_ROW_SIZE * REGISTER_COUNT,)
            for register, mask in expected.items():
                result = self.invoke(GET_ALIASES, BUILDER, register, int(offset == 0x1C0))
                assert result == base + ALIAS_ROW_SIZE * register
                self.check_mask(result, mask)
                assert self.get(result, "Q")[0] >= self.register_cache_heap

        before = self.allocations.copy()
        for register in range(1, REGISTER_COUNT):
            assert self.invoke(LIST_ALIASES, MRI, READ_LIST, register) == READ_LIST
            array, count = self.get(READ_LIST, "QQ")
            assert array == self.get(RAW_ALIASES + LIST_ROW_SIZE * register, "Q")[0]
            observed = self.get(array, f"{count}H")
            assert observed == (*sorted(self.use_aliases[register] - {register}), register)
        assert self.allocations == before


def compare(probe):
    probe.build()
    graph_replays = 0
    for graph in GRAPHS.values():
        order = tuple(range(len(graph)))
        for layout in dict.fromkeys((order, order[::-1], order[::2] + order[1::2])):
            probe.solve(graph, layout)
            assert probe.heap_cursor < HEAP + HEAP_SIZE
            graph_replays += 1
    examples = {}
    for name in ("RAX", "EAX", "AH", "AL", "RSP", "EFLAGS", "XMM0", "YMM0", "ZMM0", "K0", "R31", "R31D"):
        index = probe.names.index(name)
        examples[name] = {
            "uses": [probe.names[alias] for alias in sorted(probe.use_aliases[index])],
            "defines": [probe.names[alias] for alias in sorted(probe.def_aliases[index])],
        }
    return dict(native_masks=2 * REGISTER_COUNT, cached_lists=REGISTER_COUNT - 1,
                solver_graph_layouts=graph_replays, examples=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(RegisterAliasProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
