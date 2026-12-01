"""Find real absolute switch tables in the packaged PE and replay Intel's table classifier on them."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct

from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_jump_validation import (
    BC, CLASSIFY, DATA, DATA_TREE, ENTRY_SP, FRAGMENT_FLAG, RESULTS, RETURN, SCAN, SECTION, SECTION_TREE,
)
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_packaged_switch_tables import PackagedTableProbe, image_directories
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target


ROUTINES = {"fill": (0x172AAA0, 0x172B484), "copy": (0x172B490, 0x172C53A)}
RELOCATION_TREE = 0x5500000
SECOND_BASE = 0x210000000


@dataclass(frozen=True)
class AbsoluteTable:
    start: int
    owner: str
    targets: tuple[int, ...]
    references: tuple[tuple[int, int], ...]

    def words(self, base):
        return b"".join(struct.pack("<Q", base + rva) for rva in self.targets)


def dispatch_sites(instructions):
    sites = defaultdict(list)
    for start, end in ROUTINES.values():
        block = []
        for pc, ins in instructions.items():
            if not start <= pc < end:
                continue
            if ins.mnemonic == "jmp" and ins.operands[0].type == X86_OP_MEM:
                operand = ins.operands[0]
                assert operand.size == 8 and operand.mem.index and operand.mem.scale == 8 and operand.mem.disp == 0
                definition = next(previous for previous in reversed(block) if operand.mem.base in previous.regs_access()[1])
                assert definition.mnemonic == "lea" and definition.operands[1].mem.base == X86_REG_RIP
                assert definition.operands[0].reg == operand.mem.base
                sites[rip_target(definition, 1)].append((definition.address, pc))
            if ins.mnemonic in ("ret", "jmp"):
                block.clear()
            else:
                block.append(ins)
    return sites


def find_tables(image, functions, slots, instructions):
    preferred = image.OPTIONAL_HEADER.ImageBase
    mapped = image.get_memory_mapped_image(max_virtual_address=image.OPTIONAL_HEADER.SizeOfImage)
    starts = {start for start, _ in functions}
    executable = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in image.sections if s.IMAGE_SCN_MEM_EXECUTE]
    sources = Counter()
    unlisted = {}
    for slot in slots:
        target = struct.unpack_from("<Q", mapped, slot)[0] - preferred
        if target not in starts and any(low <= target < high for low, high in executable):
            unlisted[slot] = target
    for section in image.sections:
        lo = section.VirtualAddress
        name = section.Name.rstrip(b"\0").decode()
        sources[name] = sum(lo <= slot < lo + section.Misc_VirtualSize for slot in unlisted)
    section = next(s for s in image.sections if s.Name.rstrip(b"\0") == b"_RDATA")
    first, end = section.VirtualAddress, section.VirtualAddress + section.Misc_VirtualSize
    pointers = {s: t for s, t in unlisted.items() if first <= s < end}
    assert all(not (begin < last and first_rva < stop) for begin, stop in ROUTINES.values() for first_rva, last in functions)
    sites = dispatch_sites(instructions)
    assert sites.keys() <= pointers.keys() and sum(map(len, sites.values())) == 18
    groups = []
    for slot, target in sorted(pointers.items()):
        owner, = (name for name, (low, high) in ROUTINES.items() if low < target < high)
        if not groups or slot in sites or slot != groups[-1][-1][0] + 8 or owner != groups[-1][-1][2]:
            groups.append([])
        groups[-1].append((slot, target, owner))
    tables = []
    for group in groups:
        start, _, owner = group[0]
        references = tuple(sites.get(start, ()))
        assert all(ROUTINES[owner][0] <= lea < jump < ROUTINES[owner][1] for lea, jump in references)
        table = AbsoluteTable(start, owner, tuple(t for _, t, _ in group), references)
        assert table.words(preferred) == image.get_data(start, 8 * len(table.targets))
        tables.append(table)
    summary = dict(outside_unwind_relocations=len(unlisted), distinct_destinations=len(set(unlisted.values())),
                   relocation_sources={name: count for name, count in sources.items() if count},
                   section_pointer_slots=len(pointers), section_distinct_destinations=len(set(pointers.values())))
    assert len(tables) == 9 and sum(len(t.targets) for t in tables) == len(pointers) == 574
    return tables, summary


class AbsoluteSourceProbe(PackagedTableProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(RELOCATION_TREE, 0x8000, UC_PROT_READ | UC_PROT_WRITE)

    def invoke_reader(self, entry, table_va, third, fourth):
        self.put(ENTRY_SP, "Q", RETURN)
        for reg, value in ((x86.UC_X86_REG_RSP, ENTRY_SP), (x86.UC_X86_REG_RCX, BC), (x86.UC_X86_REG_RDX, table_va),
                           (x86.UC_X86_REG_R8, third), (x86.UC_X86_REG_R9, fourth)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(entry, RETURN, count=1_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN
        return self.machine.reg_read(x86.UC_X86_REG_RAX) & 255

    def check(self, table, image_base, use_relocations):
        table_va = image_base + table.start
        data = table.words(image_base)
        self.owner = tuple(image_base + address for address in ROUTINES[table.owner])
        current = self.prepare(data, data_extent=len(data), section_prefix=0, relocations=((), ()) if use_relocations else None)
        self.section_start = table_va
        self.put(SECTION + 0x48, "Q", table_va)
        put_address_tree(self, SECTION_TREE, ((table_va, SECTION),))
        put_address_tree(self, DATA_TREE, ((table_va, DATA),))
        self.put(DATA + 0x30, "Q", table_va)
        self.put(SECTION + 0x70, "Q", RELOCATION_TREE)
        put_address_tree(self, RELOCATION_TREE, ((off, 0) for off in range(0, len(data), 8)) if use_relocations else ())
        kind = self.invoke_reader(CLASSIFY, table_va, current, 0)
        assert kind == 1 and self.scans == [(1, 0), (0, 0)] and not self.allocations
        self.scans, self.reads = [], []
        self.put(RESULTS, "3Q", 0, 0, 0)
        self.put(ENTRY_SP + 0x28, "qQQQ", 0, 0, RESULTS, FRAGMENT_FLAG)
        accepted = self.invoke_reader(SCAN, table_va, 0, current)
        begin, end, limit = self.get(RESULTS, "3Q")
        assert begin < end <= limit and self.allocations.keys() == {begin} and self.get(FRAGMENT_FLAG, "B") == (0,)
        native = tuple(self.get(v, "Q")[0] - image_base for v in range(begin, end, 8))
        assert accepted == 1 and native == table.targets and self.scans == [(0, 0)]
        assert self.reads == [(False, 8, table_va + i) for i in range(0, len(data), 8)]
        return dict(image_base=image_base, relocation_lookup=use_relocations, classifier_kind=kind, destination_count=len(native))


def source_tables(dll, image):
    instructions, ranges = observe_instruction_ranges(dll, image, ROUTINES)
    functions, _, slots, directory = image_directories(dll, image)
    tables, summary = find_tables(image, functions, slots, instructions)
    assert directory["relocated_targets"]["strictly_inside_unwind_function"] == 0
    assert directory["relocated_targets"]["other_executable_address"] == summary["outside_unwind_relocations"]
    return instructions, ranges, tables, summary


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    _, ranges, tables, summary = source_tables(dll, image)
    preferred = image.OPTIONAL_HEADER.ImageBase
    probe = AbsoluteSourceProbe(image)
    results = []
    for table in tables:
        checks = [probe.check(table, base, flag) for base in (preferred, SECOND_BASE) for flag in (False, True)]
        results.append(dict(table_rva=table.start, owner=table.owner, physical_words=len(table.targets),
                            source_sha256=hashlib.sha256(table.words(preferred)).hexdigest(),
                            references=[dict(lea_rva=lea, jump_rva=jmp) for lea, jmp in table.references],
                            destinations=table.targets, reader_checks=checks))
    return dict(sha256=digest, ranges=ranges, scan=summary, tables=results,
                fixtures=["original source instructions, preferred PE words and DIR64 locations",
                          "source routine ranges inferred from two leaf implementations with no recorded Windows unwind entry",
                          "table bounds supplied from consecutive relocated words, split at observed table bases",
                          "original classifier and scanner with the source virtual addresses at two image bases"],
                native_classifications=sum(len(t["reader_checks"]) for t in results),
                native_destinations=sum(c["destination_count"] for t in results for c in t["reader_checks"]))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
