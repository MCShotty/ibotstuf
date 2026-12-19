"""Compare switch instructions from the packaged Intel PE with the translator's table reader."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
import hashlib
from itertools import accumulate
import json
from pathlib import Path
import re
import struct
import subprocess

from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_jump_validation import BC, FUNCTION_TREE, TABLE, JumpTableValidationProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target


RANGES = {
    "table_relative_four_cases": (0x4C15, 0x4C2B),
    "table_relative_thirty_one_cases": (0x9474, 0x948B),
    "image_relative_fifteen_cases": (0x26ABA9, 0x26ABCB),
    "image_relative_six_cases": (0x26ACF4, 0x26AD12),
}


def directory_data(image, index):
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[index]
    data = image.get_data(directory.VirtualAddress, directory.Size)
    assert len(data) == directory.Size
    return data


def check_directory_listing(path, image, functions, slots):
    base = image.OPTIONAL_HEADER.ImageBase
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    first = base + directory.VirtualAddress
    exception = re.compile(r"^\s*([a-f0-9]+):\s+([a-f0-9]+) ([a-f0-9]+) [a-f0-9]+\s*$")
    relocation = re.compile(r"\[([a-f0-9]+)\] DIR64\s*$")
    listed_functions, listed_slots = [], []
    with subprocess.Popen(["objdump", "-p", str(path)], stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            if match := relocation.search(line):
                listed_slots.append(int(match[1], 16))
            elif match := exception.match(line):
                va, start, end = (int(value, 16) for value in match.groups())
                if first <= va < first + directory.Size:
                    assert va == first + 12 * len(listed_functions)
                    listed_functions.append((start - base, end - base))
        assert process.wait() == 0
    assert listed_functions == functions and sorted(listed_slots) == sorted(slots)


def image_directories(path, image):
    runtime_data = directory_data(image, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"])
    functions = [(start, end) for start, end, _ in struct.iter_unpack("<3I", runtime_data)]
    assert all(a < b for a, b in functions) and functions == sorted(functions)
    starts = [start for start, end in functions]
    longest_end = list(accumulate((end for start, end in functions), max))
    start_set = set(starts)
    base = image.OPTIONAL_HEADER.ImageBase
    reloc_data = directory_data(image, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"])
    offset, padding = 0, 0
    kinds, slots = Counter(), set()
    while offset < len(reloc_data):
        page, size = struct.unpack_from("<II", reloc_data, offset)
        assert page % 4096 == 0 and 8 <= size <= len(reloc_data) - offset
        for (entry,) in struct.iter_unpack("<H", reloc_data[offset + 8:offset + size]):
            kind = entry >> 12
            if kind == 0:
                padding += 1
                continue
            assert kind == pefile.RELOCATION_TYPE["IMAGE_REL_BASED_DIR64"]
            slot = page + (entry & 4095)
            assert slot not in slots
            slots.add(slot)
            dest = image.get_qword_at_rva(slot) - base
            i = bisect_left(starts, dest) - 1
            if i >= 0 and longest_end[i] > dest:
                kinds["strictly_inside_unwind_function"] += 1
            elif dest in start_set:
                kinds["unwind_function_start"] += 1
            else:
                section = image.get_section_by_rva(dest)
                category = "outside_sections"
                if section:
                    category = "other_executable_address" if section.IMAGE_SCN_MEM_EXECUTE else "nonexecutable_image_address"
                kinds[category] += 1
        offset += size
    assert sum(kinds.values()) == len(slots) and offset == len(reloc_data)
    check_directory_listing(path, image, functions, slots)
    summary = dict(runtime_function_entries=len(functions), dir64_entries=len(slots), padding_entries=padding,
                   relocated_targets={k: kinds[k] for k in ("strictly_inside_unwind_function", "unwind_function_start",
                                       "other_executable_address", "nonexecutable_image_address", "outside_sections")},
                   runtime_function_sha256=hashlib.sha256(runtime_data).hexdigest(),
                   relocation_directory_sha256=hashlib.sha256(reloc_data).hexdigest())
    return functions, starts, slots, summary


def execute_switch(image, instructions, owner, table, raw_table, destinations, fallback, base):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    # An inline table can share a mapping with the source instructions.
    pages = set()
    for begin, end in (owner, (table, table + len(raw_table))):
        pages.update(range(begin & -4096, (end + 4095) & -4096, 4096))
    for page in sorted(pages):
        machine.mem_map(base + page, 4096, UC_PROT_READ | UC_PROT_EXEC)
    guard = instructions[0]
    code_start, code_end = guard.address, instructions[-1].address + instructions[-1].size
    machine.mem_write(base + code_start, image.get_data(code_start, code_end - code_start))
    machine.mem_write(base + table, raw_table)
    stack = 0x5000000
    machine.mem_map(stack, 4096, UC_PROT_READ | UC_PROT_WRITE)
    machine.reg_write(x86.UC_X86_REG_RSP, stack + 0x400)
    addresses = [inst.address for inst in instructions]
    visited = []
    machine.hook_add(UC_HOOK_CODE, lambda vm, pc, size, data: visited.append(pc - base))
    operand = guard.operands[0]
    for index in (*range(len(destinations)), len(destinations), 0xFFFFFFFF):
        if operand.type == X86_OP_REG:
            register = getattr(x86, "UC_X86_REG_" + guard.reg_name(operand.reg).upper())
            machine.reg_write(register, index)
        else:
            assert operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RSP and operand.size == 4
            machine.mem_write(stack + 0x400 + operand.mem.disp, struct.pack("<I", index))
        expected = destinations[index] if index < len(destinations) else fallback
        visited.clear()
        machine.emu_start(base + code_start, base + expected, count=len(instructions))
        assert machine.reg_read(x86.UC_X86_REG_RIP) == base + expected
        assert visited == (addresses if index < len(destinations) else addresses[:2])
    return len(destinations) + 2


class PackagedTableProbe(JumpTableValidationProbe):
    def prepare(self, payload, **metadata):
        super().prepare(payload, **metadata)
        # Keep the original words. Slide the section and owner together into
        # the reader fixture's address space without changing their distance.
        start, end = self.owner
        current = put_address_tree(self, FUNCTION_TREE, [(start, 0)], stride=0x500)[start]
        self.put(current + 0x60, "QQ", start, end - start)
        self.put(current + 0xA0, "Q", BC)
        return current

    def read_switch(self, table, owner, words, bias, code_section, destinations):
        slide = TABLE - table
        self.owner = tuple(address + slide for address in owner)
        data = dict(data_extent=4 * len(words), section_prefix=0)
        modes = []
        for label, relocations in (("relocation lookup off", None), ("PE base relocations only", ((), ()))):
            kind = self.classify(words, pic=True, bias=bias, code=code_section, relocations=relocations, **data)
            scans = tuple(self.scans)
            accepted, recorded, fragment = self.scan(words, pic=True, bias=bias, code=code_section,
                                                      relocations=relocations, **data)
            assert fragment == 0 and accepted == int(relocations is None)
            actual = tuple(address - slide for address in recorded)
            assert actual == (tuple(destinations) if accepted else ())
            assert kind == (2 if accepted and not code_section else 0)
            assert bool(scans) == (not code_section)
            modes.append(dict(mode=label, classifier_kind=kind, classifier_scans=scans, scanner_accepted=bool(accepted),
                              recorded_destinations=actual))
        changed = self.classify(words, pic=True, bias=bias, code=not code_section, **data)
        assert changed == (2 if code_section else 0)
        return dict(modes=modes, classifier_kind_with_code_bit_flipped=changed)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    functions, starts, slots, directory = image_directories(dll, image)
    probe = PackagedTableProbe(image)
    runs = []
    for name, (start, end) in RANGES.items():
        instructions = [inst for pc, inst in code.items() if start <= pc < end]
        guard, branch = instructions[:2]
        address, load, add, jump = instructions[-4:]
        assert (guard.mnemonic, branch.mnemonic, address.mnemonic, add.mnemonic, jump.mnemonic) == ("cmp", "ja", "lea", "add", "jmp")
        assert address.operands[1].mem.base == X86_REG_RIP
        load_from = load.operands[1].mem
        assert load_from.base == address.operands[0].reg and load_from.scale == 4 and load_from.index
        assert add.operands[1].reg == load_from.base and jump.operands[0].reg == add.operands[0].reg
        add_base = rip_target(address, 1)
        table = add_base + load_from.disp
        assert (load.mnemonic, add_base) == (("movsxd", table) if name.startswith("table_relative") else ("mov", 0))
        count = guard.operands[1].imm + 1
        raw_table = image.get_data(table, 4 * count)
        words = struct.unpack(f"<{count}i", raw_table)
        destinations = [add_base + word for word in words]
        owner = functions[bisect_right(starts, start) - 1]
        fallback = branch.operands[0].imm
        assert owner[0] <= start < end <= owner[1] and all(owner[0] <= v < owner[1] for v in [*destinations, fallback])
        assert not any(slot in slots for slot in range(table - 7, table + len(raw_table)))
        section = image.get_section_by_rva(table)
        bases = (image.OPTIONAL_HEADER.ImageBase, 0x210000000)
        executions = sum(execute_switch(image, instructions, owner, table, raw_table, destinations, fallback, base) for base in bases)
        reader = probe.read_switch(table, owner, words, table - add_base, bool(section.IMAGE_SCN_MEM_EXECUTE), destinations)
        runs.append(dict(switch=name, owner_rvas=owner, table_rva=table, section=section.Name.rstrip(b"\0").decode(),
                         table_sha256=hashlib.sha256(raw_table).hexdigest(), entries=count, destinations=destinations,
                         default_target=fallback, image_bases=bases, switch_executions=executions, **reader))
    return dict(sha256=digest, ranges=ranges, directory=directory, switches=runs,
                total_entries=sum(r["entries"] for r in runs), source_dispatch_executions=sum(r["switch_executions"] for r in runs),
                fixtures=["unmodified switch instructions, table bytes, section permissions and .pdata owner bounds from the PE",
                          "in-range and out-of-range indices with private memory and registers at two image bases",
                          "native scanner with the table extent supplied from the source range check",
                          "relocation lookup disabled or enabled with only the PE base relocations, all outside the tested tables"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
