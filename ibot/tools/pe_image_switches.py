"""Recover MSVC image-base switch dispatches from an AMD64 PE and the section decode index."""

from bisect import bisect_right
from dataclasses import dataclass, replace
from functools import cache
import struct

import capstone
from capstone import x86_const as x

from ..reference.direct_function_discovery import decoder_window
from .pe_leaf_graph import register_family


@dataclass(frozen=True)
class ImageBaseTable:
    owner: int
    jump: int
    load: int
    add: int
    lea: int
    address: int
    upper: int
    targets: tuple[int, ...]
    zeros: tuple[int, ...]


@dataclass(frozen=True)
class OutsideCase:
    owner: int
    upper: int
    slot: int
    target: int


def case_words(mapped, address, section_end, owner, upper, heads, *, outside=None):
    targets, zeros = [], []
    ordinary = 0
    has_boundary = False
    for offset in range(address, section_end - 3, 4):
        value, = struct.unpack_from('<i', mapped, offset)
        if value == 0:
            zeros.append(len(targets))
            value = upper
        if value in (owner, upper):
            has_boundary = True
        elif owner < value < upper and value in heads:
            ordinary += 1
        else:
            if outside is not None and not owner <= value <= upper:
                outside.append(OutsideCase(owner, upper, offset, value))
            break
        targets.append(value)
    if ordinary + int(has_boundary) < 2:
        return (), ()
    return tuple(targets), tuple(zeros)


def function_tables(module, mapped, owner, limit, heads, *, rejected=None):
    linear = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    linear.skipdata = True
    detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    detail.detail = True
    prior = []

    @cache
    def instruction(pc):
        return next(detail.disasm(mapped[pc:pc + 15], pc, count=1), None)

    def family(reg):
        return register_family(detail.reg_name(reg))

    def last_definition(before, registers):
        for i in range(before - 1, -1, -1):
            row = instruction(prior[i])
            if row is None:
                return None
            if any(family(reg) in registers for reg in row.regs_access()[1]):
                return i, row
        return None

    def classify(jump):
        dest = family(jump.operands[0].reg)
        definition = last_definition(len(prior), {dest})
        if definition is None:
            return None
        at, add = definition
        if add.mnemonic != 'add' or len(add.operands) != 2 or any(a.type != x.X86_OP_REG for a in add.operands):
            return None
        lhs, rhs = add.operands
        base = family(rhs.reg)
        if family(lhs.reg) != dest or dest == base or lhs.size != 8:
            return None
        definition = last_definition(at, {base, dest})
        if definition is None:
            return None
        at, load = definition
        if load.mnemonic not in ('mov', 'movsxd') or len(load.operands) != 2:
            return None
        result, source = load.operands
        if (result.type != x.X86_OP_REG or family(result.reg) != dest
                or source.type != x.X86_OP_MEM or source.size != 4):
            return None
        mem = source.mem
        if not mem.base or family(mem.base) != base or not mem.index or mem.scale != 4 or mem.segment:
            return None
        # A register can be overwritten on the physical instruction stream even
        # when some incoming paths still carry the original image base.
        definition = last_definition(at, {base})
        if definition is None:
            return None
        _, lea = definition
        if lea.mnemonic != 'lea' or lea.operands[0].reg != mem.base:
            return None
        origin = lea.operands[1].mem
        if (origin.base != x.X86_REG_RIP or origin.index or origin.segment
                or lea.address + lea.size + origin.disp != 0):
            return None
        return load.address, add.address, lea.address, mem.disp

    upper = limit
    found = {}
    for pc, _, mnemonic, argument in linear.disasm_lite(mapped[owner:limit], owner):
        if pc >= upper:
            break
        if mnemonic == 'jmp' and argument.startswith('r') and ' ' not in argument:
            site = classify(instruction(pc))
            if site is not None:
                load, add, lea, address = site
                section = module.get_section_by_rva(address)
                if section is not None:
                    end = min(len(mapped), section.VirtualAddress + section.Misc_VirtualSize)
                    outside = [] if rejected is not None else None
                    targets, zeros = case_words(mapped, address, end, owner, upper, heads, outside=outside)
                    if outside:
                        rejected[pc], = outside
                    if targets:
                        found[pc] = ImageBaseTable(owner, pc, load, add, lea, address, upper, targets, zeros)
                        upper = min(upper, address)
        prior.append(pc)
    return found


def table_clips(sites):
    """Yield new slot counts for overlapping four-byte tables in one decoded function."""
    addresses = sorted({address for address, _ in sites.values()})
    for pc, (address, slots) in sites.items():
        i = bisect_right(addresses, address)
        if i < len(addresses) and addresses[i] < address + slots * 4:
            yield pc, slots, (addresses[i] - address) // 4


def image_tables(module, mapped, limits, heads, failures, *, rejected=None):
    tables, clipped = {}, []
    for rva, limit in limits.items():
        upper, large_enough = decoder_window(rva, limit, failures)
        if not large_enough:
            continue
        found = function_tables(module, mapped, rva, upper, heads, rejected=rejected)
        sites = {pc: (table.address, len(table.targets)) for pc, table in found.items()}
        for pc, original, size in table_clips(sites):
            table = found[pc]
            found[pc] = replace(table, targets=table.targets[:size], zeros=tuple(i for i in table.zeros if i < size))
            clipped.append((pc, original, size))
        tables.update(found)
    return tables, clipped


def trim_terminal_breakpoint(mapped, decoder, end, bound, ends_with_breakpoint):
    if ends_with_breakpoint and end < bound:
        cursor = end
        for pc, size, name, _ in decoder.disasm_lite(mapped[end:bound], end):
            if name != 'nop':
                break
            cursor = pc + size
        if cursor == bound:
            return end - 1
    return end


def source_code_ends(mapped, limits, tables, failures):
    """Find the physical code span, including linear code between reachable instruction addresses."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    owned = {}
    for site, table in tables.items():
        owned.setdefault(table.owner, {})[site] = table
    ends, trimmed = {}, []
    for rva, limit in limits.items():
        upper, _ = decoder_window(rva, limit, failures)
        local = owned.get(rva, {})
        bound = min((t.address for t in local.values() if rva < t.address < upper), default=upper)
        pending, visited = [rva], set()
        end = rva
        last = None
        while pending:
            pc = pending.pop()
            if not rva <= pc < bound or pc in visited:
                continue
            row = next(decoder.disasm_lite(mapped[pc:min(pc + 15, bound)], pc, count=1), None)
            if row is None:
                raise ValueError(f'Undecodable reachable code at {pc:#x}')
            _, size, name, operand = row
            name = name.rsplit(' ', 1)[-1]
            visited.add(pc)
            if pc + size > end:
                end, last = pc + size, name
            if name.startswith('ret') or name in ('int3', 'ud2', 'iretq'):
                continue
            if name.startswith(('j', 'loop')):
                if pc in local:
                    table = local[pc]
                    pending.extend(v for v in table.targets if v != table.upper)
                else:
                    try:
                        pending.append(int(operand, 0))
                    except ValueError:
                        pass  # An indirect transfer without a recovered case table.
                if name == 'jmp':
                    continue
            pending.append(pc + size)
        if end == rva:
            raise ValueError(f'Empty source span at {rva:#x}')
        ends[rva] = trim_terminal_breakpoint(mapped, decoder, end, bound, last == 'int3')
        if ends[rva] != end:
            trimmed.append(ends[rva])
    return ends, trimmed
