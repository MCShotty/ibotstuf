"""Recover reachable instructions and bounded image-relative switches in AMD64 PE leaf functions."""

from dataclasses import dataclass
import struct

import capstone
from capstone import x86_const as x

from ibot.reference.llvm_x86_decode import decode_source


@dataclass(frozen=True)
class ImageSwitch:
    jump: int
    load: int
    add: int
    lea: int
    address: int
    targets: tuple[int, ...]
    index_map: int | None


def register_family(name):
    if name.startswith('r') and name[-1:] in ('b', 'w', 'd') and name[1:-1].isdigit():
        return name[:-1]
    for root, narrow in (('rax', ('eax', 'ax', 'ah', 'al')), ('rbx', ('ebx', 'bx', 'bh', 'bl')),
                         ('rcx', ('ecx', 'cx', 'ch', 'cl')), ('rdx', ('edx', 'dx', 'dh', 'dl')),
                         ('rbp', ('ebp', 'bp', 'bpl')), ('rsp', ('esp', 'sp', 'spl')),
                         ('rsi', ('esi', 'si', 'sil')), ('rdi', ('edi', 'di', 'dil'))):
        if name in narrow:
            return root
    return name


def image_switch(image, raw, first, limit, jump, dis):
    rows = list(dis.disasm(raw[:jump.address + jump.size - first], first))
    if len(rows) < 3 or rows[-1].address != jump.address:
        return None
    load, add = rows[-3:-1]
    if load.mnemonic != 'mov' or add.mnemonic != 'add':
        return None
    dest, word = load.operands
    if dest.type != x.X86_OP_REG or word.type != x.X86_OP_MEM or word.size != 4 or word.mem.scale != 4:
        return None
    lhs, rhs = add.operands
    if lhs.type != x.X86_OP_REG or rhs.type != x.X86_OP_REG or not word.mem.base or not word.mem.index:
        return None
    name = dis.reg_name
    base = word.mem.base
    if (register_family(name(dest.reg)) != name(lhs.reg) or lhs.reg != jump.operands[0].reg or rhs.reg != base):
        return None
    base_lea = next((row for row in reversed(rows[:-3]) if row.mnemonic == 'lea' and row.operands[0].reg == base), None)
    if base_lea is None:
        raise ValueError(f'Missing switch base at {jump.address:#x}')
    ref = base_lea.operands[1].mem
    if ref.base != x.X86_REG_RIP or ref.index or base_lea.address + base_lea.size + ref.disp != 0:
        raise ValueError(f'Expected an image-relative switch at {jump.address:#x}')
    guard = next((i for i in reversed(range(1, len(rows) - 2))
                  if rows[i].mnemonic == 'ja' and rows[i-1].mnemonic == 'cmp'), None)
    if guard is None:
        raise ValueError(f'Unbounded image-relative index at {jump.address:#x}')
    checked, bound = rows[guard-1].operands
    if checked.type != x.X86_OP_REG or bound.type != x.X86_OP_IMM or bound.imm < 0:
        raise ValueError('Expected a nonnegative switch bound')
    maximum = bound.imm
    current = register_family(name(checked.reg))
    index_map = None
    for row in rows[guard+1:-3]:
        args = row.operands
        if row.mnemonic in ('mov', 'movsxd', 'movsx') and args[0].type == x.X86_OP_REG and args[1].type == x.X86_OP_REG:
            if register_family(name(args[1].reg)) == current:
                current = register_family(name(args[0].reg))
        elif row.mnemonic == 'movzx' and args[1].type == x.X86_OP_MEM and args[1].size == 1:
            ref = args[1].mem
            if ref.base != base or not ref.index or register_family(name(ref.index)) != current or ref.scale != 1:
                raise ValueError('Unexpected switch index lookup')
            index_map = ref.disp
            values = image.get_data(index_map, maximum + 1)
            if len(values) != maximum + 1:
                raise ValueError('Incomplete switch index map')
            maximum = max(values)
            current = register_family(name(args[0].reg))
    if current != register_family(name(word.mem.index)):
        raise ValueError('Table load does not use the checked index')
    address = word.mem.disp
    data = image.get_data(address, (maximum + 1) * 4)
    if len(data) != (maximum + 1) * 4:
        raise ValueError('Incomplete image-relative table')
    targets = tuple(v for v, in struct.iter_unpack('<i', data))
    if any(not first <= v < limit for v in targets):
        raise ValueError('Switch case outside the candidate')
    return ImageSwitch(jump.address, load.address, add.address, base_lea.address, address, targets, index_map)


def reachable_leaf(image, first, limit, tool):
    raw = image.get_data(first, limit - first)
    if not raw or len(raw) != limit - first:
        raise ValueError('Incomplete leaf candidate')
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    sizes, switches, pending = {}, {}, [first]
    while pending:
        pc = pending.pop()
        if not first <= pc < limit or pc in sizes:
            continue
        row = next(dis.disasm(raw[pc-first:pc-first+15], pc, count=1), None)
        if row is None:
            raise ValueError(f'Undecodable reachable instruction at {pc:#x}')
        sizes[pc] = row.size
        if row.group(capstone.CS_GRP_RET) or row.mnemonic in ('int3', 'ud2'):
            continue
        if row.group(capstone.CS_GRP_JUMP):
            operand, = row.operands
            if operand.type == x.X86_OP_IMM:
                pending.append(operand.imm)
            elif operand.type == x.X86_OP_REG:
                switch = image_switch(image, raw, first, limit, row, dis)
                if switch is not None:
                    switches[pc] = switch
                    pending.extend(switch.targets)
            if row.mnemonic == 'jmp':
                continue
        pending.append(pc + row.size)
    spans = []
    for pc, size in sorted(sizes.items()):
        if spans and pc == spans[-1][1]:
            spans[-1] = (spans[-1][0], pc + size)
        elif spans and pc < spans[-1][1]:
            raise ValueError(f'Overlapping leaf instructions at {pc:#x}')
        else:
            spans.append((pc, pc + size))
    # LLVM represents certain x86 prefixes as separate instructions. Decode each
    # contiguous span once so both representations cover the same source bytes.
    rows = tuple(row for lo, hi in spans for row in decode_source(tool, raw[lo-first:hi-first], lo))
    return rows, switches
