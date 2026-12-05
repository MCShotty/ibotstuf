"""Widen selected packed loop instructions, adjust loop controls, and initialize upper lanes."""

from dataclasses import dataclass, replace

from .decoded_liveness import decoded_live_registers
from .ntstore import ARITHMETIC_OPCODES
from .x86_shortening import Instruction, prime_operand_count


MASK_COPIES = {f'VPMOV{direction}Z{width}rr' for direction in ('D2M', 'M2D') for width in ('128', '256', '')}
LANE_REGISTERS = {f'{width}MM{i}' for width in 'XY' for i in range(16)}


@dataclass(frozen=True)
class WideningTarget:
    opcodes: dict
    wide: dict
    split: dict
    flags: dict
    descriptors: dict
    memory: dict
    names: tuple
    widths: tuple
    aliases: tuple
    subregisters: tuple

    def compare_or_test(self, opcode):
        key = self.opcodes[opcode]
        return key in ARITHMETIC_OPCODES[0] or key in ARITHMETIC_OPCODES[1]


def _replace_operand(row, index, operand):
    return row._replace(operands=(*row.operands[:index], operand, *row.operands[index + 1:]))


def _double_last(row):
    index = prime_operand_count(row.operands) - 1
    kind, value = row.operands[index]
    assert kind == 2
    return _replace_operand(row, index, (kind, value * 2))


def _strides(code, target):
    strides = {}
    for row in code:
        key = target.opcodes[row.opcode]
        add, subtract = (key in group for group in ARITHMETIC_OPCODES[2:])
        if not (add or subtract) or not target.descriptors[row.opcode].explicit_definitions:
            continue
        prime = row.operands[:prime_operand_count(row.operands)]
        immediate = next((v for k, v in prime if k == 2), None)
        if immediate is not None and prime[0][0] == 1:
            strides[prime[0][1]] = -immediate if subtract else immediate
    return strides


def widen_instruction(row, strides, target):
    op = row.opcode
    if op in ('CMP32ri8', 'CMP32mi8', 'ADD64ri8'):
        return (_double_last(row),)
    if target.flags[op] & (1 << 10) or target.compare_or_test(op):
        return (row,)
    if op not in target.wide:
        return ()
    wide = row._replace(opcode=target.wide[op])
    start = target.memory.get(op)
    if start is None:
        if op in ('VINSERTI128rr', 'VPERM2I128rr'):
            selector = prime_operand_count(row.operands) - 1
            old, new = (1, 0x88) if op == 'VINSERTI128rr' else (0x31, 0xdd)
            if row.operands[selector] == (2, old):
                wide = _replace_operand(wide, selector, (2, new))
        return (wide,)
    offset_index = start + 3
    kind, offset = row.operands[offset_index]
    if kind == 5:
        return (wide,)
    assert kind == 2
    offset = ((offset + (1 << 31)) & 0xffffffff) - (1 << 31)
    wide = _replace_operand(wide, offset_index, (2, offset * 2))
    prime = row.operands[:prime_operand_count(row.operands)]
    stride = next((strides[reg] for kind, reg in prime if kind == 1 and reg in strides), 0)
    if not stride:
        return ()
    if not target.descriptors[op].explicit_definitions:
        return (wide,)
    dest = prime[0]
    width = target.widths[dest[1]]
    if stride == width or ((stride * prime[start + 1][1]) & 0xffffffff) == width:
        return (wide,)
    if wide.opcode not in target.split:
        return ()
    temporary = (1, target.names.index('YMM16'))
    high = _replace_operand(wide, offset_index, (2, offset * 2 + stride))
    high = _replace_operand(high, 0, temporary)._replace(opcode=target.split[wide.opcode])
    insert = row._replace(opcode='VINSERTI32x8Zrr', operands=(dest, dest, temporary, (2, 1)))
    return wide._replace(opcode=op), high, insert


def _adjust_sibling(row, target):
    op = row.opcode
    if not op.startswith(('AND', 'ADD')) and not target.compare_or_test(op):
        return row
    start = target.memory.get(op)
    first = 0 if start is None else start + 5
    count = prime_operand_count(row.operands)
    register = target.names[row.operands[0][1]] if start is None and row.operands[0][0] == 1 else None
    for index in range(first, count):
        kind, value = row.operands[index]
        if kind != 2:
            continue
        new_value = value
        if op.startswith('AND'):
            lowest = value & -value
            if value in (31, -32):
                new_value = 63 if value == 31 else -64
            elif lowest in (2, 4, 8, 16) and (value | (lowest - 1)) in (-1, 0x7fffffff, 0x7fffffffffffffff):
                new_value = value & ~lowest
        elif op.startswith('ADD'):
            if register and register not in ('RSP', 'ESP', 'SP', 'SPL') and value > 0 and value % 32 == 0:
                new_value = value * 2
        elif value == 32:
            new_value = 64
        if value != new_value:
            row = _replace_operand(row, index, (2, new_value))
            if not -128 <= new_value <= 127:
                row = row._replace(opcode={'ADD64ri8': 'ADD64ri32', 'ADD32ri8': 'ADD32ri'}.get(op, op))
    return row


def _prune_mask_copies(rows, target):
    code = list(rows)
    index = 0
    while index < len(code):
        original = code[index]
        if original.opcode in MASK_COPIES:
            dest, source = original.operands[:2]
            inverse = None
            for other_index in range(index + 1, len(code)):
                row = code[other_index]
                if row.opcode in MASK_COPIES and row.operands[:2] == (source, dest):
                    inverse = other_index
                else:
                    operands = row.operands[:prime_operand_count(row.operands)]
                    registers = [r for kind, r in operands if kind == 1]
                    registers.extend(target.descriptors[row.opcode].implicit_reads)
                    if any(dest[1] in target.subregisters[reg] for reg in registers):
                        inverse = None
            if inverse is not None:
                del code[inverse]
                del code[index]
        index += 1
    return tuple(code)


def _initialize_lanes(blocks, source, common, parents, live, target):
    used = set()
    for row in source.code:
        info = target.descriptors[row.opcode]
        reads = row.operands[info.explicit_definitions:prime_operand_count(row.operands)]
        for kind, register in reads:
            if kind == 1 and register:
                used.update(target.aliases[register])
        used.update(info.implicit_reads)
    eligible = {reg for reg in used.intersection(*live) if target.names[reg] in LANE_REGISTERS}
    chain = []
    while common is not None:
        chain.append(common)
        common = parents[common]

    def definition(row):
        if target.descriptors[row.opcode].explicit_definitions and row.operands[0][0] == 1:
            return row.operands[0][1]
        return 0

    pending = set(eligible)
    inserts = []
    for label in chain:
        for row in reversed(blocks[label].code[1:]):
            register = definition(row)
            matches = pending & target.aliases[register]
            if not matches:
                continue
            pending -= target.aliases[min(matches)]
            dest = (1, register)
            operands = (dest, dest, dest, (2, 1))
            name = target.names[register]
            if name.startswith('XMM'):
                inserts.append(Instruction('VINSERTI128rr', 0, 0, operands))
            if name.startswith(('XMM', 'YMM')):
                inserts.append(Instruction('VINSERTI32x8Zrr', 0, 0, operands))
    if inserts:
        for label in chain:
            block = blocks[label]
            if any(target.flags[row.opcode] & (1 << 7) or eligible & target.aliases[definition(row)]
                   for row in block.code[:-1]):
                point = next((i + 1 for i in reversed(range(1, len(block.code)))
                              if not target.flags[block.code[i].opcode] & (1 << 10)), None)
                if point is not None:
                    blocks[label] = replace(block, code=(*block.code[:point], *inserts, *block.code[point:]))
                    return len(inserts)
                break
    return 0


def widen_loop(fn, loop, source, common, parents, target):
    """Preserve an already widened prefix when Intel's instruction worker rejects a later row."""
    blocks = {b.label: b for b in fn.blocks}
    strides = _strides(source.code, target)
    code = []
    complete = True
    for index, row in enumerate(source.code):
        output = widen_instruction(row, strides, target)
        if not output:
            code.extend(source.code[index:])
            complete = False
            break
        code.extend(output)
    blocks[source.label] = replace(source, code=_prune_mask_copies(code, target) if complete else tuple(code))
    inserts = 0
    if complete:
        compares = [i for i, row in enumerate(blocks[common].code) if target.compare_or_test(row.opcode)]
        complete = len(compares) < 2
        if compares:
            guard = blocks[common]
            i = compares[0]
            if guard.code[i].opcode in ('CMP32mi8', 'CMP32ri8'):
                blocks[common] = replace(guard, code=(*guard.code[:i], _double_last(guard.code[i]), *guard.code[i+1:]))
    if complete:
        adjusted = set(loop.blocks) - {source.label}
        header = loop.blocks[0]
        incoming = {b.label for b in fn.blocks if b.label not in loop.blocks and any(e.target == header for e in b.successors)}
        if len(incoming) == 1:
            preheader, = incoming
            if len(blocks[preheader].successors) == 1:
                adjusted.add(preheader)
        for label in adjusted:
            block = blocks[label]
            blocks[label] = replace(block, code=tuple(_adjust_sibling(row, target) for row in block.code))
        live = decoded_live_registers(fn, target.descriptors, target.aliases, target.subregisters, opcode_flags=target.flags)
        inserts = _initialize_lanes(blocks, source, common, parents, live.before[source.label], target)
    return replace(fn, blocks=tuple(blocks.values())), dict(completed=complete, upper_lane_instructions=inserts)
