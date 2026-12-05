"""Count and pack independent fixed-width RIP-relative reads in Intel's split .rdata path."""

from collections import Counter
from dataclasses import dataclass

from .compiler_sections import section_at
from .control_flow import UNKNOWN_COUNT
from .decoded_call_promotion import REGISTER, RIP
from .guarded_block_layout import SYMBOL
from .x86_shortening import prime_operand_count


@dataclass(frozen=True)
class ScalarPacking:
    sites: dict[tuple[int, int, int], tuple[int, str, int]]
    counts: dict[int, int]
    offsets: dict[int, int]
    data: bytes


def pack_scalar_reads(functions, targets, registered, widths, read):
    """Use decoded block counts and object widths for direct reads with byte-aligned placement."""
    sites, sizes, counts = {}, {}, Counter()
    for owner, fn in functions.items():
        indices = {label: index for index, label in enumerate(fn.layout)}
        for block in fn.blocks:
            count = 0 if block.count == UNKNOWN_COUNT else block.count & 0xffffffff
            for ordinal, row in enumerate(block.code):
                if row.opcode not in widths:
                    continue
                operands = row.operands[:prime_operand_count(row.operands)]
                for index, operand in enumerate(operands[:-3]):
                    if operand != (REGISTER, RIP) or operands[index+3][0] != SYMBOL:
                        continue
                    target = targets.get(operands[index+3][1])
                    if target is None or target[0] != 'source':
                        continue
                    rva = target[1]
                    section = section_at(registered, rva)
                    name = section.name if section else '<absolute>'
                    sites[owner, indices[block.label], ordinal] = (rva, name, count)
                    if name == '.rdata':
                        sizes.setdefault(rva, widths[row.opcode])
                        counts[rva] = (counts[rva] + count) & UNKNOWN_COUNT
    offsets, data = {}, bytearray()
    for rva in sorted((r for r in counts if counts[r]), key=lambda r: (-counts[r] / sizes[r], sizes[r], r)):
        offsets[rva] = len(data)
        value = read(rva, sizes[rva])
        if len(value) != sizes[rva]:
            raise ValueError('Short read of a selected data object')
        data.extend(value)
    return ScalarPacking(sites, dict(counts), offsets, bytes(data))
