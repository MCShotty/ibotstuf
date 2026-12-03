"""Find encoded AMD64 calls and branches to selected RVAs, including the LOOP family."""

import re
from struct import Struct


_SHORT = re.compile(rb'[\x70-\x7f\xe0-\xe3\xeb]')
_NEAR = re.compile(rb'[\xe8\xe9]|\x0f[\x80-\x8f]')


def direct_reference_candidates(code, section_rva, target_ranges):
    """Return (opcode, instruction end, destination) before instruction-boundary validation.

    Ranges are half-open. Legacy or REX prefixes precede the reported opcode.
    The targets of these instructions use an 8- or 32-bit signed displacement
    from the end of the instruction, including under an operand-size prefix.
    """
    target_ranges = tuple((a, b) for a, b in target_ranges if a < b)
    if not target_ranges:
        return ()
    lowest, highest = min(a for a, _ in target_ranges), max(b for _, b in target_ranges)
    matches = []
    for pattern, operand in ((_SHORT, Struct('<b')), (_NEAR, Struct('<i'))):
        reach = 1 << (8 * operand.size - 1)
        # Search whole opcodes whose displacement can still reach the requested interval.
        first = max(0, lowest - section_rva - reach - operand.size - 1)
        last = min(len(code), highest - section_rva + reach)
        for opcode in pattern.finditer(code, first, last):
            end = opcode.end() + operand.size
            if end > len(code):
                continue
            destination = section_rva + end + operand.unpack_from(code, opcode.end())[0]
            if lowest <= destination < highest and any(a <= destination < b for a, b in target_ranges):
                matches.append((section_rva + opcode.start(), section_rva + end, destination))
    return tuple(sorted(matches))
