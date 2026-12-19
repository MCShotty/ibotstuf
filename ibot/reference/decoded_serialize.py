"""Intel's MFENCE replacement on the decoded functions visited by static translation."""

from dataclasses import replace

from .msvc_sort import msvc_sort
from .x86_shortening import Instruction


def replace_static_fences(functions):
    candidates = []
    for rva, function in sorted(functions.items()):
        first = next(((b, i) for b, block in enumerate(function.blocks) for i, row in enumerate(block.code)
                      if row.opcode == 'MFENCE'), None)
        if first is not None:
            candidates.append((function.count, rva, *first))
    msvc_sort(candidates, lambda left, right: left[0] < right[0])
    result, sites = dict(functions), []
    for _, rva, block_index, instruction_index in candidates[:5]:
        function = functions[rva]
        block = function.blocks[block_index]
        code = (*block.code[:instruction_index], Instruction('SERIALIZE', 0, 0, ()), *block.code[instruction_index + 1:])
        blocks = (*function.blocks[:block_index], replace(block, code=code), *function.blocks[block_index + 1:])
        result[rva] = replace(function, blocks=blocks)
        sites.append((rva, block.label, instruction_index))
    return result, tuple(sites)
