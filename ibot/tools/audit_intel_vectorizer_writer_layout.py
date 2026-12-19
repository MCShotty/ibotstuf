"""Send the repaired vectorizer caller's sizes and conditions through native writer layout."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from .audit_intel_aligned_branch_layout import model
from .audit_intel_branch_fixup import BranchFixupProbe, RANGES as FIXUP_RANGES
from .audit_intel_branch_layout import Block, Branch, RANGES as LAYOUT_RANGES
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_caller_layout import LOCAL_BRANCHES, set_row
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_relocated_calls import row_symbol
from .audit_intel_x86_emission import EmissionProbe


RANGES = {"lay_out_blocks_and_reencode_branches": LAYOUT_RANGES["branch_layout_until_stable"],
          "write_short_branch_fixups": FIXUP_RANGES["evaluate_and_write_branch_fixups"],
          "write_wide_branch_fixups": FIXUP_RANGES["write_near_branch_and_check_target_maps"]}


def observe(path, image):
    _, ranges = observe_instruction_ranges(path, image, RANGES)
    return dict(ranges=ranges, fixtures=["native repaired scalar and packed caller graph",
                                         "encoded non-branch instruction sizes and original branch conditions",
                                         "writer placement with both initial branch forms and two alignments",
                                         "native same-fragment branch binding and relocation records"])


def prepare_blocks(probe, encoder, taken_exit):
    probe.check_return(taken_exit, "VMOVSSrm")
    prepared = measure_blocks(probe, encoder)
    assert len(prepared) == 9 and sum(len(block.branches) for block in prepared) == 8
    return prepared


def measure_blocks(probe, encoder):
    probe.repair_branches(probe.function)
    blocks = probe.pointer_vector(probe.function + 0x410)
    labels = {probe.get(block + 0x70, "Q")[0]: index for index, block in enumerate(blocks)}
    prepared = []
    for block in blocks:
        branches, length = [], 0
        for row in probe.read_block_code(block):
            if row.opcode in LOCAL_BRANCHES:
                target = labels[row_symbol(probe, row)]
                if row.opcode in ("JCC_1", "JCC_4"):
                    kind, condition = row.operands[1]
                    assert kind == IMMEDIATE and 0 <= condition < 16
                    branches.append(Branch(0, target, True, condition))
                else:
                    branches.append(Branch(1, target, True))
            elif row.opcode != "PHI":
                assert not branches
                set_row(encoder, probe.opcodes, row)
                native_bytes, _ = encoder.encode()
                length += len(native_bytes)
        prepared.append(Block(length, tuple(branches)))
    return tuple(prepared)


def check_layout(writer, decoder, original, taken_exit, alignment, start_short):
    blocks = tuple(block._replace(alignment=alignment, branches=tuple(branch._replace(short=start_short)
                                                                    for branch in block.branches)) for block in original)
    expected, padding, predicted_changes, _ = model(blocks)
    fixed, changes, layout = writer.fix_branches(blocks, prefix=0, fragment_offset=0)
    assert layout == expected and changes == predicted_changes
    expected_branches = tuple((block_no, branch) for block_no, block in enumerate(blocks) for branch in block.branches)
    assert len(fixed) == writer.local_resolutions == len(expected_branches)
    rows = []
    for (block_no, request), (code, address, target, short, kind) in zip(expected_branches, fixed, strict=True):
        instruction, = decoder.disasm(code, address)
        assert kind == request.kind and instruction.size == len(code) and instruction.group(capstone.CS_GRP_JUMP)
        if kind == 0:
            opcode = bytes((0x70 + request.condition,)) if short else bytes((0x0f, 0x80 + request.condition))
            assert code.startswith(opcode)
        else:
            assert instruction.mnemonic == "jmp"
        assert instruction.operands[0].imm == target == LAYOUT_BASE + layout[request.target][1]
        rows.append(dict(block=block_no, target=request.target, condition=request.condition if kind == 0 else None,
                         short=short, address=address - LAYOUT_BASE, bytes=code.hex()))
    return dict(taken_exit=taken_exit, alignment=alignment, started_short=start_short,
                offsets=[offset for _, offset, _ in layout], size=layout[-1][1] + layout[-1][0],
                padding=[gap for gap, _ in padding], changes=changes, fixups=rows)


def compare(probe, encoder, writer):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = []
    for taken_exit in (False, True):
        blocks = prepare_blocks(probe, encoder, taken_exit)
        witnesses.extend(check_layout(writer, decoder, blocks, taken_exit, *args)
                         for args in product((0, 64), (False, True)))
    return dict(cases=len(witnesses), fixed_branches=sum(len(row["fixups"]) for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image),
                  **compare(VectorizerDriverReturnProbe(image), EmissionProbe(image), BranchFixupProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
