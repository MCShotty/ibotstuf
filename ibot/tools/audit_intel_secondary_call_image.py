"""Bind registered secondary symbols to their placed blocks in profiled two-function PE images."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_direct_call_image
from ibot.reference.inline_module import DirectTarget
from ibot.reference.x86_shortening import Instruction
from .audit_intel_direct_call_layout import CALLEE, CALLER, compare as compare_native
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_inline_late_cfg import encode_rows
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_secondary_entry_ordinals import ORDINAL


def read_module(probe, encoder, registered):
    functions, block_symbols, symbols, secondary, fixed = {}, {}, {}, {}, {}
    for address, owner in probe.functions.items():
        owned, physical = (probe.vector(owner + field) for field in (0x3e0, 0x410))
        labels = {block: probe.get(block + 0x70, "Q")[0] for block in owned}
        layout = tuple(labels[b] for b in physical)
        assert layout[0] == probe.primary[address]
        symbols[probe.primary[address]] = DirectTarget(address)
        blocks = []
        for b in owned:
            instructions = []
            for row, _, raw, fixup in encode_rows(probe.read_block_code(b), encoder, probe.opcodes):
                operands = tuple((kind, probe.get(arg + 0x10, "Q")[0] if kind == SYMBOL else arg) for kind, arg in row.operands)
                inst = Instruction(row.opcode, row.flags, row.location, operands)
                instructions.append(inst)
                if fixup is None:
                    fixed[inst] = raw
            blocks.append(DecodedBlock(labels[b], tuple(instructions), probe.get(b + 0x98, "Q")[0]))
        functions[address] = DecodedFunction(layout[0], tuple(blocks), layout, probe.get(owner + 0x1a8, "Q")[0])
        block_symbols[address] = {label: label for label in layout}
    for offset in registered:
        owner = probe.functions[CALLEE]
        local, public = probe.labels[owner, offset]
        ordinal = probe.invoke(ORDINAL, owner, public)
        assert ordinal > 0 and local != public and probe.local[CALLEE][offset] == local
        symbols[public] = DirectTarget(CALLEE, ordinal)
        secondary[public] = local
    return functions, block_symbols, symbols, secondary, fixed


def audit(dll):
    raw = dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=raw, fast_load=True)
    totals, examples, digest = Counter(), {}, hashlib.sha256()

    def compare_image(probe, encoder, order, source, entry, registered, checked):
        functions, block_symbols, symbols, secondary, fixed = read_module(probe, encoder, registered)
        result = emit_direct_call_image(functions, order, symbols, fixed.__getitem__, alignment=1,
                                        block_symbols=block_symbols, secondary_entries=secondary)
        native = checked.translation
        assert result.code == checked.code and result.unrelocated == native.code
        assert result.relocations == native.fixups and not native.original_fixups
        assert result.extents == {a: native.metadata[a, 0] for a in order}
        site, target = checked.call_site, checked.call_target
        target_row, = (r for r in result.relocations if r[4] == site)
        assert target_row[3] == target == checked.callee_positions[entry]
        assigned = symbols[probe.call_symbol].entry_ordinal
        layout = functions[CALLEE].layout
        selected = secondary[probe.call_symbol] if entry else functions[CALLEE].entry
        position = layout.index(selected)
        new_offset = target - result.extents[CALLEE][0]
        totals.update(images=1, primary_calls=int(not entry), secondary_calls=int(bool(entry)),
                      two_secondary_entries=int(len(registered) == 2), ordinal_differs_from_physical_index=int(assigned != position),
                      target_moved_within_callee=int(entry != new_offset), local_fixups=len(result.relocations),
                      source_and_emitted_execution_pairs=checked.comparisons,
                      forward_secondary_calls=int(bool(entry) and checked.displacement >= 0),
                      backward_secondary_calls=int(bool(entry) and checked.displacement < 0))
        row = dict(input_offset=entry, registrations=registered, ordinal=assigned, physical_index=position,
                   output_offset_in_callee=new_offset, order=["caller" if a == CALLER else "callee" for a in order],
                   caller_body=source[CALLER].hex(), callee_body=source[CALLEE].hex(), displacement=checked.displacement,
                   output_section=result.code.hex(), pe_sha256=checked.file_sha256)
        digest.update(json.dumps(row, separators=(",", ":")).encode() + b"\n")
        if assigned != position and entry != new_offset:
            examples.setdefault("forward" if checked.displacement >= 0 else "backward", row)
        if len(registered) == 2 and assigned == 2 and assigned != position:
            examples.setdefault("second_registered_entry", row)

    for both in (False, True):
        compare_native(image, on_image=compare_image, register_both=both)
    assert set(examples) == {"forward", "backward", "second_registered_entry"}
    return dict(sha256=REFERENCE_SHA256, totals=totals, comparison_sha256=digest.hexdigest(), examples=examples,
                scope=["raw-profile attachment, both function orders and profile-dependent callee block placements",
                       "the portable writer reads registered symbol-to-block pairs independently of Intel's output resolver",
                       "fixed instruction encodings shared with the Intel encoder; call, branch, displacement and fixup encoding compared"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
