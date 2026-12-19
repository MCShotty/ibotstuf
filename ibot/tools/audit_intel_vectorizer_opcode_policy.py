"""Compare the portable x86 opcode rules to the Intel methods over the complete instruction catalogue."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import x86_const as x86

from ibot.reference.vector_opcodes import admits_packed_opcode, lookup_packed_opcode
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_entry_values import REG_CLASS_TABLE
from .audit_intel_vectorizer_opcode_tables import ADMIT, LOOKUP, VectorizerOpcodeTableProbe
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    probe = VectorizerOpcodeTableProbe(pefile.PE(data=data, fast_load=True))
    probe.heap_cursor, probe.allocations = probe.heap_base, {}
    info, instruction = probe.reserve(0x80), probe.reserve(0x20)
    probe.put(info + 0x18, "Q", REG_CLASS_TABLE)
    probe.initialize_opcode_tables(info)
    names = tuple(probe.opcode_name(op) for op in range(OPCODE_COUNT))
    args = ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, instruction))
    admitted = []
    for opcode, name in enumerate(names):
        probe.put(instruction, "I", opcode)
        result = probe.call(ADMIT, args, count=200) & 255
        assert result == admits_packed_opcode(name), (opcode, name)
        if result:
            admitted.append(name)
    cases, totals = [], Counter()
    interesting = set()
    for src, dst, alternate in product((8, 32), (64, 256), (False, True)):
        probe.put(probe.stack_pointer + 0x28, "Q", int(alternate))
        mappings = {}
        for op, name in enumerate(names):
            args = ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, op),
                    (x86.UC_X86_REG_R8, src), (x86.UC_X86_REG_R9, dst))
            result = probe.call(LOOKUP, args, count=300)
            native = names[result] if result else None
            assert native == lookup_packed_opcode(name, src, dst, alternate=alternate), (src, dst, alternate, op, name)
            if native is not None:
                mappings[name] = native
                interesting.add(op)
        totals.update(catalogue_lookups=len(names), nonzero_lookups=len(mappings))
        cases.append(dict(source_bits=src, target_bits=dst, alternate=alternate, nonzero=mappings))
    # Neighbors and high bits check that the width arguments are full machine words.
    more_widths = ((7, 64), (9, 64), (8, 63), (8, 65), (31, 256), (33, 256), (32, 255), (32, 257),
                   (32 + (1 << 32), 256), (32, 256 + (1 << 32)), (8 + (1 << 32), 64), (8, 64 + (1 << 32)))
    for (src, dst), op, alt in product(more_widths, sorted(interesting), (False, True)):
        probe.put(probe.stack_pointer + 0x28, "Q", int(alt))
        args = ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, op),
                (x86.UC_X86_REG_R8, src), (x86.UC_X86_REG_R9, dst))
        assert probe.call(LOOKUP, args, count=300) == 0 and lookup_packed_opcode(names[op], src, dst, alternate=alt) is None
        totals.update(other_width_lookups=1)
    lookup_only = sorted({names[op] for op in interesting} - set(admitted))
    assert len(admitted) == 31 and len(lookup_only) == 4
    return dict(sha256=REFERENCE_SHA256, opcodes_checked=len(names), membership_matches=len(names),
                members=admitted, tables=cases, mapped_but_outside_membership=lookup_only, totals=dict(totals))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
