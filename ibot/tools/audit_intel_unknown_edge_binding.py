"""Compare generic unknown-jump edge binding with the packaged Intel method."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.indirect_edges import bind_unknown_jump_edges
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_packaged_unknown_edges import APPEND, UnknownEdgeBinding, observe
from .audit_intel_packaged_unknown_jumps import FunctionJumpSet, OWNER, UNKNOWN_HEAD
from .audit_intel_pass_dispatch import REFERENCE_SHA256


HIGH = 1 << 32
CASES = (
    ("empty", (), (), (), 80),
    ("no sources", (), (8, 12), ((4, 8),), 80),
    ("no candidates", (5, 3), (), ((4, 8),), 80),
    ("function end only", (4,), (80, 80), (), 80),
    ("repeated inputs and preexisting edge", (18, 3, 18, 3), (10, 4, 10, 80, 4), ((3, 4), (8, 2), (3, 4)), 80),
    ("ascending unsigned keys", (15, 0, HIGH + 1), (HIGH + 2, 7, 0), (), HIGH + 16),
    ("distinct 64-bit keys with equal encoded pairs", (HIGH + 4, 4), (HIGH + 8, 8), ((4, 8),), HIGH + 16),
    ("exclude only full-width function end", (4,), (HIGH + 16, 16, 17), (), HIGH + 16),
    ("function end zero", (0, 4), (1, 0, HIGH), (), 0),
    ("highest unsigned offsets", (0xFFFFFFFFFFFFFFFF, 0, 0x8000000000000000), (0x8000000000000000, 0xFFFFFFFFFFFFFFFF), (), 0xFFFFFFFFFFFFFFFF),
    ("several vector growths", tuple(range(15, 0, -2)), tuple(range(30, 0, -2)), ((4, 2),), 31),
)


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    ranges = observe(dll, image)
    jump_set = FunctionJumpSet(image, DecodedJumpTables(image))
    binding = UnknownEdgeBinding(image, jump_set)
    p = binding.probe
    growths = []
    def record_growth(vm, pc, size, data):
        growths.append(p.get(OWNER + 0x2C8, "2I"))
    binding.machine.hook_add(UC_HOOK_CODE, record_growth, begin=0x2813C0, end=0x2813C0)
    rows = []
    for name, jumps, targets, existing, function_size in CASES:
        for strict in (False, True):
            expected = bind_unknown_jump_edges(existing, jumps, targets, function_size, strict=strict)
            for growth in (False, True):
                binding.machine.mem_write(OWNER, bytes(0x500))
                p.heap_cursor, p.allocations = HEAP, {}
                p.put(OWNER + 0x68, "Q", function_size)
                p.put(OWNER + 0xF8, "B", 1)
                put_address_tree(p, UNKNOWN_HEAD, ((pc, 0) for pc in set(jumps)))
                p.put(OWNER + 0xD0, "2Q", UNKNOWN_HEAD, len(set(jumps)))
                growths.clear()
                mode = "strict enabled" if strict else "constructor default"
                reserve = 0 if growth else len(existing) + len(set(jumps)) * len(set(targets)) + 2
                actual, capacity = binding.run_binding(targets, existing, mode, reserve)
                assert actual == expected and binding.visits[APPEND] == len(actual) - len(existing)
                assert bool(growths) == (growth and len(expected) > len(existing))
                if growth:
                    assert len(p.allocations) == int(capacity > 0)
                else:
                    assert not p.allocations
                data = b"".join(struct.pack("<2I", *pair) for pair in actual)
                rows.append(dict(case=name, strict=strict, initial_vector_at_capacity=growth, final_capacity=capacity,
                                 size=len(actual), appended=len(actual) - len(existing), growths=list(growths),
                                 sha256=hashlib.sha256(data).hexdigest(), first=actual[:4], last=actual[-4:]))
    return dict(sha256=digest, ranges=ranges, comparisons=len(rows), cases=rows,
                native_growth_calls=sum(len(r["growths"]) for r in rows),
                fixtures=["native trees seeded with unique unsigned 64-bit source and candidate offsets",
                          "native pair vector supplied with spare capacity, or full and grown by original code using a private allocator",
                          "every 32-bit output word compared in order with the independent standard-library reconstruction"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
