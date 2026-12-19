"""Replay exception-block exclusions and stable fragment sorting in Intel's splitter."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.function_splitting import cold_split_size_improves, order_cold_split
from .audit_intel_cold_function_split import FUNCTION, REORDER, ColdSplitProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


SPLIT_EH = 0x22177D0
RANGES = {
    "default_exception_option": (0x21E8F8, 0x21E8FF),
    "name_exception_option": (0x21E968, 0x21E96F),
    "exception_block_exclusions": (0x37A3FA, 0x37A429),
    "choose_full_layout_sort": (0x37A4DF, 0x37A54A),
    "choose_exception_safe_suffix": (0x37A54A, 0x37A5B3),
    "stable_insertion_sort": (0x37FDC0, 0x37FEA0),
    "prepare_sort_buffer": (0x37FEA0, 0x37FF50),
    "stable_layout_sort": (0x37FF50, 0x380052),
    "sort_layout_with_buffer": (0x380310, 0x380544),
    "merge_sorted_layout": (0x380550, 0x380668),
    "merge_layout_to_buffer": (0x380B80, 0x380C70),
    "merge_layout_with_buffer": (0x380C70, 0x380F66),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x21E8F8], 0) == SPLIT_EH
    assert instructions[0x21E8F8].operands[1].imm == 0
    option = image.get_string_at_rva(rip_target(instructions[0x21E968], 1)).decode("ascii")
    assert option == "split-eh"
    for site, mnemonic, operands in (
        (0x37A40D, "cmp", "dword ptr [rdi + 0x50], 0"),
        (0x37A413, "cmp", "byte ptr [rdi + 0xb0], 0"),
        (0x37A41C, "cmp", "dword ptr [rdi + 0x60], 0"),
        (0x37A573, "cmp", "dword ptr [rax + 0x50], 0"),
        (0x37A579, "cmp", "byte ptr [rax + 0xb0], 0"),
        (0x37A502, "call", "0x37fdc0"),
        (0x37A540, "call", "0x37ff50"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, exception_split_option=dict(name=option, default=False), synthetic_inputs=[
        "decoded layout and exception-related block fields", "profile counts and measured hot/cold byte totals",
        "runtime allocation and byte copy",
    ])


class ExceptionLayoutProbe(ColdSplitProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(SPLIT_EH & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, kind in ((0x37A502, "full_small"), (0x37A540, "full_large"),
                              (0x37A5AC, "suffix_small"), (0x37A5EC, "suffix_large")):
            self.machine.hook_add(UC_HOOK_CODE, self.note_sort(kind), begin=address, end=address)

    def note_sort(self, kind):
        def record(uc, address, size, data):
            self.sorts.append(kind)
        return record

    def measure(self, uc, address, size, data):
        layout, count = self.get(FUNCTION + 0x410, "QI")
        blocks = self.get(layout, f"{count}Q")
        if not self.measurements:
            self.input_blocks = blocks
            for block, role in zip(blocks, self.exception_roles, strict=True):
                self.put(block + 0x50, "I", int(role == 1))
                self.put(block + 0xB0, "B", int(role == 2))
                self.put(block + 0x60, "I", int(role == 3))
        else:
            self.candidate = tuple((self.input_blocks.index(block), self.get(block + 0xBC, "I")[0]) for block in blocks)
        super().measure(uc, address, size, data)

    def arrange(self, counts, flags, previous, roles, exception_function, split_eh, reorder, sizes):
        self.sorts, self.candidate = [], ()
        self.exception_roles = roles
        self.put(FUNCTION + 0xFF, "B", exception_function)
        self.put(SPLIT_EH, "B", split_eh)
        self.put(REORDER, "B", reorder)
        return self.split(counts, flags, previous, 80, 1.0, sizes, 2, 0, preserve_order=False)


def compare(image):
    probe = ExceptionLayoutProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, candidates=0, retained=0, reverted=0, moved_blocks=0, pinned_cold_blocks=0,
                     full_small=0, full_large=0, suffix_small=0, suffix_large=0)
    for length, pattern, exception_function, split_eh, reorder, sizes in product(
        (6, 12, 31, 32, 33, 34, 70, 94), (0, 1, 2), (False, True), (False, True), (False, True),
        (((80, 9), (21, 60)), ((20, 80), (21, 80))),
    ):
        counts = tuple(80 if i == 0 else (11 if (i + pattern) % 7 == 0 else 0) for i in range(length))
        flags = tuple(i % 11 != 5 for i in range(length))
        previous = tuple((i * 3 // length) if pattern == 2 else 0 for i in range(length))
        roles = (1, 2, 3) + tuple((0, 1, 2, 3, 0, 0, 0)[(i + pattern) % 7] for i in range(length - 3))
        protect = exception_function and not split_eh
        allowed = tuple(flag and not (protect and role) for flag, role in zip(flags, roles, strict=True))
        first_ordinary = next(i for i, role in enumerate(roles) if role not in (1, 2))
        sort_from = 0 if reorder else first_ordinary if protect else None
        order, fragments = order_cold_split(counts, allowed, previous, sort_from=sort_from)
        identity = tuple(range(length))
        changed = order != identity or fragments != previous
        retained = changed and cold_split_size_improves(sizes[0][0], sizes[1][0], 2, 0)
        by_input = [0] * length
        if retained:
            for block, fragment in zip(order, fragments, strict=True):
                by_input[block] = fragment
        elif not changed:
            by_input = list(previous)
        expected = tuple(by_input), 1 + int(changed), sizes[1] if retained else (0, 0)
        observed = probe.arrange(counts, flags, previous, roles, exception_function, split_eh, reorder, sizes)
        assert observed == expected and probe.block_order == (order if retained else identity), (
            length, pattern, exception_function, split_eh, reorder, sizes, observed, expected, probe.block_order, order,
        )
        assert probe.candidate == (tuple(zip(order, fragments, strict=True)) if changed else ())
        sorting = []
        if sort_from is not None:
            scope = "full" if reorder else "suffix"
            algorithm = "small" if length - sort_from <= 32 else "large"
            sorting.append(f"{scope}_{algorithm}")
            totals[sorting[0]] += 1
        assert probe.sorts == sorting
        totals["cases"] += 1
        totals["candidates"] += changed
        totals["retained"] += retained
        totals["reverted"] += changed and not retained
        totals["moved_blocks"] += sum(i != original for i, original in enumerate(order))
        totals["pinned_cold_blocks"] += sum(flag and count == 0 and role != 0 and protect
                                              for flag, count, role in zip(flags, counts, roles, strict=True))
        digest.update(json.dumps((length, pattern, exception_function, split_eh, reorder, sizes, observed,
                                 probe.block_order, probe.candidate, probe.sorts)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
