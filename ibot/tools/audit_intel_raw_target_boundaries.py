"""Trace profiled transfer boundaries into the native dispatcher marks."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH
from .audit_intel_dispatch_profile_marks import DispatchMarkProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_queries import RANGES as PROFILE_RANGES


CLASSIFY, RESULT, FINISH = 0x1A41A7, 0x1A4233, 0x1A43F0
CLASSIFIER_RANGES = {
    "read_profile_and_register_unresolved_source": (CLASSIFY, FINISH),
    "classify_profile_targets_against_function_bounds": (0x1A4BF0, 0x1A4D5A),
    "handle_empty_exact_target_vector": (0x1A4DFC, 0x1A4E04),
    "insert_profile_source_address": PROFILE_RANGES["insert_incoming_address"],
    "rebalance_profile_source_tree": PROFILE_RANGES["rebalance_incoming_address_tree"],
}
RANGES = {
    **CLASSIFIER_RANGES,
    "choose_profile_path_from_decoded_transfer": (0x1A3BB6, 0x1A3BCE),
    "locate_dispatcher_mark_set_in_decoded_context": (0x1A384B, 0x1A385D),
    "give_dispatcher_engine_the_decoded_context": (0x138EF9, 0x138F13),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x1A3BC8, hex(CLASSIFY)), (0x1A3852, "rax, [r8 + 0x248]"),
        (0x138F0C, "qword ptr [rax + 0x288], rdi"), (0x1A41C1, "rax, qword ptr [rax + 0x10]"),
        (0x1A4C58, "r11, rdx"), (0x1A4C65, "r11, r14"), (0x1A422E, hex(0x16D7B0)),
        (0x1A4326, "rcx, qword ptr [rbp + 0x70]"), (0x1A4338, hex(0x16D7B0)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class TargetBoundaryProbe(DispatchMarkProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CLASSIFIER_RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.read_classification, begin=RESULT, end=RESULT)

    def read_classification(self, vm, address, size, data):
        self.only_external_targets = vm.reg_read(UC_X86_REG_RSI) & 1

    def clear_set(self, slot):
        head = self.reserve(0x28)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(slot, "2Q", head, 0)

    def single_key(self, slot):
        head, count = self.get(slot, "2Q")
        assert count in (0, 1)
        if not count:
            assert self.get(head, "3Q") == (head,) * 3
            return None
        root, = self.get(head + 8, "Q")
        assert self.get(head, "3Q") == (root,) * 3
        assert self.get(root, "3Q") == (head,) * 3
        return self.get(root + 0x20, "Q")[0]

    def classify(self, base, offset, use_profile, existing, next_offset):
        context, end_pointer = self.reserve(0x280), self.reserve(8)
        sentinel, bucket, existing_node = self.reserve(0x20), self.reserve(0x10), self.reserve(0x20)
        start, end, source, following = (base + address for address in (0x20, 0x60, offset, next_offset))
        self.put(end_pointer, "Q", end)
        self.put(context + 0x268, "Q", self.output + 0x10 if use_profile else 0)
        self.put(context + 0x1B0, "Q8xQ", sentinel, bucket)
        pointer = sentinel if existing == "empty" else existing_node
        self.put(bucket, "2Q", pointer, pointer)
        self.put(existing_node + 0x10, "Q", source + (existing == "adjacent"))
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        self.clear_set(context + 0x248)
        self.clear_set(frame + 0x218)
        for offset, value in (
            (0x2A8, context), (0x2C0, start), (0x288, end_pointer), (0x2C8, source),
            (0x150, following), (0x70, context + 0x248),
        ):
            self.put(frame + offset, "Q", value)
        self.put(frame + 0x2D7, "B", 0)
        vm = self.machine
        vm.reg_write(UC_X86_REG_RSP, stack)
        vm.reg_write(UC_X86_REG_RBP, frame)
        self.only_external_targets = None
        vm.emu_start(CLASSIFY, FINISH, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == FINISH
        return context, self.only_external_targets, self.single_key(context + 0x248), self.single_key(frame + 0x218)


def compare(image):
    probe = TargetBoundaryProbe(image)
    controls = (
        ("no_profile", False, (0x20, 0x21), 0x28), ("adjacent_source", True, (0x10,), 0x29),
        ("start_is_inside", True, (0x20,), 0x28), ("end_is_outside", True, (0x60,), 0x28),
        ("before_start", True, (0x1F,), 0x28), ("last_byte_is_inside", True, (0x5F,), 0x28),
        ("eight_outside", True, tuple(range(0x60, 0x68)), 0x28),
        ("nine_outside", True, tuple(range(0x60, 0x69)), 0x28),
        ("inside_in_first_batch", True, (0x20, *range(0x60, 0x70)), 0x28),
        ("inside_in_remainder", True, (*range(0x60, 0x70), 0x5F), 0x28),
    )
    functions = ((0x20, 0x40, ((8, 9),), 0), (0x60, 0x30, ((8, None),), 0))
    witnesses = []
    for base, (control, use_profile, targets, profile_source), existing, following in product(
        (0x140000000, 0x3F0000000), controls, ("empty", "adjacent", "exact"), (0x2B, 0x60),
    ):
        first = BRANCH.pack(0, 0, 0x27, 0x60, 0, 0)
        branches = first + b"".join(BRANCH.pack(0, 0, profile_source, target, index, 1)
                                    for index, target in enumerate(targets))
        probe.attach(branches, b"", (base,), 0, base, 0x1000)
        context, external, key, next_key = probe.classify(base, 0x28, use_profile, existing, following)
        expected = bool(use_profile and profile_source == 0x28 and all(not 0x20 <= target < 0x60 for target in targets))
        assert external == expected, (control, external, expected)
        published = not expected and existing != "exact"
        assert key == (base + 0x28 if published else None)
        assert next_key == (base + following if following < 0x60 else None)
        modes = [probe.mark(base, context, functions, flag) for flag in (0, 1)]
        assert modes == [[int(published), 0], [0, 0]]
        witnesses.append(dict(base=base, case=control, existing=existing, following=following,
                              only_external_targets=bool(external), published=published, dispatcher_marks=modes))
    return dict(source_classifications=len(witnesses), dispatcher_handoffs=2 * len(witnesses), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded transfer addresses and function extent", "known source registry",
                            "decoded CFG and pseudo classification"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
