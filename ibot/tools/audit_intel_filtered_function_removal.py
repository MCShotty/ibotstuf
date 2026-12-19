"""Verify the translator's native exclusion queue, graph destruction and surviving function index."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RIP

from ..reference.profile_records import BRANCH
from .audit_intel_function_address_list import AddressListProbe, compare as compare_address_lists
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_decoded_function_filter import TO_REMOVE
from .audit_package_ranges_to_edges import BASE


FILTERED = 0x183558
RANGES = {
    "remove_queued_functions_and_release_filter_buffers": (TO_REMOVE, FILTERED),
    "erase_function_start_from_ordered_index": (0x19D450, 0x19DBDC),
    "erase_entire_function_index_subtree": (0x9EFD0, 0x9F009),
    "destroy_decoded_function": (0x1AF350, 0x1AF5F2),
    "destroy_decoded_graph_context": (0x1EE170, 0x1EE30F),
    "destroy_decoded_block": (0x1EE6B0, 0x1EE81F),
    "destroy_decoded_instruction": (0x133270, 0x133407),
    "destroy_instruction_operands": (0x12ABD0, 0x12AD52),
    "destroy_successor_group_table": (0x16DE40, 0x16DEDF),
    "destroy_successor_group_nodes": (0x16E880, 0x16E94E),
    "destroy_other_decoded_lookup_table": (0x76CF0, 0x76E65),
    "destroy_function_auxiliary_vector": (0x16DF90, 0x16E034),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x18343D, "0x19d450"),
        (0x183478, "0x1af350"),
        (0x18347D, "edx, 0x198"),
        (0x1AF3B0, "0x1ee170"),
        (0x1EE28E, "0x1ee6b0"),
        (0x1EE6FA, "0x133270"),
        (0x1834D1, "0x3ba304"),
        (0x183512, "0x3ba304"),
        (0x183553, "0x3ba304"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FunctionRemovalProbe(AddressListProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (FILTERED, FILTERED + 7)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for address in (TO_REMOVE, FILTERED):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_at_boundary, begin=address, end=address)

    def stop_at_boundary(self, vm, address, size, data):
        if address == self.stop_site:
            vm.emu_stop()

    def make_functions(self, functions):
        self.owned = {}
        return super().make_functions(functions)

    def make_function(self, start, end, layout, successors):
        before = set(self.allocations)
        function = super().make_function(start, end, layout, successors)
        context, = self.get(function + 0x80, "Q")
        self.seed_successor_table(context + 0x40, ())
        for table in (context + 0x80, function + 0xA8, function + 0xE8, function + 0x128):
            head = self.reserve(0x20)
            self.put(head, "2Q", head, head)
            self.put(table + 8, "Q", head)
        self.owned[start] = set(self.allocations) - before
        return function

    def read_index(self):
        head, size = self.get(self.frame + 0xC0, "2Q")
        first, root, last = self.get(head, "3Q")
        visited, found = set(), {}

        def walk(node, parent):
            if node == head:
                return 1
            assert node in self.allocations and node not in visited
            visited.add(node)
            left, linked_parent, right, color, address, function = self.get(node, "3QB7x2Q")
            assert linked_parent == parent and color in (0, 1)
            if not color:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = walk(left, node)
            assert function in self.allocations and address - BASE not in found
            assert self.get(function, "Q") == (address,)
            found[address - BASE] = (node, function)
            assert walk(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        walk(root, head)
        assert len(found) == size and list(found) == sorted(found)
        leaves = (next(iter(found.values()))[0], next(reversed(found.values()))[0]) if found else (head, head)
        assert (first, last) == leaves
        return found

    def replay(self, text_rva, text, expected_addresses, functions, branches, hot):
        decision = super().replay(text_rva, text, expected_addresses, functions, branches, hot)
        index = self.read_index()
        excluded = decision["excluded"]
        expected = {key: value for key, value in index.items() if key not in excluded}
        temporary = {self.get(self.frame + offset, "Q")[0] for offset in (0xC00, 0xD40)} - {0}
        if self.get(self.frame + 0x618, "Q")[0] >= 16:
            temporary.add(self.get(self.frame + 0x600, "Q")[0])
        removed = temporary | {index[key][0] for key in excluded}
        for key in excluded:
            removed.update(self.owned[key])
        before = set(self.allocations)
        outgoing = self.read_tree(self.output + 0x20)
        vm = self.machine
        self.stop_site = FILTERED
        try:
            vm.emu_start(TO_REMOVE, FILTERED, count=100_000)
        finally:
            self.stop_site = TO_REMOVE
        assert vm.reg_read(UC_X86_REG_RIP) == FILTERED
        assert self.read_index() == expected
        assert set(self.allocations) == before - removed
        assert self.read_tree(self.output + 0x20) == outgoing
        return dict(**decision, retained=tuple(expected), freed_allocations=len(removed),
                    freed_filter_allocations=len(temporary))


def all_retained(probe):
    layout = ((0x40, 0x48, 0x46), (0x48, 0x50, 0x4D))
    branches = BRANCH.pack(0, 0, 0x46, 0x48, 21, 6)
    result = probe.replay(0x1000, "", (), ((0x40, 0x50, layout, ((1,), ())),), branches, (0x40,))
    assert result["retained"] == (0x40,) and result["freed_allocations"] == 0
    return result


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = FunctionRemovalProbe(image)
    samples = compare_address_lists(probe)
    empty_queue = all_retained(probe)
    runs = [case for sample in samples for case in sample["cases"]] + [empty_queue]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges,
                address_lists=[dict(loaded_text=sample["loaded_text"], cases=sample["cases"]) for sample in samples],
                empty_queue=empty_queue,
                comparison=dict(runs=len(runs), removed=sum(len(case["excluded"]) for case in runs),
                                retained=sum(len(case["retained"]) for case in runs),
                                freed_allocations=sum(case["freed_allocations"] for case in runs)),
                fixtures=["decoded functions with owned CFGs and instruction objects", "runtime heap services",
                          "function addresses and loaded code location"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
