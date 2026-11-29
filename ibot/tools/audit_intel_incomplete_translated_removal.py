"""Replay native pruning of translated function and symbol indexes."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX

from .audit_intel_incomplete_decoded_removal import BASE, IncompleteDecodedRemovalProbe
from .audit_intel_incomplete_function_filter import Block, IncompleteFilterProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


DESTROY_TRANSLATED = 0x2A85A0
TRANSLATED_NODE_SIZE, SYMBOL_NODE_SIZE = 0x480, 0x30
RANGES = {
    "remove_symbols_and_translated_function_from_indexes": (0x168660, 0x1697D0),
    "clear_entire_translated_function_index": (0x16E040, 0x16E0B5),
    "original_translated_function_destructor": (DESTROY_TRANSLATED, 0x2A8CE3),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x168703, "r11, qword ptr [rdi + 0x2f0]"), (0x16878F, "qword ptr [rdi + 0x2f8]"),
        (0x1687C7, "r15, qword ptr [rax + 0x318]"), (0x168FC0, "r15, qword ptr [rdi + 0xb0]"),
        (0x169731, "0x2a85a0"), (0x169736, "edx, 0x480"), (0x1697B1, "0x16e040"),
        (0x16E08F, "0x2a85a0"), (0x16E094, "edx, 0x480"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class IncompleteTranslatedRemovalProbe(IncompleteDecodedRemovalProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(DESTROY_TRANSLATED, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.note_destructor, begin=DESTROY_TRANSLATED, end=DESTROY_TRANSLATED)

    def note_destructor(self, vm, address, size, data):
        function = vm.reg_read(UC_X86_REG_RCX)
        assert function in self.translated_objects and function not in self.destroyed
        assert self.allocations[function - 0x28] == TRANSLATED_NODE_SIZE
        self.destroyed.append(function)

    def ordered_index(self, keys, node_size):
        keys = sorted(keys)
        head = self.reserve(node_size)
        nodes = {key: self.reserve(node_size) for key in keys}
        assert ((len(keys) + 1) & len(keys)) == 0

        def link(first, last, parent):
            if first == last:
                return head
            middle = (first + last) // 2
            key = keys[middle]
            node = nodes[key]
            left = link(first, middle, node)
            right = link(middle + 1, last, node)
            self.put(node, "3QH6xQ", left, parent, right, 1, key)
            return node

        root = link(0, len(keys), head)
        low, high = (nodes[keys[0]], nodes[keys[-1]]) if keys else (head, head)
        self.put(head, "3QH", low, root, high, 0x101)
        return head, nodes

    def read_ordered_index(self, location):
        head, count = self.get(location, "2Q")
        first, root, last = self.get(head, "3Q")
        entries, visited = {}, set()

        def read(node, parent):
            if node == head:
                return 1
            assert node not in visited and node in self.allocations
            visited.add(node)
            left, actual_parent, right, color, key = self.get(node, "3QB7xQ")
            assert actual_parent == parent and color in (0, 1)
            if color == 0:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = read(left, node)
            entries[key] = node
            assert read(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        read(root, head)
        assert len(entries) == count and list(entries) == sorted(entries)
        assert (first, last) == ((next(iter(entries.values())), next(reversed(entries.values()))) if entries else (head, head))
        return entries

    def prepare_translated_index(self, context, engine, original_offsets, queued, translated_match):
        assert translated_match
        self.context, self.engine = context, engine
        keys = [BASE + rva for rva in original_offsets]
        function_head, self.translated_nodes = self.ordered_index(keys, TRANSLATED_NODE_SIZE)
        self.put(context + 0xB0, "2Q", function_head, len(keys))
        alternate, _ = self.ordered_index((), TRANSLATED_NODE_SIZE)
        self.put(context + 0x2D8, "Q", alternate)
        symbols = {key: self.reserve(16) for key in reversed(keys)}
        self.translated_objects = {node + 0x28: key for key, node in self.translated_nodes.items()}
        for key, node in self.translated_nodes.items():
            function = node + 0x28
            self.put(function + 0x30, "Q2IQ", function + 0x40, 1, 1, symbols[key])
            self.put(function + 0x60, "Q", key)

        ordered_symbols = [symbols[key] for key in keys] if self.symbol_indexes else []
        symbol_head, self.symbol_nodes = self.ordered_index(ordered_symbols, SYMBOL_NODE_SIZE)
        self.put(engine + 0x318, "2Q", symbol_head, len(ordered_symbols))
        self.hash_head, self.bucket = self.reserve(0x20), self.reserve(16)
        self.hash_nodes = {symbol: self.reserve(0x20) for symbol in ordered_symbols}
        chain = [self.hash_head, *self.hash_nodes.values(), self.hash_head]
        for index, symbol in enumerate(ordered_symbols, 1):
            self.put(chain[index], "4Q", chain[index - 1], chain[index + 1], symbol, 0)
        self.put(self.hash_head, "2Q", chain[-2], chain[1])
        self.put(self.bucket, "2Q", chain[-2], chain[1])
        self.put(context + 0x2F0, "3Q", self.hash_head, len(ordered_symbols), self.bucket)
        self.put(context + 0x318, "Q", 0)

        self.destroyed = []
        removed = {BASE + rva for rva in queued}
        self.symbol_targets = {symbols[key] for key in removed}
        releases = {self.translated_nodes[key] for key in removed}
        releases.update(self.symbol_nodes[symbol] for symbol in self.symbol_targets if symbol in self.symbol_nodes)
        releases.update(self.hash_nodes[symbol] for symbol in self.symbol_targets if symbol in self.hash_nodes)
        return {key: node + 0x28 for key, node in self.translated_nodes.items()}, releases, False

    def verify_survivors(self, rvas):
        expected = {BASE + rva: self.translated_nodes[BASE + rva] for rva in rvas}
        assert self.read_ordered_index(self.context + 0xB0) == expected
        assert sorted(self.translated_objects[function] for function in self.destroyed) == sorted(self.translated_nodes.keys() - expected.keys())
        symbols = {key: value for key, value in self.symbol_nodes.items() if key not in self.symbol_targets}
        assert self.read_ordered_index(self.engine + 0x318) == symbols
        hashed = {key: value for key, value in self.hash_nodes.items() if key not in self.symbol_targets}
        assert self.get(self.context + 0x2F8, "Q") == (len(hashed),)
        chain = [self.hash_head, *hashed.values(), self.hash_head]
        assert self.get(self.hash_head, "2Q") == self.get(self.bucket, "2Q") == (chain[-2], chain[1])
        for index, symbol in enumerate(hashed, 1):
            assert self.get(chain[index], "3Q") == (chain[index - 1], chain[index + 1], symbol)
        return dict(translated_destroyed=len(self.destroyed), ordered_symbol_entries=len(symbols), hash_entries=len(hashed))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    selector, probe = IncompleteFilterProbe(image), IncompleteTranslatedRemovalProbe(image)
    starts = (0x100, 0x180, 0x200, 0x280, 0x300, 0x380, 0x400)
    functions = tuple((rva, rva + 16, ((rva, rva + 8, rva + 6), (rva + 8, rva + 16, rva + 13)), ((1,), ()))
                      for rva in starts)
    cases = []
    for selection, symbols in product(((), starts, starts[::2], starts[1::2], (starts[3],)), (False, True)):
        cfgs = [(rva, 2, (Block(("mov",)) if rva in selection else Block(("return",)),)) for rva in starts]
        result = selector.choose(cfgs, (), 1)
        assert result["queue"] == list(selection)
        probe.symbol_indexes = symbols
        state = probe.destroy(functions, result["queue"], translated_match=True)
        cases.append(dict(symbol_indexes=symbols, **state, **probe.verify_survivors(state["retained"])))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(runs=len(cases), translated_functions=sum(case["translated_destroyed"] for case in cases),
                                released=sum(case["freed"] for case in cases)),
                fixtures=["native decoded removal with populated translated and symbol indexes",
                          "translated graph destructors observed at their original entry", "modeled runtime allocations"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
