"""Replay register recovery and use relinking after the first lift sweep."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RIP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_lift_state import FIRST_SWEEP_END
from .audit_intel_vectorizer_register_joins import VectorizerRegisterJoinProbe
from .audit_intel_x86_shortening import map_ranges


SETTLED, SWEEP = 0x82A683, 0x82A230
RANGES = {
    "recover_deferred_state_from_original_lift": (FIRST_SWEEP_END, SETTLED),
    "repeat_register_recovery_until_pending_mask_is_empty": (0x829D70, 0x82A419),
    "refresh_block_register_state_from_predecessors": (0x82D060, 0x82E04F),
    "refresh_existing_merge": (0x82C900, 0x82D060),
    "retarget_register_uses_in_block": (0x827830, 0x827C86),
}
SUPPORT = ((0x337FF0, 0x33807D), (0x824990, 0x8249D6))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x82A67E, "call", "0x829d70"), (0x82A2F8, "cmp", "byte ptr [rax + 0x12a], 0"),
        (0x82A3AF, "call", "0x82eb70"), (0x82A3BF, "call", "0x82d060"),
        (0x82A3E6, "jne", "0x82a230"), (0x82D446, "call", "0x827830"),
        (0x82D468, "mov", "qword ptr [rcx + rsi*8], rax"), (0x82D490, "mov", "qword ptr [rcx + rsi*8], rax"),
        (0x827A24, "cmp", "qword ptr [rcx + r11*8], rax"), (0x827A66, "mov", "qword ptr [rdx], r13"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded diamond and loop graphs",
                                         "compiler context and alias cache storage",
                                         "runtime allocation, copy, fill, and string length",
                                         "stop immediately after deferred-state recovery"])


class VectorizerDeferredJoinProbe(VectorizerRegisterJoinProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.sweeps = 0
        self.machine.hook_add(UC_HOOK_CODE, self.count_sweep, begin=SWEEP, end=SWEEP)

    def count_sweep(self, uc, address, size, data):
        self.sweeps += 1

    def operand_slots(self, node):
        flags, = self.get(node + 4, "I")
        count = flags & 0x7FFFFFF
        start = self.get(node - 8, "Q")[0] if flags & 0x40000000 else node - 32 * count
        return tuple(start + 32 * i for i in range(count))

    def uses(self, value):
        result = set()
        slot, = self.get(value + 0x10, "Q")
        while slot:
            assert slot not in result and self.get(slot, "Q") == (value,)
            result.add(slot)
            slot, = self.get(slot + 8, "Q")
        return result

    def check_deferred(self, edges, bodies, join_index, tail_index, writes_in_join):
        incoming = tuple(tuple(i for i, successors in enumerate(edges) for j in successors if j == block)
                         for block in range(len(edges)))
        function, blocks, module, context, _ = self.prepare_decoded_blocks(edges, incoming, bodies)
        result = self.run_native_lift(function, module, context)
        by_block = self.read_tree(self.get(result, "Q")[0])
        lifted = tuple(by_block[block] for block in blocks)
        join, tail = lifted[join_index], lifted[tail_index]
        join_nodes, tail_nodes = self.read_vector(join + 0x10), self.read_vector(tail + 0x10)
        register = self.register_ids["RAX"]
        inputs = tuple(self.read_vector(lifted[i] + 0x40)[register] for i in incoming[join_index])
        seed = self.read_vector(lifted[0] + 0x28)[register]
        creates_phi = len(set(inputs) - {seed, 0}) > 1
        source = self.read_vector(join + 0x28)[register]
        join_slot, tail_slot = self.operand_slots(join_nodes[0])[0], self.operand_slots(tail_nodes[0])[0]
        assert self.get(join_slot, "Q") == (source,)
        original_exit = self.read_vector(join + 0x40)[register]
        assert self.get(tail_slot, "Q") == (original_exit,)
        pending, = self.get(result + 0x28, "Q")
        ordinal, = self.get(join + 8, "I")
        assert self.get(pending, "Q") == (1 << ordinal,)
        assert self.get(join + 0x12A, "B") == (1,)
        assert self.read_vector(result + 0xD0) == ()
        assert self.checked_joins == []

        self.sweeps = 0
        self.machine.emu_start(FIRST_SWEEP_END, SETTLED, count=2_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == SETTLED
        assert self.get(pending, "Q") == (0,) and self.checked_joins == [blocks[join_index]]
        phis = self.read_vector(result + 0xD0)
        assert len(phis) == creates_phi and self.get(join + 0x12A, "B") == (not creates_phi,)
        assert self.sweeps == (2 if creates_phi and not writes_in_join else 1)
        assert self.read_vector(join + 0x10) == (*phis, *join_nodes)
        assert self.read_vector(tail + 0x10) == tail_nodes
        selected = source
        if creates_phi:
            selected, = phis
            assert self.get(selected + 0x60, "B") == (1,)
            assert self.get(selected + 8, "Q") == self.get(source + 8, "Q")
            assert self.read_vector(selected + 0x68) == tuple(blocks[i] for i in incoming[join_index])
            assert tuple(self.get(slot, "Q")[0] for slot in self.operand_slots(selected)) == inputs
            assert join_slot not in self.uses(source)
        final_exit = original_exit if writes_in_join else selected
        assert self.read_vector(join + 0x28)[register] == selected
        assert self.read_vector(join + 0x40)[register] == self.read_vector(tail + 0x28)[register] == final_exit
        assert self.get(join_slot, "Q") == (selected,) and join_slot in self.uses(selected)
        assert self.get(tail_slot, "Q") == (final_exit,) and tail_slot in self.uses(final_exit)
        assert (tail_slot in self.uses(original_exit)) == (original_exit == final_exit)
        totals = dict(cases=1, phis=len(phis), recovery_sweeps=self.sweeps,
                      join_relinks=selected != source, downstream_relinks=final_exit != original_exit)
        witness = dict(join_before=self.read_string(source + 0x40), join_after=self.read_string(selected + 0x40),
                       exit_before=self.read_string(original_exit + 0x40), exit_after=self.read_string(final_exit + 0x40),
                       replacement_inputs=[self.read_string(value + 0x40) for value in inputs] if phis else [],
                       recovery_sweeps=self.sweeps)
        return totals, witness


def compare(probe):
    totals, witnesses = Counter(), {}
    sink = (probe.row("MOV64rr", 0x200, "R9", "RAX"),)
    read = (probe.row("MOV64rr", 0x180, "RDX", "RAX"),)
    for first_width, second_width, reverse, overwrite in product((0, 16, 32, 64), (0, 16, 32, 64),
                                                                  (False, True), (False, True)):
        first = probe.definitions(first_width, False, 0x110)
        second = probe.definitions(second_width, False, 0x120)
        join = (*read, probe.row("MOV64rr", 0x190, "RAX", "R11")) if overwrite else read
        edges = ((2, 1) if reverse else (1, 2), (3,), (3,), (4,), ())
        result, witness = probe.check_deferred(edges, ((), first, second, join, sink), 3, 4, overwrite)
        totals.update(result)
        if (first_width, second_width, reverse, overwrite) in ((64, 32, False, False), (64, 32, False, True)):
            witnesses["diamond_with_local_write" if overwrite else "diamond_with_downstream_relink"] = witness
    loop = (probe.row("ADD64rr", 0x180, "RAX", "RAX", "RCX"),)
    for width, writes in product((0, 16, 32, 64), (False, True)):
        entry = probe.definitions(width, False, 0x110)
        result, witness = probe.check_deferred(((1,), (1, 2), ()), (entry, loop if writes else read, sink), 1, 2, writes)
        totals.update(result)
        if width in (0, 64) and writes:
            witnesses["self_edge_with_entry_definition" if width else "self_edge_with_entry_seed"] = witness
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDeferredJoinProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
