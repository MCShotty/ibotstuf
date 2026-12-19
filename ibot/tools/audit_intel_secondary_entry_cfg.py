"""Run the original CFG builder to return with queued x64 secondary entries."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_alternate_profile_edges import FIND_BLOCK
from .audit_intel_ext_tsp_inputs import RANGES as LAYOUT_RANGES
from .audit_intel_external_reference_validation import RANGES as CLEAR_RANGES
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_jump_validation import ENTRY_SP, RETURN
from .audit_intel_icp_live_solver import RANGES as SOLVER_RANGES
from .audit_intel_icp_live_transfer import RANGES as TRANSFER_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profile_branch_cleanup import RANGES as BRANCH_RANGES
from .audit_intel_profile_fall_through import RANGES as FALL_THROUGH_RANGES
from .audit_intel_secondary_entry_blocks import BODIES, PARTITIONED, RESULT, SecondaryBlockProbe
from .audit_intel_secondary_entry_ordinals import ORDINAL, RANGES as ENTRY_RANGES
from .audit_intel_split_exception_bridges import RANGES as GRAPH_RANGES
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, VTABLE, map_ranges


TAKEN, FALL_THROUGH = 0x2A50B5, 0x2A5100
RANGES = {
    "finish_initial_control_flow_graph": (PARTITIONED, 0x2A5707),
    "establish_block_cfi_entry_states": (0x296000, 0x29623C),
    "process_cfi_in_layout_order": (0x296EB0, 0x29734F),
    "check_indirect_branches": (0x2A5880, 0x2A5EC6),
    "clear_temporary_address_set": (0x2AAD30, 0x2AADE9),
    "destroy_cfi_worklist": SOLVER_RANGES["destroy_worklist"],
    "test_cfi_opcode": TRANSFER_RANGES["is_cfi"],
    "find_block_for_source_offset": FIND_BLOCK,
    "secondary_entry_ordinal": ENTRY_RANGES["callee_entry_ordinal"],
    "assign_fragment_ids_and_ordinals": LAYOUT_RANGES["assign_fragment_ids_and_ordinals"],
    **{name: GRAPH_RANGES[name] for name in ("append_cfg_successor", "append_block_to_layout")},
    **{name: CLEAR_RANGES[name] for name in (
        "clear_instruction_tree", "destroy_instruction_subtree", "swap_and_clear_pair_vector",
    )},
    **{name: FALL_THROUGH_RANGES[name] for name in (
        "exclude_indirect_jump", "read_x86_indirect_branch_descriptor", "read_conditional_tail_marker",
    )},
    **{name: BRANCH_RANGES[name] for name in ("is_conditional_branch", "test_conditional_branch_descriptor")},
}
METHODS = ((VTABLE, 0x20, 0x39A080), (ANALYSIS_VTABLE, 0x20, 0x2DB630), (VTABLE, 0x40, 0x39A0E0),
           (ANALYSIS_VTABLE, 0x30, 0x2DB690), (VTABLE, 0x8F8, 0x39A340))
CASES = (
    ("straight", BODIES[1], (4, 7), ()),
    ("conditional", bytes.fromhex("75 04 48 89 c8 c3 48 89 d0 c3"), (2, 6, 9), (2, 6)),
    ("jump_over_entry", bytes.fromhex("eb 03 48 89 c8 48 89 d0 c3"), (2, 5, 8), (2, 5)),
    ("back_edge", bytes.fromhex("48 89 c8 75 fb 48 89 d0 c3"), (3, 5, 8), (5,)),
    ("taken_equals_fall_through", bytes.fromhex("75 00 48 89 d0 c3"), (2, 5), (2,)),
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (TAKEN, "0x2c4710"), (FALL_THROUGH, "0x2c4710"), (0x2A52EE, "qword ptr [rax + 0x20]"),
        (0x2A54AD, "0x2c2ea0"), (0x2A54C2, "dword ptr [rcx + 0x84], eax"),
        (0x2A54E0, "dword ptr [rdi + 0x84], eax"), (0x2A54FD, "0x2aac40"),
        (0x2A55E3, "byte ptr [rsi + 0x2b], 2"), (0x2A55E7, "0x2a5880"), (0x2A56C6, "qword ptr [r13], rbx"),
    ):
        assert code[site].op_str == operands, hex(site)
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return ranges


def expected_edges(disassembly, body, start, partition):
    instructions = {row.address - start: row for row in disassembly.disasm(body, start)}
    assert sum(row.size for row in instructions.values()) == len(body)
    taken, falling = [], []
    for i, block in enumerate(partition):
        head, members = block["start"], block["offsets"]
        stop = partition[i + 1]["start"] if i + 1 < len(partition) else len(body)
        assert members == tuple(offset for offset in instructions if head <= offset < stop)
        tail = instructions[members[-1]]
        if tail.group(capstone.CS_GRP_JUMP):
            assert tail.operands[0].type == capstone.x86.X86_OP_IMM
            taken.append((head, tail.operands[0].imm - start))
        if i + 1 < len(partition) and tail.mnemonic not in ("jmp", "int3") and not tail.group(capstone.CS_GRP_RET):
            falling.append((head, stop))
    return taken, falling


class EntryCFGProbe(SecondaryBlockProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        for site in (TAKEN, FALL_THROUGH):
            self.machine.hook_add(UC_HOOK_CODE, self.note_edge, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.inspect_partition, begin=PARTITIONED, end=PARTITIONED)

    def inspect_partition(self, vm, _site, _size, _data):
        if self.pause_at_partition:
            vm.emu_stop()

    def note_edge(self, vm, site, _size, _data):
        source, target = (vm.reg_read(reg) for reg in (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX))
        self.events[site].append((self.get(source + 0x80, "I")[0], self.get(target + 0x80, "I")[0]))

    def seed_finalizer(self, owner, labels, rows):
        by_symbol = {label: offset for offset, label in labels.items()}
        edges = []
        for key, (opcode, _, _, operands) in rows.items():
            if opcode.startswith("J"):
                kind, expression = operands[0]
                assert kind == SYMBOL
                edges.append((key, by_symbol[self.get(expression + 0x10, "Q")[0]]))
        storage = self.reserve(8 * len(edges)) if edges else owner + 0x2D0
        for i, edge in enumerate(edges):
            self.put(storage + 8 * i, "2I", *edge)
        self.put(owner + 0x2C0, "Q2I", storage, len(edges), len(edges))
        for offset in (0xC0, 0xD0):
            tree = self.reserve(0x28)
            put_address_tree(self, tree, ())
            self.put(owner + offset, "2Q", tree, 0)
        fragment, fragments, layout = (self.reserve(size) for size in (0x18, 8, 8 * len(labels)))
        self.put(fragments, "Q", fragment)
        self.put(fragment, "Q3I", owner + 0x400, 0, 0, 0)
        self.put(owner + 0x400, "Q2IQ2I", fragments, 1, 1, layout, 0, len(labels))
        names = self.reserve(8)
        self.put(names, "Q", labels[0])
        self.put(owner + 0x30, "QI", names, 1)
        self.put(RESULT, "Q", 0xA5A5A5A5)
        self.events = {TAKEN: [], FALL_THROUGH: []}
        self.pause_at_partition = True

    def vector(self, address):
        base, length, capacity = self.get(address, "Q2I")
        assert length <= capacity
        return self.get(base, f"{length}Q") if length else ()

    def finish(self, owner, body, requested, rows, partition, expected):
        instruction_tree, count = self.get(owner + 0x2F0, "2Q")
        cfi_tree, = self.get(owner + 0x388, "Q")
        assert count == len(rows)
        original_storage = {instruction_tree, cfi_tree}
        for i in range(1, len(rows) + 1):
            node = instruction_tree + 0x50 * i
            original_storage.update((node, self.get(node + 0x38, "Q")[0]))
        assert original_storage <= self.allocations.keys()
        self.pause_at_partition = False
        self.machine.emu_start(PARTITIONED, RETURN, count=max(120_000, 2_000 * len(rows)))
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and self.machine.reg_read(x86.UC_X86_REG_RAX) == RESULT
        assert self.machine.reg_read(x86.UC_X86_REG_RSP) == ENTRY_SP + 8 and self.get(RESULT, "Q") == (0,)
        assert self.get(owner + 0x2B, "B") == (2,) and self.get(owner + 0xF8, "B") == (1,)
        assert self.get(owner + 0x2F8, "Q") == self.get(owner + 0x390, "Q") == (0,)
        assert not original_storage.intersection(self.allocations)
        taken, falling = expected
        assert (self.events[TAKEN], self.events[FALL_THROUGH]) == (taken, falling)
        blocks = self.vector(owner + 0x3E0)
        assert self.vector(owner + 0x410) == blocks
        fragment, = self.vector(owner + 0x400)
        assert self.get(fragment + 8, "3I") == (0, 0, len(blocks))
        primary_block = blocks[0]
        assert self.invoke(ORDINAL, owner, self.get(primary_block + 0x70, "Q")[0]) == 0
        ordinals = {offset: self.invoke(ORDINAL, owner, self.labels[owner, offset][1]) for offset in sorted(set(requested))}
        assert list(ordinals.values()) == list(range(1, len(ordinals) + 1))
        starts = {block: record["start"] for block, record in zip(blocks, partition, strict=True)}
        graph = []
        for i, (block, record) in enumerate(zip(blocks, partition, strict=True)):
            head = starts[block]
            stop = starts[blocks[i + 1]] if i + 1 < len(blocks) else len(body)
            assert self.get(block + 0x80, "2I") == (head, stop)
            assert self.get(block + 0xA0, "2I") == (i, i) and self.get(block + 0xBC, "I") == (0,)
            assert all(self.invoke(FIND_BLOCK[0], owner, offset) == block for offset in range(head, stop))
            first, last = self.get(block, "2Q")
            assert tuple(self.instruction(at) for at in range(first, last, 32)) == tuple(rows[key] for key in record["offsets"])
            incoming = [starts[p] for p in self.vector(block + 0x18)]
            outgoing = [starts[p] for p in self.vector(block + 0x28)]
            assert incoming == [src for src, dst in (*taken, *falling) if dst == head]
            assert outgoing == [dst for src, dst in (*taken, *falling) if src == head]
            profile, n = self.get(block + 0x38, "QI")
            assert n == len(outgoing) and all(self.get(profile + j * 16, "2Q") == (0, 0) for j in range(n))
            graph.append(dict(start=head, end=stop, predecessors=incoming, successors=outgoing))
        assert self.invoke(FIND_BLOCK[0], owner, len(body)) == 0
        return graph, ordinals

    def build_graph(self, decoder, registers, disassembly, case, start, requested):
        _, body, offsets, existing = case
        owner, labels = self.entries(start, body, offsets, existing, requested)
        rows = self.prepare_rows(decoder, registers, owner, start, body, branch_labels=labels)
        self.seed_finalizer(owner, labels, rows)
        partition = self.partition(owner, labels, rows, True)
        expected = expected_edges(disassembly, body, start, partition)
        graph, ordinals = self.finish(owner, body, requested, rows, partition, expected)
        return owner, partition, graph, ordinals


def compare(image):
    probe, decoder = EntryCFGProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for case in CASES:
        name, body, offsets, _ = case
        first, last = offsets[0], offsets[-1]
        for start, requested in product((NORMAL, FRAGMENT), ((), (first,), (last,), (first, last), (last, first, last))):
            _, partition, graph, ordinals = probe.build_graph(decoder, registers, disassembly, case, start, requested)
            totals.update(completed_cfgs=1, blocks=len(graph), decoded_instructions=sum(len(row["offsets"]) for row in partition),
                          taken_edges=len(probe.events[TAKEN]), fall_through_edges=len(probe.events[FALL_THROUGH]), secondary_entries=len(ordinals),
                          secondary_entries_without_local_predecessors=sum(row["start"] in ordinals and not row["predecessors"] for row in graph),
                          parallel_edge_pairs=sum(len(row["successors"]) - len(set(row["successors"])) for row in graph))
            record = dict(case=name, source=body.hex(), requested=requested, graph=graph, secondary_ordinals=ordinals)
            digest.update(repr((start, record)).encode("ascii"))
            if start == NORMAL and len(requested) == 2:
                witnesses.append(record)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["secondary-entry-blocks.json", "secondary-entry-ordinals.json", "alternate-profile-edges.json"],
                  fixtures=["native x64 decode adapted to MC instructions and taken-branch records",
                            "supplied branch-target labels, single fragment, empty CFI and exception metadata",
                            "original queue and CFG builder through success return, independent disassembly of source edges"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
