"""Replay Intel's ExtTSP input vectors and output block lookup."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.block_order import ExtTSPInputs, ext_tsp_inputs
from ibot.reference.control_flow import UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph
from .audit_intel_branch_layout import BRANCH_OPCODES, ENCODE, ENCODER, INSTRUCTION_INFO, BranchLayoutProbe, code_size
from .audit_intel_function_data import BINARY_CONTEXT, EXPRESSIONS, MC_CONTEXT
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_layout_modes import QUALITY_ONE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import DESCRIPTORS, map_ranges


ORDER, SOLVER = 0x816460, 0x86AAF0
FACTORY, DESTRUCTOR = 0x13ECA0, 0x5730000
NO_THREADS, NO_THREADS_NAME = 0x2204988, 0x1F0A0A8
IS_PSEUDO, PSEUDO_OPCODE = 0x39A110, 0
RANGES = {
    "ext_tsp_wrapper": (ORDER, 0x816C2C),
    "assign_fragment_ids_and_ordinals": (0x2C33A0, 0x2C3415),
    "measure_block": (0x2C5C20, 0x2C5C3A),
    "sum_instruction_sizes": (0x2AA3B0, 0x2AA528),
    "is_pseudo_instruction": (IS_PSEUDO, 0x39A12B),
    "read_instruction_size_annotation": (0x30ED60, 0x30EDF2),
    "grow_ext_tsp_edge_array": (0x280B60, 0x280D16),
    "no_threads_option_initializer": (0x20C230, 0x20C321),
}
DATA = 0x5710000
FUNCTION, RESULT, EXPRESSION, SYMBOL_RECORD, LOCAL_ENCODER, LOCAL_VTABLE = (
    DATA + offset for offset in (0, 0x600, 0x900, 0x940, 0x980, 0x9C0)
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x20C2B8], 1) == NO_THREADS_NAME
    assert image.get_string_at_rva(NO_THREADS_NAME) == b"no-threads"
    assert image.get_string_at_rva(rip_target(instructions[0x20C2C9], 1)) == b"disable multithreading"
    assert rip_target(instructions[0x20C2F0], 0) == rip_target(instructions[0x8164DC], 0) == NO_THREADS
    assert instructions[0x20C2F0].operands[1].imm == 1
    method, = struct.unpack("<Q", read_rva(image, VTABLE + 0x68, 8))
    assert method - image.OPTIONAL_HEADER.ImageBase == IS_PSEUDO
    for site, mnemonic, operands in (
        (0x816501, "call", "0x13eca0"), (0x81659E, "call", "0x2c33a0"),
        (0x8165DE, "call", "0x2c5c20"), (0x8165EF, "cmovb", "rsi, rax"),
        (0x816700, "cmovne", "rsi, rax"), (0x8168C6, "mov", "rax, qword ptr [rsi]"),
        (0x816994, "call", "0x86aaf0"), (0x8169DF, "mov", "rsi, qword ptr [rax + rcx*8]"),
        (0x2AA412, "jne", "0x2aa4e8"), (0x2AA42A, "call", "0x30ed60"),
        (0x2AA444, "mov", "rsi, qword ptr [rbp + 0x3b0]"), (0x2AA4AC, "call", "r10"),
        (0x30EDEC, "mov", "byte ptr [r10 + 4], 1"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, default_no_threads=True,
                synthetic_inputs=["function layout, fragments, successors and profile words",
                                  "decoded instructions and optional size annotations", "solver output permutation",
                                  "worker-local encoder construction and destruction on the optional path",
                                  "runtime allocation and memory copying"])


class ExtTSPInputProbe(BranchLayoutProbe):
    code_ranges = {**BranchLayoutProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x2000)
        self.machine.mem_map(NO_THREADS & -0x1000, 0x1000)
        map_ranges(self.machine, image, ((DESCRIPTORS, DESCRIPTORS + 32), (QUALITY_ONE, QUALITY_ONE + 4)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x68, "Q", IS_PSEUDO)
        self.put(EXPRESSION, "B7x2Q", 2, 0, SYMBOL_RECORD)
        self.put(LOCAL_VTABLE, "3Q", DESTRUCTOR, 0, ENCODE)
        self.put(LOCAL_ENCODER, "3Q", LOCAL_VTABLE, INSTRUCTION_INFO, MC_CONTEXT)
        for entry, callback in ((SOLVER, self.solve), (FACTORY, self.make_local_encoder),
                                (DESTRUCTOR, self.release_local_encoder)):
            if not any(start <= entry <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(entry & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(entry, b"\xc3")
            hook = self.machine.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)
            if entry == SOLVER:
                self.solver_hook = hook
        for entry, callback in ((0x8165E3, self.record_size), (0x2AA4AC, self.record_encoder)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)

    def record_size(self, uc, address, size, data):
        self.sizes.append(uc.reg_read(UC_X86_REG_RAX))

    def record_encoder(self, uc, address, size, data):
        self.encoders.append(uc.reg_read(UC_X86_REG_RCX))

    def make_local_encoder(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BINARY_CONTEXT
        result = uc.reg_read(UC_X86_REG_RDX)
        self.put(result, "3Q", 0, 0, LOCAL_ENCODER)
        uc.reg_write(UC_X86_REG_RAX, result)
        self.local_lifetime.append("construct")

    def release_local_encoder(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (LOCAL_ENCODER, 1)
        self.local_lifetime.append("destroy")

    def capture_solver_inputs(self, uc, address, size, data):
        assert self.observed is None
        result, sizes, counts, jumps = (uc.reg_read(register) for register in
                                      (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        size_data, size_count = self.get(sizes, "2Q")
        count_data, count_count = self.get(counts, "2Q")
        jump_data, jump_count = self.get(jumps, "2Q")
        assert size_count == count_count == len(self.order) and jump_count == self.jump_count
        self.observed = ExtTSPInputs(
            self.get(size_data, f"{size_count}Q"), self.get(count_data, f"{count_count}Q"),
            tuple(self.get(jump_data + i * 24, "3Q") for i in range(jump_count)),
        )
        return result

    def solve(self, uc, address, size, data):
        result = self.capture_solver_inputs(uc, address, size, data)
        output = self.reserve(8 * len(self.order))
        self.put(output, f"{len(self.order)}Q", *self.order)
        self.put(result, "3Q", output, output + 8 * len(self.order), output + 8 * len(self.order))

    def instructions(self, instructions):
        if not instructions:
            return 0, 0, 0, 0
        start = self.reserve(32 * len(instructions))
        expected_size = encoder_calls = 0
        for index, (kind, short, override) in enumerate(instructions):
            if kind is None:
                opcode, operands = PSEUDO_OPCODE, ()
            else:
                opcode = BRANCH_OPCODES[kind][not short]
                operands = ((SYMBOL, EXPRESSION),)
                if kind == 0:
                    operands += ((IMMEDIATE, 4),)
                if override is None:
                    expected_size += code_size(kind, short)
                    encoder_calls += 1
                else:
                    expected_size += override
            if override is not None:
                operands += ((MARKER, 0), (IMMEDIATE, (9 << 56) | 17), (IMMEDIATE, (8 << 56) | override))
            operand_data = self.reserve(16 * len(operands)) if operands else 0
            self.put(start + index * 32, "IIQQII", opcode, 0, 0, operand_data, len(operands), len(operands))
            for slot, (operand_kind, value) in enumerate(operands):
                self.put(operand_data + slot * 16, "B7xQ", operand_kind, value)
        return start, start + 32 * len(instructions), expected_size, encoder_calls

    def measure(self, graph, bodies, counts, fragments, permutation, *, no_threads, profile, quality, prefix,
                instruction_limit=350_000):
        self.cursor, self.allocations = HEAP, {}
        self.sizes, self.encoders, self.local_lifetime = [], [], []
        self.observed, self.order = None, permutation
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        self.put(NO_THREADS, "B", no_threads)
        self.put(FUNCTION + 0xA0, "Q", BINARY_CONTEXT)
        self.put(FUNCTION + 0x1A8, "Qf", profile, quality)
        nodes = graph.blocks if graph is not None else ()
        count, fragment_count = len(nodes), len(fragments)
        blocks = {block.label: self.reserve(0xC0) for block in nodes}
        layout = self.reserve(8 * count) if count else 0
        if count:
            self.put(layout, f"{count}Q", *blocks.values())
        fragment_table = self.reserve(8 * fragment_count) if fragment_count else 0
        first = 0
        for index, (fragment_id, length) in enumerate(fragments):
            fragment = self.reserve(0x18)
            self.put(fragment_table + 8 * index, "Q", fragment)
            self.put(fragment, "Q3I", FUNCTION + 0x400, fragment_id, first, length)
            first += length
        assert first == count
        self.put(FUNCTION + 0x400, "QIIQII", fragment_table, fragment_count, fragment_count, layout, count, count)
        expected_sizes, encoder_calls = [], 0
        self.jump_count = 0
        for block, body, samples in zip(nodes, bodies, counts, strict=True):
            addr = blocks[block.label]
            begin, end, expected_size, calls = self.instructions(body)
            expected_sizes.append(expected_size)
            encoder_calls += calls
            self.put(addr, "2Q", begin, end)
            self.put(addr + 0x68, "Q", FUNCTION)
            self.put(addr + 0x98, "Q", UNKNOWN_COUNT if samples is None else samples)
            self.put(addr + 0xA4, "I", 0xDEADBEEF)
            self.put(addr + 0xBC, "I", 0xDEADBEEF)
            length = len(block.successors)
            if length == 0:
                continue
            targets, profiles = self.reserve(8 * length), self.reserve(16 * length)
            self.put(addr + 0x28, "QI4xQ", targets, length, profiles)
            for index, edge in enumerate(block.successors):
                self.put(targets + index * 8, "Q", blocks[edge.target])
                self.put(profiles + index * 16, "2Q", UNKNOWN_COUNT if edge.samples is None else edge.samples,
                         UNKNOWN_COUNT if edge.misses is None else edge.misses)
            self.jump_count += length
        self.put(RESULT, "QIIQ", RESULT + 16, int(prefix), int(prefix), 0xDEADBEEF)
        before = set(self.allocations)
        self.invoke(ORDER, 0, FUNCTION, RESULT, instruction_limit=instruction_limit)
        result, length, capacity = self.get(RESULT, "QII")
        assert length == count + prefix and capacity >= length
        after = set(self.allocations)
        assert after - before == ({result} if count else set()) and before <= after
        original = tuple(blocks.values())
        expected_order = ((0xDEADBEEF,) if prefix else ()) + tuple(original[index] for index in self.order)
        assert self.get(result, f"{length}Q") == expected_order
        if count <= 2 or profile == UNKNOWN_COUNT or quality != 1.0:
            assert self.observed is None and not self.sizes and not self.encoders and not self.local_lifetime
            assert all(self.get(addr + 0xA4, "I") == (0xDEADBEEF,) for addr in blocks.values())
            return None, 0
        assert self.sizes == expected_sizes
        assert self.encoders == [ENCODER if no_threads else LOCAL_ENCODER] * encoder_calls
        assert self.local_lifetime == ([] if no_threads else ["construct", "destroy"])
        assigned_ids = tuple(fragment_id for fragment_id, length in fragments for _ in range(length))
        for index, addr in enumerate(blocks.values()):
            assert self.get(addr + 0xA4, "I") == (index,)
            assert self.get(addr + 0xBC, "I") == (assigned_ids[index],)
        assert self.observed == ext_tsp_inputs(graph, expected_sizes, counts)
        return self.observed, encoder_calls


def cases():
    rng = random.Random(2204988)
    choices = (None, 0, 1, 11, 1 << 63, UNKNOWN_COUNT)
    instruction_choices = ((None, False, 22), (0, True, None), (0, False, None), (1, True, None),
                           (1, False, None), (1, True, 41), (1, False, 0), (0, True, 0xFFFFFFFF))
    for count in (0, 1, 2, 3, 7, 10, 11, 12, 19, 22):
        labels = tuple(40 + 3 * index for index in range(count))
        for variant in range(2 if count <= 2 else 12):
            graph = Graph(labels[0], tuple(
                Block(label, successors=tuple(Edge(rng.choice(labels), EdgeKind.TAKEN, rng.choice(choices),
                                                   rng.choice(choices)) for _ in range(variant % 6)))
                for label in labels
            )) if labels else None
            bodies = tuple(tuple(rng.choice(instruction_choices) for _ in range((variant + i) % 5))
                           for i in range(count))
            counts = tuple(rng.choice(choices) for _ in labels)
            split = count // 2
            fragments = ((29, split), (700, 0), (4, count - split)) if count else ()
            profile, quality = 0, 1.0
            if variant == 10:
                profile = UNKNOWN_COUNT
            if variant == 11:
                profile, quality = 72, float("nan")
            permutation = list(range(count))
            if count > 2 and profile != UNKNOWN_COUNT and quality == 1.0:
                rng.shuffle(permutation)
            options = dict(no_threads=variant % 2 == 0, profile=profile, quality=quality, prefix=variant % 3 == 0)
            yield graph, bodies, counts, fragments, tuple(permutation), options


def compare(image):
    probe = ExtTSPInputProbe(image)
    totals = dict(graph_inputs=0, fallback_layouts=0, block_sizes=0, edge_rows=0, unknown_edge_rows=0,
                  repeated_edges=0, encoder_calls=0, local_encoder_workers=0, materialized_block_pointers=0)
    for graph, bodies, counts, fragments, order, settings in cases():
        observed, calls = probe.measure(graph, bodies, counts, fragments, order, **settings)
        totals["materialized_block_pointers"] += len(order)
        if observed is None:
            totals["fallback_layouts"] += 1
            continue
        totals["graph_inputs"] += 1
        totals["block_sizes"] += len(observed.sizes)
        totals["edge_rows"] += len(observed.jumps)
        totals["unknown_edge_rows"] += sum(count == UNKNOWN_COUNT for _, _, count in observed.jumps)
        totals["repeated_edges"] += len(observed.jumps) - len({(source, target) for source, target, _ in observed.jumps})
        totals["encoder_calls"] += calls
        totals["local_encoder_workers"] += not settings["no_threads"]
    return totals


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
