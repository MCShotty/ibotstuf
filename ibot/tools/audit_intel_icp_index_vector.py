"""Replay the complete Intel jump-table index builder with synthetic inputs."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.promotion import plan_index_promotion
from .audit_intel_icp_builders import EXPRESSION_HELPER, VTABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import MASK64, RSP, SHORTEN, SUBTARGET, BUILDER, ShorteningProbe, map_ranges


INDEX_BUILDER = 0x3B18A0
INDEX_SLOT = 0x9B0
ANNOTATION_LOOKUP = 0x3B2DE0
TEMP_LABEL = 0x287A40
ORIGINAL_RANGES = {
    "index_builder": (INDEX_BUILDER, 0x3B1EE2),
    "symbol_reference": (EXPRESSION_HELPER, 0x2B9038),
    "temp_label_entry": (TEMP_LABEL, 0x287AA7),
}
VECTOR_CODE = {
    "append_block_and_move_vectors": (0x3B3090, 0x3B3700),
    "allocate_vector_storage": (0x273FC0, 0x27402C),
    "grow_operand_storage": (0x2813C0, 0x281820),
    "append_empty_instruction": (0x2C5FC0, 0x2C6150),
    "copy_and_destroy_operand_storage": (0x28F1E0, 0x28F680),
    "append_copied_instruction": (0x2AF3F0, 0x2AF580),
    "move_block_storage": (0x39A460, 0x39A600),
    "move_instruction_storage": (0x1385B0, 0x138940),
    "move_instruction_range": (0x11CE90, 0x11D100),
    "release_instruction_range": (0x11B4A0, 0x11B640),
}
SHIMS = {
    "annotation_lookup": (ANNOTATION_LOOKUP,),
    "create_temp_label": (TEMP_LABEL,),
    "allocate": (0x3BA2AC, 0x170A900),
    "release": (0x3BA304, 0x1708BA0),
    "resize": (0x170B620,),
    "copy_bytes": (0x172C760, 0x203AD0),
}

HEAP = 0x1100000
HEAP_SIZE = 0x10000
INPUT = 0x1200000
RESULT, TARGETS, FETCH, ANNOTATION = (INPUT + offset for offset in (0, 0x20, 0x40, 0x60))
SOURCE, FETCH_LOAD, SOURCE_COPY, FETCH_CCMP = (INPUT + offset for offset in (0x80, 0xA0, 0xC0, 0xE0))
OPERANDS, TARGET_ENTRIES, FETCH_ENTRIES, DESTINATIONS = (INPUT + offset for offset in (0x200, 0x800, 0xA00, 0xA80))
LABELS, CONTEXT, ASM_INFO, EXPRESSIONS = (INPUT + offset for offset in (0x1000, 0x1600, 0x1800, 0x2000))
REGISTER, IMMEDIATE, SYMBOL, MARKER = 1, 2, 5, 6
LOCATION = 0x5555


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, ORIGINAL_RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x3B18D7], 1)) == b"JTIndexReg"
    for site, operands in (
        (0x3B18EE, "0x3b2de0"),
        (0x3B1B5B, "qword ptr [rax + 0x6e8]"),
        (0x3B1B64, "0x287a40"),
        (0x3B1C0C, "0x2b8f50"),
        (0x3B1CD2, "0x3b3090"),
        (0x3B1DE4, "0x28f5e0"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", operands)
    assert instructions[0x3B1D63].op_str == "r8, r13"
    assert instructions[0x3B1D66].op_str == "0x3b1e41"
    assert instructions[0x3B1E9D].op_str == "rax, qword ptr [rsp + 0x38]"
    slot = struct.unpack("<Q", read_rva(image, VTABLE + INDEX_SLOT, 8))[0]
    assert slot == image.OPTIONAL_HEADER.ImageBase + INDEX_BUILDER
    libraries = {
        name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest())
        for name, (start, end) in VECTOR_CODE.items()
    }
    return dict(ranges=ranges, vector_code=libraries, synthetic_boundaries=SHIMS)


class IndexVectorProbe(ShorteningProbe):
    heap_base = HEAP
    heap_size = HEAP_SIZE
    max_allocation_size = 0x1000

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(self.heap_base, self.heap_size, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(INPUT, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_del(self.expression_hook)
        for start, end in ((INDEX_BUILDER, 0x3B1EE2), (EXPRESSION_HELPER, 0x2B9000)):
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, (*VECTOR_CODE.values(), (0x2B9000, 0x2B9038)), UC_PROT_READ | UC_PROT_EXEC)
        pages = set()
        self.service_hooks = {}
        for name, addresses in SHIMS.items():
            handler = getattr(self, name)
            for address in addresses:
                page = address & -0x1000
                if page not in pages:
                    self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
                    pages.add(page)
                self.machine.mem_write(address, b"\xc3")
                self.service_hooks[address] = self.machine.hook_add(UC_HOOK_CODE, handler, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.observe_shortening, begin=SHORTEN, end=SHORTEN)
        self.put(VTABLE + INDEX_SLOT, "Q", INDEX_BUILDER)

    def annotation_lookup(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        assert uc.reg_read(UC_X86_REG_RDX) == SOURCE
        assert length == 10 and self.image.get_string_at_rva(name) == b"JTIndexReg"
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION)

    def create_temp_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT
        symbol = LABELS + 0x40 * len(self.labels)
        assert symbol < CONTEXT
        self.labels.append(symbol)
        uc.reg_write(UC_X86_REG_RAX, symbol)

    def reserve(self, size):
        address = self.heap_cursor
        assert 0 < size < self.max_allocation_size and self.heap_base <= address
        assert address + size < self.heap_base + self.heap_size
        self.heap_cursor = (address + size + 15) & -16
        self.allocations[address] = size
        self.machine.mem_write(address, bytes(size))
        return address

    def allocate(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.reserve(uc.reg_read(UC_X86_REG_RCX)))

    def release(self, uc, address, size, data):
        allocation = uc.reg_read(UC_X86_REG_RCX)
        if allocation:
            self.allocations.pop(allocation)

    def resize(self, uc, address, size, data):
        allocation = uc.reg_read(UC_X86_REG_RCX)
        requested = uc.reg_read(UC_X86_REG_RDX)
        destination = self.reserve(requested)
        if allocation:
            payload = uc.mem_read(allocation, min(self.allocations.pop(allocation), requested))
            uc.mem_write(destination, bytes(payload))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def copy_bytes(self, uc, address, size, data):
        destination = uc.reg_read(UC_X86_REG_RCX)
        source = uc.reg_read(UC_X86_REG_RDX)
        length = uc.reg_read(UC_X86_REG_R8)
        assert length < self.max_allocation_size
        if length:
            uc.mem_write(destination, bytes(uc.mem_read(source, length)))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def observe_shortening(self, uc, address, size, data):
        opcode, = self.get(uc.reg_read(UC_X86_REG_RDX), "I")
        self.shortening_inputs.append(opcode)

    def put_instruction(self, address, operand_data, opcode, flags, location, operands):
        self.put(address, "IIQQII", opcode, flags, location, operand_data, len(operands), len(operands))
        for index, (kind, value) in enumerate(operands):
            self.put(operand_data + index * 16, "B7xQ", kind, value & MASK64)

    def instruction(self, address):
        opcode, flags, location, data, length, capacity = self.get(address, "IIQQII")
        assert length <= capacity <= 16
        operands = tuple(self.get(data + i * 16, "B7xq") for i in range(length))
        return self.opcode_name(opcode), flags, location, operands

    def prepare_inputs(self, register, targets, fetch):
        self.heap_cursor = HEAP
        self.allocations = {}
        self.labels = []
        self.shortening_inputs = []
        self.put(ANNOTATION, "H", register)
        self.prepare_target_vectors(targets, fetch)
        self.put(CONTEXT + 0xB8, "Q", ASM_INFO)
        self.put(CONTEXT + 0xD0, "Q", SUBTARGET)
        self.put(CONTEXT + 0xE8, "QQ", EXPRESSIONS, EXPRESSIONS + 0x800)
        self.put(CONTEXT + 0x138, "Q", 0)

    def prepare_target_vectors(self, targets, fetch):
        self.put(RESULT, "QQQ", 1, 2, 3)
        self.put(TARGETS, "QQQ", TARGET_ENTRIES, TARGET_ENTRIES + 16 * len(targets), TARGET_ENTRIES + 16 * len(targets))
        self.put(FETCH, "QQQ", FETCH_ENTRIES, FETCH_ENTRIES + 8 * len(fetch), FETCH_ENTRIES + 8 * len(fetch))
        for i, (symbol, index) in enumerate(targets):
            self.put(TARGET_ENTRIES + i * 16, "QQ", symbol, index & MASK64)
        for i, address in enumerate(fetch):
            self.put(FETCH_ENTRIES + i * 8, "Q", address)

    def run_builder(self, register, targets, fetch):
        self.prepare_inputs(register, targets, fetch)
        return self.run_prepared_builder(fetch)

    def run_prepared_builder(self, fetch):
        retained = self.allocations.copy()
        self.put(RSP + 0x28, "QQ", FETCH, CONTEXT)
        original = {address: self.instruction(address) for address in (SOURCE, *fetch)}
        start, = self.get(VTABLE + INDEX_SLOT, "Q")
        assert self.call(start, (
            (UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, RESULT), (UC_X86_REG_R8, SOURCE), (UC_X86_REG_R9, TARGETS),
        ), count=30000) == RESULT
        assert {address: self.instruction(address) for address in original} == original
        return self.result_blocks(retained)

    def result_blocks(self, retained=None):
        if retained is None:
            retained = {}
        first, end, capacity = self.get(RESULT, "QQQ")
        assert first <= end <= capacity and (end - first) % 32 == 0
        if not first:
            assert end == capacity == 0 and self.allocations == retained
            return ()
        owned = {first}
        blocks = []
        for address in range(first, end, 32):
            label, begin, stop, limit = self.get(address, "QQQQ")
            assert begin <= stop <= limit and (stop - begin) % 32 == 0
            if begin:
                owned.add(begin)
            else:
                assert stop == limit == 0
            for instruction in range(begin, stop, 32):
                operand_data, = self.get(instruction + 0x10, "Q")
                if operand_data != instruction + 0x20:
                    owned.add(operand_data)
            blocks.append((label, tuple(self.instruction(instruction) for instruction in range(begin, stop, 32))))
        assert not owned.intersection(retained)
        assert owned.union(retained) == self.allocations.keys()
        assert all(self.allocations[address] == size for address, size in retained.items())
        return tuple(blocks)


def compare(probe):
    jump = ((REGISTER, 0x79), (MARKER, 0), (IMMEDIATE, 0x1234))
    probe.put_instruction(SOURCE, OPERANDS, 0x7A7, 3, LOCATION, jump)
    probe.put_instruction(SOURCE_COPY, OPERANDS + 0x200, 0x7A7, 3, LOCATION, jump)
    probe.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x9EE, 1, LOCATION + 1,
                          ((REGISTER, 0x7A), (IMMEDIATE, 0x12340000)))
    probe.put_instruction(FETCH_CCMP, OPERANDS + 0x300, 0x46E, 0, LOCATION + 2,
                          ((REGISTER, 0x79), (IMMEDIATE, 128), (IMMEDIATE, 0), (IMMEDIATE, 4)))
    fetch_patterns = ((), (SOURCE, SOURCE), (FETCH_LOAD, SOURCE, SOURCE_COPY),
                      (FETCH_CCMP, FETCH_LOAD, SOURCE, SOURCE_COPY, FETCH_LOAD, SOURCE))
    boundaries = (-(1 << 31), -129, -128, -1, 127, 128, (1 << 31) - 1)
    cases = ((), (-129,), (-128, 127, 128), (-1, 0, 1, 1, 127), boundaries)
    counts = dict(accepted=0, out_of_range=0, missing_register=0)
    sample = None
    for register, values, fetch in product((0x79, 0x7A), cases, fetch_patterns):
        targets = tuple((DESTINATIONS + 0x40 * ((i // 2) % 3), index) for i, index in enumerate(values))
        plan = plan_index_promotion(register, targets, fetch, SOURCE)
        assert plan is not None
        blocks = probe.run_builder(register, targets, fetch)
        assert len(blocks) == len(plan.guards) + 1
        assert tuple(label for label, _ in blocks) == (0, *probe.labels)
        assert probe.shortening_inputs == [0x4FC] * len(plan.guards)
        for guard, (_, instructions) in zip(plan.guards, blocks):
            compare_inst, branch = instructions
            assert compare_inst == (guard.compare_opcode, 0, LOCATION, ((REGISTER, register), (IMMEDIATE, guard.index)))
            opcode, flags, location, operands = branch
            assert (opcode, flags, location) == ("JCC_1", 0, LOCATION)
            assert operands[0][0] == SYMBOL and operands[1] == (IMMEDIATE, 4)
            assert probe.get(operands[0][1], "B7xQQ") == (2, 0, guard.destination)
        fallback = tuple(probe.instruction(address) for address in plan.fallback_instructions)
        assert blocks[-1][1] == fallback
        counts["accepted"] += 1
        if register == 0x79 and values == boundaries and fetch == fetch_patterns[-1]:
            sample = dict(case_values=values, compare_opcodes=[guard.compare_opcode for guard in plan.guards],
                          fallback_opcodes=[instruction[0] for instruction in fallback])
    assert sample is not None

    for register, position, value in product((0x79, 0x7A), range(3), (-(1 << 31) - 1, 1 << 31, 1 << 32)):
        targets = [(DESTINATIONS, -128), (DESTINATIONS + 0x40, 128), (DESTINATIONS, 0)]
        targets[position] = (targets[position][0], value)
        assert plan_index_promotion(register, targets, fetch_patterns[-1], SOURCE) is None
        assert probe.run_builder(register, targets, fetch_patterns[-1]) == ()
        assert len(probe.labels) == len(probe.shortening_inputs) == position
        counts["out_of_range"] += 1

    for targets in ((), ((DESTINATIONS, 9),)):
        assert plan_index_promotion(0, targets, fetch_patterns[-1], SOURCE) is None
        assert probe.run_builder(0, targets, fetch_patterns[-1]) == ()
        assert not probe.labels and not probe.shortening_inputs
        counts["missing_register"] += 1
    return dict(cases=counts, seven_guard_example=sample)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(IndexVectorProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
