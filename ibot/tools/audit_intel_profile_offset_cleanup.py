"""Verify Intel's profile finalizer ordering and original-offset retention."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from .audit_intel_application_presets import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, VECTOR_CODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_nop_flow import CFI, MOV, NOP, NopFlowProbe
from .audit_intel_x86_shortening import map_ranges


ENTRY, ALLOCATE, RELEASE = 0x2A5720, 0x170A900, 0x1708BA0
ENABLE_BAT, KEEP_OFFSET, INSTRUMENT = 0x2218588, 0x22170D0, 0x2218748
PHASES = (0x2A6630, 0x578180, 0x296240)
NATIVE_RANGES = {
    "finalize_profile_and_retain_block_tail_offsets": (ENTRY, 0x2A587B),
    "swap_and_clear_temporary_pairs": (0x2964F0, 0x296663),
    "find_last_non_pseudo_instruction": (0x2C4550, 0x2C45D7),
    "remove_original_offset_annotation": (0x30EC50, 0x30ECD2),
    "remove_matching_annotation_operand": (0x310FA0, 0x311036),
    "grow_temporary_vector": VECTOR_CODE["grow_operand_storage"],
}
RANGES = {
    **NATIVE_RANGES,
    "initialize_enable_bat": (0x21D100, 0x21D1CF),
    "initialize_keep_offset": (0x21D210, 0x21D2DF),
    "initialize_instrument": (0x21DD60, 0x21DDF9),
}
OPTIONS = (
    ("enable-bat", ENABLE_BAT, 0x21D188, 0x21D1C8),
    ("keep-offset", KEEP_OFFSET, 0x21D298, 0x21D2D8),
    ("instrument", INSTRUMENT, 0x21DDE8, 0x21DD78),
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    options = {}
    for name, addr, name_rva, store in OPTIONS:
        assert image.get_string_at_rva(rip_target(code[name_rva], 1)) == name.encode("ascii")
        assert rip_target(code[store], 0) == addr and code[store].operands[1].imm == 0
        options[name] = dict(value_rva=addr, default=False, name_load=name_rva, default_store=store)
    for site, operands in (
        (0x2A573B, hex(PHASES[0])), (0x2A5743, hex(PHASES[1])), (0x2A574B, hex(PHASES[2])),
        (0x2A576F, hex(0x2964F0)), (0x2A5818, hex(0x2C4550)), (0x2A582F, "rbx, rax"),
        (0x2A5845, hex(0x30EC50)), (0x30ECAA, hex(0x30ECBA)), (0x30ECC6, hex(0x310FA0)),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, options


class OffsetCleanupProbe(NopFlowProbe):
    def __init__(self, image):
        super().__init__(image)
        services = (*PHASES, ALLOCATE, RELEASE)
        map_ranges(self.machine, image, (*NATIVE_RANGES.values(), *((addr, addr + 1) for addr in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(KEEP_OFFSET & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address in services:
            self.machine.mem_write(address, b"\xc3")
            callback = self.allocate if address == ALLOCATE else self.release_temp if address == RELEASE else self.note_phase
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def release_temp(self, vm, address, size, data):
        pointer = vm.reg_read(UC_X86_REG_RCX)
        self.freed.append(self.allocations.pop(pointer))

    def note_phase(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.function
        self.phases.append(address)

    def prepare_instructions(self, function, layout, tags):
        if not layout:
            return []
        vector = self.reserve(8 * len(layout))
        self.put(function + 0x3E0, "QI", vector, len(layout))
        prepared = []
        for block_index, opcodes in enumerate(layout):
            block = self.reserve(0xC0)
            self.put(vector + 8 * block_index, "Q", block)
            self.put(block + 0x68, "Q", function)
            code = self.reserve(32 * len(opcodes)) if opcodes else 0
            self.put(block, "2Q", code, code + 32 * len(opcodes))
            tail = next((i for i in reversed(range(len(opcodes))) if opcodes[i] != CFI), None)
            for i, opcode in enumerate(opcodes):
                operands = [(REGISTER, 0x33), (REGISTER, 0x36)] if opcode == MOV else []
                operands += [(MARKER, 0), (IMMEDIATE, (0x74 << 56) | 0x53)]
                marked = tags == "all" or tags == "alternating" and i % 2 == 0
                if marked:
                    operands += [(IMMEDIATE, (6 << 56) | (block_index << 8) | (i + 1))]
                operands += [(IMMEDIATE, (0x55 << 56) | 0x41)]
                storage = self.reserve(16 * len(operands))
                self.put(code + 32 * i, "IIQQII", opcode, 0, 0, storage, len(operands), len(operands))
                for j, operand in enumerate(operands):
                    self.put(storage + 16 * j, "B7xQ", *operand)
                prepared.append((code + 32 * i, operands, marked, i == tail))
        return prepared

    def cleanup(self, layout, tags, simple, gates, pairs):
        self.heap, self.allocations = HEAP, {}
        function, context = self.reserve(0x3F0), self.reserve(0x3F0)
        self.function, self.phases, self.freed = function, [], []
        self.seed_builder(context, False)
        self.put(function + 0xA0, "Q", context)
        self.put(function + 0xF8, "B", int(simple))
        for address, value in zip((ENABLE_BAT, KEEP_OFFSET, INSTRUMENT, function + 0x105, function + 0x106), gates, strict=True):
            self.put(address, "B", value)
        size, inline = pairs
        storage = function + 0x2E0 if inline else self.reserve(8 * size)
        self.put(function + 0x2D0, "QII", storage, size, 2 if inline else size)
        for index in range(size):
            self.put(storage + 8 * index, "2I", 11 + index, 29 + index)
        prepared = self.prepare_instructions(function, layout, tags)
        before = self.allocations.copy()
        self.call(ENTRY, function)
        assert self.get(function + 0x2D0, "QII") == (storage, 0, 2 if inline else size)
        assert self.allocations == before and self.freed == ([8 * size] if size else [])
        removed, kept = 0, 0
        for addr, initial, marked, tail in prepared:
            retained = marked and (any(gates) or tail)
            kept += int(retained)
            removed += int(marked and not retained)
            expected = [row for row in initial if retained or row[1] >> 56 != 6]
            begin, count = self.get(addr + 0x10, "QI")
            assert [self.get(begin + 16 * index, "B7xQ") for index in range(count)] == expected
        assert self.phases == (list(PHASES) if simple and layout else [])
        return len(prepared), removed, kept


def compare(image):
    probe = OffsetCleanupProbe(image)
    layouts = ((), ((),), ((CFI, CFI),), ((CFI, MOV, CFI), (MOV, MOV, NOP, CFI), (MOV,), (), (CFI,)))
    controls = ((0,) * 5, *(tuple(0x80 if edge == index else 0 for edge in range(5)) for index in range(5)), (1,) * 5)
    totals = dict(cases=0, instructions=0, removed_offsets=0, retained_offsets=0, phase_calls=0, temporary_releases=0)
    witnesses = []
    for layout, tags, simple, gates, pairs in product(layouts, ("none", "all", "alternating"), (False, True), controls,
                                                      ((0, True), (1, True), (2, True), (5, False))):
        checked, removed, kept = probe.cleanup(layout, tags, simple, gates, pairs)
        totals["cases"] += 1
        totals["instructions"] += checked
        totals["removed_offsets"] += removed
        totals["retained_offsets"] += kept
        totals["phase_calls"] += len(probe.phases)
        totals["temporary_releases"] += len(probe.freed)
        if layout == layouts[-1] and simple and tags == "all" and pairs == (2, True):
            witnesses.append(dict(preservation_controls=gates, phases=probe.phases, removed=removed, retained=kept))
    return dict(**totals, witnesses=witnesses)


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
    ranges, options = observe(args.dll, image)
    result = dict(dll_sha256=digest, ranges=ranges, options=options, comparison=compare(image),
                  fixtures=["decoded blocks and annotation operands", "phase call observations", "temporary allocation services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
