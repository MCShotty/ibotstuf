"""Run the original forward driver from initialization through discovery or empty return."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_candidates import programs
from .audit_intel_vectorizer_driver_context import NativeVectorizerDriverContext, VISIT
from .audit_intel_vectorizer_driver_prefix import AFTER_LOOPS, DONE, VectorizerDriverProbe
from .audit_intel_vectorizer_entry_values import STRLEN, VectorizerEntryValueProbe
from .audit_intel_vectorizer_lowering_recurrences import CALLOC, VectorizerLoweringRecurrenceProbe
from .audit_intel_x86_shortening import MASK64, RETURN, VTABLE, map_ranges


EXIT_RANGE = (DONE, 0x347ED1)
CODE = (
    0x9D000, 0x275000, 0x283000, 0x284000, 0x352000, 0x36B000, 0x466000, 0x500000, 0x501000,
    0x51C000, 0x5A3000, 0x6F9000, 0x6FC000, 0x7D5000, 0xAD6000, 0xAD9000, 0xADA000, 0xB1E000,
)
DATA, ZERO_PAGE = (0x1E5B000,), 0x2213000
TARGET_BUILDER = (VTABLE + 0x2F8, 0x3A7140)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {"destroy_driver_values_and_return": EXIT_RANGE})
    for site, target in ((0x347E6D, 0x342C0), (0x347E7A, 0x82F0F0), (0x347E90, 0x6FACA0), (0x347E9A, 0x5A0DF0)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    slot, builder = TARGET_BUILDER
    assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + builder,)
    section = image.get_section_by_rva(ZERO_PAGE)
    offset = ZERO_PAGE - section.VirtualAddress
    assert section.SizeOfRawData <= offset and offset + 0x1000 <= section.Misc_VirtualSize
    return dict(ranges=ranges, target_builder=TARGET_BUILDER,
                additional_pages={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in (*CODE, *DATA)},
                fixtures=["same opcode histograms, callees, and function trees as the staged driver discovery audit",
                          "function visits use the actual driver frame and compiler objects",
                          "selected inputs stop after loop discovery and empty selections run through the native return"])


class VectorizerDriverDiscoveryProbe(NativeVectorizerDriverContext, VectorizerDriverProbe):
    heap_base = 0x7100000
    heap_size = 0x200000
    allocate_array = VectorizerLoweringRecurrenceProbe.allocate_array
    strlen = VectorizerEntryValueProbe.strlen

    def __init__(self, image):
        super().__init__(image)
        self.install_driver_context(image, extra_code=CODE, extra_data=DATA)
        slot, builder = TARGET_BUILDER
        map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
        self.put(slot, "Q", builder)
        self.machine.mem_map(ZERO_PAGE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, handler in ((CALLOC, self.allocate_array), (STRLEN, self.strlen)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def stop_driver(self, uc, address, size, data):
        if address == DONE:
            self.completed_at = RETURN
            return
        super().stop_driver(uc, address, size, data)

    def enter_driver_frame(self, stack, frame):
        output = self.reserve(8)
        self.put(output, "Q", MASK64)
        self.machine.mem_write(stack, bytes(0x550))
        self.put(self.stack_pointer, "Q", RETURN)
        before = set(self.allocations)
        module, compiler, main = self.setup_native_module(self.context, self.stack_pointer, state=self.state, output=output)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(VISIT, RETURN, count=2_000_000)
        self.outstanding = None
        if self.completed_at == RETURN:
            assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) == output
            assert self.machine.reg_read(UC_X86_REG_RSP) == self.stack_pointer + 8 and self.get(output, "Q") == (0,)
            assert module not in self.allocations and compiler not in self.allocations
            self.outstanding = sorted(self.allocations[address] for address in self.allocations.keys() - before)
            assert self.outstanding == [0x15, 0x20, 0x38, 0xA8]
            container, = (address for address, size in self.allocations.items() if address <= main < address + size)
            assert self.allocations[container] == 0xA8
        else:
            assert self.completed_at == AFTER_LOOPS and self.get(output, "Q") == (MASK64,)


def compare(probe):
    staged = VectorizerDriverProbe(probe.image)
    named = {"exact", "split_groups", "missing_group", "two_callees"}
    inputs = tuple((name, bodies) for name, bodies in programs() if name in named)
    schedules = ((), ((400, "empty"),), ((500, "primary"),),
                 ((700, "empty"), (500, "primary"), (400, "skip"), (100, "empty")))
    totals, witnesses = Counter(), []
    for (name, bodies), schedule, order, capacity in product(inputs, schedules, ((0, 1), (1, 0)), (0, 16)):
        args = bodies, ((1, 0), (0, 1)), order, schedule, capacity
        expected = staged.replay_driver(*args)
        discovered, functions, addresses = probe.replay_driver(*args)
        assert (discovered, functions, addresses) == expected
        assert (probe.visits, probe.admission_visits) == (staged.visits, staged.admission_visits)
        assert (probe.completed_at == AFTER_LOOPS) == bool(discovered)
        totals.update(cases=1, discovery_reached=bool(discovered), empty_returns=not discovered,
                      visited_functions=len(probe.visits), selected_loops=len(discovered))
        if len(schedule) == 4 and order == (0, 1) and capacity:
            witnesses.append(dict(program=name, visited=probe.visits, scanned=probe.admission_visits,
                                  selected_blocks=discovered, accepted_functions=functions, address_words=len(addresses),
                                  outstanding_allocations=probe.outstanding))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverDiscoveryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
