"""Replay the original de-vectorization scheduler, function calls, and summary."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_devector_candidates import COLLECT
from .audit_intel_devector_function import DevectorFunctionProbe
from .audit_intel_devector_hoist import OPTION
from .audit_intel_devector_pruning import DevectorPruningProbe, function_fixture
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_prefetch import DATA as SCHEDULER_DATA, RANGES as SCHEDULER_RANGES
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_split_scheduler import BATCHES, NO_THREADS
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_shortening import map_ranges


PASS, CALLBACK, AFTER_FUNCTION = 0x3929B0, 0x3949A0, 0x321066
PASS_TABLE, CALLABLE, SUMMARY = 0x1EC8268, 0x1B6EDF0, 0x1753D98
FORMAT = 0x1FAB118
SUMMARY_TEXT = b"IBOT-INFO: AngelFireDeVector"
RANGES = {
    "run_devectorization_pass": (PASS, 0x392B7F),
    "copy_and_invoke_function_callback": (0x394980, 0x3949B3),
    **{name: SCHEDULER_RANGES[name] for name in (
        "calculate_and_dispatch_function_batches", "run_function_range", "release_event_name",
        "destroy_scheduler_callable", "append_prefetch_summary",
    )},
}
DATA = (*SCHEDULER_DATA, (0x1902A50, 0x1902A60), (0x1F0D768, 0x1F0D79A), (FORMAT, FORMAT + 28))
PROFILES = {
    "changed": ((30_000, 0, 0, 35_000), 0),
    "unchanged": ((30_000, 0, 1, 35_000), 0),
    "no_pair": ((30_000, 0, 0, 35_000), 1),
    "skipped": ((30_000, 0, 0, 35_000), 0),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, PASS_TABLE) == ".?AVAngelFireDeVector@bolt@llvm@@"
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, method in ((PASS_TABLE, 0x20, PASS), (CALLABLE, 8, 0x394980), (CALLABLE, 0x10, CALLBACK),
                                (SUMMARY, 8, 0x28FE70)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + method
    assert rip_target(instructions[0x3929D6], 1) == BATCHES
    assert rip_target(instructions[0x320915], 0) == NO_THREADS
    assert image.get_string_at_rva(FORMAT) == b" modified %zu Functions.\n"
    assert image.get_string_at_rva(0x1F0D768) == SUMMARY_TEXT
    for site, mnemonic, operands in (
        (0x392ABA, "call", "0x3208d0"), (0x392B30, "mov", "eax, dword ptr [rsi + 0x10]"),
        (0x392B37, "call", "0x2c06a0"), (0x3949A0, "cmp", "byte ptr [rdx + 0xf9], 0"),
        (0x3949AD, "jmp", "0x3912a0"), (0x321063, "call", "qword ptr [rax + 0x10]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, pass_table=PASS_TABLE, callback_table=CALLABLE,
                fixtures=["function address tree and decoded CFGs, initial and refreshed analysis results",
                          "original serial scheduler, supplied event and summary formatting services"])


class DevectorPassProbe(DevectorFunctionProbe):
    heap_size = 0x20000
    max_allocation_size = 0x6000

    def __init__(self, image):
        super().__init__(image)
        callbacks = ((0x57D9E0, self.open_event), (0x57D9A0, self.close_event), (0x28FE70, self.format_summary))
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site, _ in callbacks)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for table, slots in ((CALLABLE, 6), (SUMMARY, 2)):
            map_ranges(self.machine, image, ((table, table + 8 * slots),), UC_PROT_READ, reuse_pages=True)
            pointers = struct.unpack(f"<{slots}Q", read_rva(image, table, 8 * slots))
            self.put(table, f"{slots}Q", *(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in pointers))
        page = NO_THREADS & -0x1000
        if not any(start <= page <= stop for start, stop, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(NO_THREADS, "B", 1)
        for site, handler in callbacks:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        for site, handler in ((CALLBACK, self.note_visit), (COLLECT, self.start_function), (AFTER_FUNCTION, self.end_function)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def open_event(self, uc, address, size, data):
        start, count = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        assert bytes(uc.mem_read(start, count)) == b"AngelFireDeVector"
        self.active_events += 1
        self.events += 1

    def close_event(self, uc, address, size, data):
        assert self.active_events > 0
        self.active_events -= 1

    def format_summary(self, uc, address, size, data):
        record, buffer, capacity = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        fmt, count = self.get(record + 8, "QI")
        assert fmt == FORMAT
        summary = f" modified {count} Functions.\n".encode("ascii")
        assert len(summary) < capacity
        uc.mem_write(buffer, summary + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(summary))

    def note_visit(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_RDX)
        self.visits.append(self.addresses[function])

    def start_function(self, uc, address, size, data):
        assert not self.function_active and uc.reg_read(UC_X86_REG_RCX) == self.state
        assert self.get(uc.reg_read(UC_X86_REG_RSP), "Q") == (AFTER_FUNCTION,)
        self.function = uc.reg_read(UC_X86_REG_RDX)
        self.fixture, self.blocks, self.initial_loop, self.loop_info, self.tree, self.labels = self.functions[self.function]
        self.analysis_calls, self.refreshes, self.queries, self.candidates = [], [], [], []
        self.merges, self.retirement_stats, self.plans, self.removals = [], [], [], []
        self.cuts, self.new_labels, self.moved = [], [], []
        self.released, self.function_active = 0, True
        self.reselected_loops = None
        self.function_order.append(self.addresses[self.function])

    def end_function(self, uc, address, size, data):
        if not self.function_active:
            return
        self.function_active = False
        assert not self.locked and not self.queries
        assert self.released == int(bool(self.cuts))
        assert not self.merges and not self.plans
        self.outputs[self.addresses[self.function]] = self.snapshot()
        self.edits += int(bool(self.cuts))

    def run_pass(self, functions, count, batches, move):
        stream, log = self.prepare_context()
        self.put(self.context + 0x3F0, "Q", REGISTER_INFO)
        self.functions, self.addresses, self.outputs = {}, {}, {}
        self.active_events = self.events = self.edits = 0
        self.function_active = False
        self.use_head_membership = True
        self.visits, self.function_order = [], []
        header, result = self.reserve(0x500 * (1 + len(functions))), self.reserve(8)
        nodes = put_address_tree(self, header, ((source, 0) for source, _ in functions), stride=0x500)
        self.put(self.context + 0xB0, "2Q", header, len(functions))
        self.put(self.state + 0x10, "I", count)
        self.put(result, "Q", 1)
        for source, mode in functions:
            profile, vector_count = PROFILES[mode]
            fixture = function_fixture(self, profile, True, move, False, vector_count)
            self.function = nodes[source]
            blocks = self.prepare_blocks(fixture.counts, fixture.rows, fixture.edges)
            initial_loop = self.prepare_loop_maps(fixture, blocks)
            self.put(self.function + 0xF9, "B", mode == "skipped")
            self.addresses[self.function] = source
            self.functions[self.function] = fixture, blocks, initial_loop, self.loop_info, self.tree, self.labels
        self.put(BATCHES, "I", batches)
        self.put(OPTION, "B", 0)
        returned = self.call(PASS, ((UC_X86_REG_RCX, self.state), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)),
                             count=950_000)
        assert returned == result and self.get(result, "Q") == (0,) and not self.active_events
        assert not self.function_active
        return self.get(self.state + 0x10, "I")[0], bytes(self.machine.mem_read(log, self.get(stream + 0x20, "Q")[0] - log))


def compare(image):
    probe, prefix = DevectorPassProbe(image), DevectorPruningProbe(image)
    schedules = (
        (), ((0x2000, "skipped"),), ((0x1000, "changed"),), ((0x1000, "no_pair"),),
        ((0x2000, "changed"), (0x3000, "skipped"), (0x1000, "changed")),
        ((0x3000, "changed"), (0x2000, "unchanged"), (0x1000, "no_pair")),
        ((0x3000, "no_pair"), (0x2000, "changed"), (0x4000, "unchanged"), (0x1000, "skipped")),
    )
    totals, examples = Counter(), []
    for functions, count, batches, move in product(schedules, (0, 7, 0xFFFFFFFF), (1, 20), (False, True)):
        summary_count, log = probe.run_pass(functions, count, batches, move)
        visits = tuple(sorted(functions))
        applied = tuple((source, mode) for source, mode in visits if mode != "skipped")
        assert probe.visits == [source for source, _ in visits]
        assert probe.function_order == [source for source, _ in applied]
        expected, messages = {}, bytearray()
        for source, mode in applied:
            profile, vec_count = PROFILES[mode]
            fixture = function_fixture(prefix, profile, True, move, False, vec_count)
            expected[source] = prefix.replay(fixture, False)
            messages.extend(prefix.log)
        changed = sum(mode == "changed" for _, mode in applied)
        assert probe.outputs == expected and probe.edits == changed
        assert summary_count == (count + changed) & 0xFFFFFFFF
        messages.extend(SUMMARY_TEXT + f" modified {summary_count} Functions.\n".encode("ascii"))
        assert log == bytes(messages), (functions, count, batches, move, log, messages)
        totals.update(passes=1, function_visits=len(visits), worker_calls=len(applied),
                      skipped_functions=len(visits) - len(applied), modified_functions=changed, event_scopes=probe.events)
        if count in (0, 0xFFFFFFFF) and batches == 20 and not move:
            examples.append(dict(functions=visits, worker_visits=probe.function_order, initial_count=count,
                                 changed_functions=changed, final_count=summary_count, log=log.decode("ascii")))
    return dict(totals=dict(totals), examples=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
