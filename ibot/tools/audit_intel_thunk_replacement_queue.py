"""Replay the original writer's submission of entry jumps to its replacement queue."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_icp_call_candidates import ENTRY_SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_emission import EMULATED_SOURCE, IMAGE_BYTES, ORIGIN, WRITE
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_layout_offsets import ThunkLayoutProbe
from .audit_intel_x86_shortening import map_ranges


LOCK, UNLOCK, WAIT = 0x3B63A0, 0x3B63CC, 0x3B5B90
RANGES = {
    "add_memory_replacement_entry": (WRITE, 0x10EEE3),
    "construct_thunk_and_submit_replacement": (0xDC5BD, 0xDC818),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0xDC7B4], 1)) == b"Failed to add memory replace entry."
    for site, operands in (
        (0x10EB30, "0x3b63a0"), (0x10EB66, "0x3b5b90"), (0x10EB77, "0x3ba338"), (0x10EB95, "0x203ad0"),
        (0x10EC30, "qword ptr [rcx + 0x20], rdi"), (0x10EC34, "qword ptr [rcx + 0x28], r13"),
        (0x10EC38, "qword ptr [rcx + 0x30], r12"), (0x10EC3C, "byte ptr [rcx + 0x38], al"),
        (0x10EE9E, "0x3ba304"), (0x10EEA9, "0x3b63cc"), (0xDC757, "byte ptr [rsp + 0x20], 1"),
        (0xDC773, "0x10eb00"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ReplacementQueueProbe(ThunkLayoutProbe):
    writes_image_view = False

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, callback in ((LOCK, self.lock_queue), (UNLOCK, self.unlock_queue), (WAIT, self.wait_queue)):
            if not any(start <= site <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(site & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def lock_queue(self, vm, address, size, data):
        assert not self.queue_locked and vm.reg_read(UC_X86_REG_RCX) == self.stream + 0x28
        self.queue_locked = True
        self.lock_calls += 1
        vm.reg_write(UC_X86_REG_RAX, 0)

    def unlock_queue(self, vm, address, size, data):
        assert self.queue_locked and vm.reg_read(UC_X86_REG_RCX) == self.stream + 0x28
        self.queue_locked = False

    def wait_queue(self, vm, address, size, data):
        assert self.queue_locked and self.waits_remaining
        assert (vm.reg_read(UC_X86_REG_RCX), vm.reg_read(UC_X86_REG_RDX)) == (self.stream + 0x78, self.stream + 0x28)
        self.waits_remaining -= 1
        self.wait_calls += 1
        self.put(self.stream + 0xC0, "B", int(bool(self.waits_remaining)))

    def write_thunk(self, vm, address, size, data):
        if self.get(vm.reg_read(UC_X86_REG_RSP), "Q") != (0xDC778,):
            return
        stream, source, buffer, length = self.arguments()
        assert (stream, length) == (self.stream, 5) and ORIGIN <= source <= ORIGIN + IMAGE_BYTES - length
        assert self.get(vm.reg_read(UC_X86_REG_RSP) + 0x28, "B") == (1,)
        self.writes.append((source - ORIGIN, bytes(vm.mem_read(buffer, length)).hex()))

    def write_succeeded(self, rva):
        return rva not in self.original_queue

    def queue_rows(self):
        head, count = self.get(self.stream + 0x18, "2Q")
        first, root, last = self.get(head, "3Q")
        entries, visited = {}, set()

        def visit(node, parent):
            if node == head:
                return 1
            assert node not in visited and self.allocations[node] == 0x40
            visited.add(node)
            left, actual_parent, right, color, address, payload, length, flag = self.get(node, "3QB7x3QB")
            assert parent == actual_parent and color in (0, 1) and self.allocations[payload] == length
            if color == 0:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = visit(left, node)
            entries[address - ORIGIN] = (node, payload, bytes(self.machine.mem_read(payload, length)).hex(), flag)
            assert visit(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        visit(root, head)
        assert len(entries) == count and list(entries) == sorted(entries)
        assert (first, last) == ((next(iter(entries.values()))[0], next(reversed(entries.values()))[0])
                                 if entries else (head, head))
        return entries

    def prepare_queue(self, registry, initial, wait_count):
        self.stream, = self.get(registry + 0x60, "Q")
        head = self.reserve(0x40)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(self.stream + 0x18, "2Q", head, 0)
        self.queue_locked = False
        self.lock_calls, self.wait_calls, self.waits_remaining = 0, 0, 0
        for rva, value in initial.items():
            scratch = self.reserve(len(value))
            self.machine.mem_write(scratch, value)
            self.put(ENTRY_SP + 0x28, "B", 0)
            assert self.invoke(WRITE, self.stream, ORIGIN + rva, scratch, len(value)) & 0xFF == 1
            self.machine.mem_write(scratch, bytes(len(value)))
        self.original_queue = self.queue_rows()
        assert {key: row[2:] for key, row in self.original_queue.items()} == {key: (value.hex(), 0) for key, value in initial.items()}

        self.waits_remaining = wait_count
        self.put(self.stream + 0xC0, "B", int(bool(wait_count)))

    def enqueue(self, rows, target, registry, entries, initial, wait_count):
        self.prepare_queue(registry, initial, wait_count)
        before = set(self.allocations)
        outcomes = self.replay_thunks(rows, target, registry, entries, {}, write_ok=True)
        actual = self.queue_rows()
        queued = {row["rva"]: (row["bytes"], 1) for row in outcomes if row["decision"] == "written"}
        assert {key: row[2:] for key, row in actual.items()} == {
            **{key: row[2:] for key, row in self.original_queue.items()}, **queued,
        }
        assert all(actual[key] == original for key, original in self.original_queue.items())
        assert self.lock_calls == len(initial) + len(self.writes) and self.wait_calls == wait_count
        assert not self.queue_locked and self.waits_remaining == 0
        owned = {pointer for key in queued for pointer in actual[key][:2]}
        owned.update(self.get(entries[rva] + 0x10, "Q")[0] for rva, _ in self.writes)
        assert set(self.allocations) - before == owned
        assert bytes(self.machine.mem_read(ORIGIN, IMAGE_BYTES)) == EMULATED_SOURCE
        return dict(submissions=len(self.writes), added=sorted(queued), declined=[rva for rva, _ in self.writes if rva in initial],
                    queue=[(key, *value[2:]) for key, value in actual.items()], wait_calls=self.wait_calls)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, loader = FunctionRecordProbe(image), ReplacementQueueProbe(image)
    records = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    native = writer.machine.mem_read(begin, len(records) * RECORD_SIZE)
    index = writer.read_record_index()
    laid_out = [(rva, ((0x200 + i * 0x120, 16), (0, 0), (0, 0))) for i, (rva, _) in enumerate(records)]
    cases = []
    target = ORIGIN + 0x200000
    rvas = [rva for rva, _ in records]
    marked = [rva for rva, thunk in records if thunk]
    for kind, (scenario, initial), waits in product((1, 2), (
        ("empty_queue", {}), ("existing_exact_entry", {marked[1]: b"existing"}),
        ("existing_neighbor", {marked[0] + 1: b"neighbor"}),
        ("all_exact_entries", {rva: b"registered" for rva in marked}),
    ), (0, 2)):
        source, layout, _ = loader.bind_extents(native, index, laid_out, target + 0x1000, target)
        container = loader.frame_metadata(source, records, 16, kind, 48)
        loader.load_function_vector(records, 4, native_records=source)
        registry = loader.create_registry()
        entries = loader.register(registry, rvas)
        rows = [(*entry, region[0][0]) for entry, region in zip(records, layout, strict=True)]
        result = loader.enqueue(rows, target, registry, entries, initial, waits)
        cases.append(dict(identity_kind=kind, scenario=scenario, metadata_sha256=container["metadata_sha256"], **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(files=len(cases), submissions=sum(case["submissions"] for case in cases),
                                added=sum(len(case["added"]) for case in cases), declined=sum(len(case["declined"]) for case in cases),
                                waits=sum(case["wait_calls"] for case in cases)),
                fixtures=["original writer's native function metadata and native replacement queue",
                          "synthetic image bytes, placement origins, and lock and condition variable services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
