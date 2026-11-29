"""Replay native replacement-queue preflight with simulated page services."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_call_candidates import ENTRY_SP, RETURN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_thunk_emission import EMULATED_SOURCE, IMAGE_BYTES, ORIGIN
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_replacement_queue import ReplacementQueueProbe
from .audit_intel_x86_shortening import map_ranges


START, READY = 0x10F140, 0x10FA36
PAGE = 0x110AD0
SERVICES = {
    "system_info": (0x110AFB, 0x1FCA108, 0x1752500, b"GetSystemInfo"),
    "page_protection": (0x110B60, 0x1FCA498, 0x1752510, b"VirtualProtect"),
}
RANGES = {
    "hand_off_the_native_queue_to_preflight": (0xDC922, 0xDC93D),
    "claim_queue_and_prune_unavailable_pages": (START, READY),
    "remember_each_page_and_its_prior_protection": (PAGE, 0x110E92),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imports = {entry.address - image.OPTIONAL_HEADER.ImageBase: entry.name
               for library in image.DIRECTORY_ENTRY_IMPORT for entry in library.imports}
    for instruction, slot, _, name in SERVICES.values():
        assert rip_target(code[instruction], 0) == slot and imports[slot] == name
    for site, operands in (
        (0xDC931, "0x10f140"), (0x10F1A7, "byte ptr [rax + 0xc0], 1"), (0x10F249, "0x110ad0"),
        (0x10F252, "rdi, rsi"), (0x10F25B, "0x110ad0"), (0x10F2B9, "0x3ba304"),
        (0x110B07, "rdi, rbx"), (0x110B68, "0x110c67"), (0x110C04, "dword ptr [rax + 0x28], r12d"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class QueuePreflightProbe(ReplacementQueueProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (READY, READY + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        for name, (_, slot, stub, _) in SERVICES.items():
            self.put(slot, "Q", stub)
            self.machine.mem_write(stub, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=stub, end=stub)

    def system_info(self, vm, address, size, data):
        result, _, _, _ = self.arguments()
        self.put(result + 4, "I", self.page_size)

    def page_protection(self, vm, address, size, data):
        page, length, protection, previous = self.arguments()
        assert self.queue_locked and self.get(self.stream + 0xC0, "B") == (1,)
        assert page % self.page_size == 0 and length == self.page_size - 1 and protection == 0x40
        relative = page - ORIGIN
        self.protection_attempts.append(relative)
        allowed = relative not in self.denied
        if allowed:
            self.put(previous, "I", self.previous_protection(relative))
        vm.reg_write(UC_X86_REG_RAX, int(allowed))

    def previous_protection(self, page):
        return (0x20, 0x02, 0x04)[(page // self.page_size) % 3]

    def read_pages(self, index):
        head, count = self.get(index, "2Q")
        first, root, last = self.get(head, "3Q")
        pages, storage = {}, {}
        visited = set()

        def visit(node, parent):
            if node == head:
                return 1
            assert node not in visited
            visited.add(node)
            assert self.allocations[node] == 0x30
            left, actual_parent, right, color, address, protection = self.get(node, "3QB7xQI")
            assert parent == actual_parent and color in (0, 1)
            if color == 0:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = visit(left, node)
            page = address - ORIGIN
            assert page not in pages
            pages[page], storage[page] = protection, node
            assert visit(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        visit(root, head)
        assert len(pages) == count and list(pages) == sorted(pages)
        assert (first, last) == ((next(iter(storage.values())), next(reversed(storage.values()))) if pages else (head, head))
        return pages, {head, *visited}

    def preflight(self, page_size, denied):
        self.page_size, self.denied, self.protection_attempts = page_size, set(denied), []
        initial = self.queue_rows()
        before = set(self.allocations)
        expected, expected_attempts, removed = {}, [], []
        for address, (_, _, payload, _) in initial.items():
            for offset in (address, address + len(bytes.fromhex(payload))):
                page = offset & -page_size
                if page in expected:
                    continue
                expected_attempts.append(page)
                if page in self.denied:
                    removed.append(address)
                    break
                expected[page] = self.previous_protection(page)

        self.put(ENTRY_SP, "Q", RETURN)
        vm = self.machine
        vm.reg_write(UC_X86_REG_RSP, ENTRY_SP)
        vm.reg_write(UC_X86_REG_RCX, self.stream)
        vm.emu_start(START, READY, count=100_000)
        assert vm.reg_read(UC_X86_REG_RIP) == READY
        frame = vm.reg_read(UC_X86_REG_RBP)
        assert self.queue_locked and self.get(self.stream + 0xC0, "B") == (1,)
        accepted = bool(self.get(frame + 0x4D0, "I")[0] & 1)
        assert accepted == (not removed)
        pages, owned_pages = self.read_pages(frame + 0x4A8)
        assert pages == expected and self.protection_attempts == expected_attempts
        assert self.queue_rows() == {address: prior for address, prior in initial.items() if address not in removed}
        released = {pointer for address in removed for pointer in initial[address][:2]}
        assert set(self.allocations) == (before - released) | owned_pages
        assert bytes(self.machine.mem_read(ORIGIN, IMAGE_BYTES)) == EMULATED_SOURCE
        return dict(removed=removed, kept=[address for address in initial if address not in removed],
                    page_attempts=expected_attempts, saved_pages=pages, all_entries_ready=accepted)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, probe = FunctionRecordProbe(image), QueuePreflightProbe(image)
    records = writer.replay(0, *fixtures())["records"]
    begin, = writer.get(writer.writer + 0x60, "Q")
    source = writer.machine.mem_read(begin, len(records) * RECORD_SIZE)
    index = writer.read_record_index()
    placement = ORIGIN + 0x10000
    laid_out = [(rva, ((0x800 + i * 0x100, 16), (0, 0), (0, 0))) for i, (rva, _) in enumerate(records)]
    cases = []
    for page_size, (name, denied_regions) in product((0x100, 0x1000), (
        ("pages_available", ()), ("denied_start", (0,)), ("denied_end", (1,)), ("multiple_denials", (0, 2)),
    )):
        native, layout, _ = probe.bind_extents(source, index, laid_out, placement + 0x1000, placement)
        probe.frame_metadata(native, records, 16, 1, 48)
        probe.load_function_vector(records, 4, native_records=native)
        registry = probe.create_registry()
        entries = probe.register(registry, [rva for rva, _ in records])
        rows = [(*entry, region[0][0]) for entry, region in zip(records, layout, strict=True)]
        existing = {page_size - 2: b"ab", page_size + 4: b"cd", 2 * page_size + 8: b"ef"}
        probe.enqueue(rows, placement, registry, entries, existing, 0)
        cases.append(dict(case=name, page_size=page_size, **probe.preflight(page_size, [page_size * i for i in denied_regions])))
    probe.frame_metadata(b"", [], 16, 1, 48)
    probe.load_function_vector([], 0)
    registry = probe.create_registry()
    probe.enqueue([], placement, registry, {}, {}, 0)
    cases.append(dict(case="empty_queue", page_size=0x1000, **probe.preflight(0x1000, ())))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(runs=len(cases), retained=sum(len(case["kept"]) for case in cases),
                                dropped=sum(len(case["removed"]) for case in cases),
                                page_operations=sum(len(case["page_attempts"]) for case in cases)),
                fixtures=["native replacement queue with synthetic image addresses", "simulated Windows page services",
                          "execution ends at the original preflight boundary"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
