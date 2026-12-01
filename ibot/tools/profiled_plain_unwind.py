"""Run the Intel registry, plain-unwind writer and metadata append loop on profiled function objects."""

from dataclasses import dataclass
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from . import audit_intel_exception_writer_dispatch as dispatch
from . import audit_intel_exception_writer_registry as registry
from .audit_intel_basic_unwind_metadata import EMIT_PLAIN, PLAIN_WRITER
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import read_rva
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_thunk_function_records import RECORD_SIZE
from .audit_intel_x86_shortening import map_ranges


START, ALIGNED, KEY, DONE = 0x15A1CD, 0x15A2CF, 0x15A46F, 0x15A869
RANGES = {
    "align_code_before_exception_lookup": (START, ALIGNED),
    "lookup_source_select_writer_emit_and_append": (ALIGNED, DONE),
    "emit_plain_runtime_function_and_copy_source_unwind": (EMIT_PLAIN, 0x11F016),
    "emit_runtime_function_bounds": (0x11EDC0, 0x11EF1E),
    "append_private_bytes_to_translated_image": (0xD9C30, 0xDA140),
}
SUPPORT = ((0x141110, 0x141447), (0x11F020, 0x11F0D6), (0x34330, 0x344A6),
           (0x11E230, 0x11E44B), (0x11EA80, 0x11ED7F))


@dataclass
class EmittedMetadata:
    payload: bytes
    padding: int
    references: tuple
    bounds: list
    source_rows: list
    translated_rows: list


class PlainUnwindWriter:
    def __init__(self, probe, source_pe, static_rva):
        self.probe, self.vm = probe, probe.machine
        self.base = source_pe.OPTIONAL_HEADER.ImageBase
        self.static_rva = static_rva
        self.addresses = tuple(probe.functions)
        self.source_rows, self.unwind_bytes = [], {}
        names = [pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
        source_pe.parse_data_directories(directories=names)
        for entry in getattr(source_pe, "DIRECTORY_ENTRY_EXCEPTION", ()):
            row = entry.struct
            self.source_rows.append((row.BeginAddress, row.EndAddress, row.UnwindData))
            prefix = source_pe.get_data(row.UnwindData, 4)
            assert len(prefix) == 4 and prefix[0] == 1
            size = 4 + 2 * ((prefix[2] + 1) & -2)
            raw = source_pe.get_data(row.UnwindData, size)
            assert len(raw) == size
            self.unwind_bytes[self.base + row.BeginAddress] = raw
        assert set(self.unwind_bytes) <= set(self.addresses) and len(self.unwind_bytes) == len(self.source_rows)

        image, vm = probe.image, self.vm
        spans = (*RANGES.values(), *SUPPORT, *registry.RANGES.values(), *dispatch.RANGES.values())
        map_ranges(vm, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        method = int.from_bytes(read_rva(image, PLAIN_WRITER + 0x20, 8), "little") - image.OPTIONAL_HEADER.ImageBase
        assert method == EMIT_PLAIN
        map_ranges(vm, image, [(PLAIN_WRITER, PLAIN_WRITER + 40)], UC_PROT_READ, reuse_pages=True)
        probe.put(PLAIN_WRITER + 0x20, "Q", method)
        if not any(a <= OPTIONS_GLOBAL <= b for a, b, _ in vm.mem_regions()):
            vm.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.frame = probe.reserve(0x490) + 0x40
        assert self.frame & 15 == 0
        self.context, self.writer = probe.reserve(0x410), probe.reserve(0x380)
        self.records = probe.reserve(RECORD_SIZE * len(self.addresses))
        self.settings, enabled, static = (probe.reserve(n) for n in (0x370, 0x38, 0x38))
        probe.put(self.settings + 0x358, "2Q", enabled, static)
        probe.put(enabled + 0x30, "I", 1)
        probe.put(static + 0x30, "B", 1)
        for offset, value in ((0x20, self.writer), (0x90, self.base), (0x220, BC), (0x2A8, self.base + static_rva)):
            probe.put(self.context + offset, "Q", value)
        for offset in (0x70, 0x1D0, 0x3E0):
            probe.put(self.frame + offset, "Q", self.context)

        container, source_map = probe.reserve(0x1A8), probe.reserve(16)
        tree = probe.reserve(0x40 * (1 + len(self.unwind_bytes)))
        objects = []
        for address, raw in self.unwind_bytes.items():
            record, data = probe.reserve(0x28), probe.reserve(len(raw))
            vm.mem_write(data, raw)
            probe.put(record + 8, "I", 0)
            probe.put(record + 0x10, "Q", data)
            objects.append((address, record))
        self.nodes = put_address_tree(probe, tree, objects, stride=0x40)
        probe.put(source_map, "Q", tree)
        probe.put(container + 0x198, "Q", source_map)
        probe.put(self.context + 0x288, "Q", container)

        head, buckets = probe.reserve(0x30), probe.reserve(0x80)
        probe.put(self.context + 0x390, "f4x7Q", 1.0, head, 0, buckets, buckets + 128, buckets + 128, 7, 8)
        probe.put(head, "2Q", head, head)
        probe.put(buckets, "16Q", *([head] * 16))
        self.run(registry.REGISTER, registry.DONE)
        assert probe.get(self.context + 0x3A0, "Q") == (8,)

    def run(self, start, end, registers=()):
        vm = self.vm
        previous, = self.probe.get(OPTIONS_GLOBAL, "Q")
        self.probe.put(OPTIONS_GLOBAL, "Q", self.settings)
        try:
            vm.reg_write(x86.UC_X86_REG_RBP, self.frame)
            vm.reg_write(x86.UC_X86_REG_RSP, self.probe.stack_pointer - 8)
            for reg, value in registers:
                vm.reg_write(reg, value)
            vm.ctl_flush_tb()
            vm.emu_start(start, end, count=300_000)
            assert vm.reg_read(x86.UC_X86_REG_RIP) == end, (hex(start), hex(end), hex(vm.reg_read(x86.UC_X86_REG_RIP)))
        finally:
            self.probe.put(OPTIONS_GLOBAL, "Q", previous)

    def bind(self):
        probe, vm = self.probe, self.vm
        hits = []

        def record(vm, site, size, data):
            owner = vm.reg_read(x86.UC_X86_REG_R13) + 0x28
            address, = probe.get(owner + 0x60, "Q")
            assert self.nodes[address] == vm.reg_read(x86.UC_X86_REG_R8) + 0x28
            hits.append(address)

        hook = vm.hook_add(UC_HOOK_CODE, record, begin=0x1662F7, end=0x1662F7)
        for owner in probe.functions.values():
            node = owner - 0x28
            before = probe.get(node + 0x127, "B")
            self.run(dispatch.BIND, dispatch.BIND_SKIP, ((x86.UC_X86_REG_R13, node),))
            self.run(dispatch.STATES, dispatch.STATE_SKIP, ((x86.UC_X86_REG_R14, node), (x86.UC_X86_REG_RAX, self.settings)))
            assert probe.get(node + 0x127, "B") == before == (0,)
        vm.hook_del(hook)
        assert hits == [address for address in self.addresses if address in self.nodes]

    def emit(self, translated):
        probe, writer, context = self.probe, self.writer, self.context
        starts = sorted((translated.positions[a, 0], a) for a in self.addresses)
        extents = {a: (lo, hi) for (lo, a), hi in zip(starts, [lo for lo, _ in starts[1:]] + [len(translated.code)], strict=True)}
        indexed, block_keys = [], []
        for i, (address, owner) in enumerate(probe.functions.items()):
            row = self.records + i * RECORD_SIZE
            rva = address - self.base
            probe.put(row + 8, "I", rva)
            probe.put(row + 0x38, "4I", *extents[address], 0, 0)
            indexed.append((rva, i))
            block_keys.append((probe.vector(owner + 0x410)[0], i))
        index, blocks = (probe.reserve(0x40 * (1 + len(indexed))) for _ in range(2))
        put_address_tree(probe, index, indexed, stride=0x40)
        put_address_tree(probe, blocks, block_keys, stride=0x40)
        probe.put(writer + 0x50, "2Q", index, len(indexed))
        probe.put(writer + 0x60, "2Q", self.records, self.records + len(indexed) * RECORD_SIZE)
        probe.put(context + 0x28, "Q", probe.reserve(len(indexed) * 0x58))
        probe.put(context + 0x40, "2Q", blocks, len(indexed))
        payload = probe.reserve(len(translated.code) + 0x100)
        self.vm.mem_write(payload, translated.code)
        probe.put(writer + 0x20, "3Q", payload, payload + len(translated.code), payload + len(translated.code) + 0x100)
        refs = probe.reserve(0x80)
        probe.put(writer + 0x38, "3Q", refs, refs, refs + 0x80)
        visited, called = [], []
        padded = (len(translated.code) + 3) & -4

        def trace(vm, site, size, data):
            if site == ALIGNED:
                assert probe.get(self.frame + 0x3C0, "Q") == (padded,)
                assert probe.get(writer + 0x28, "Q") == (payload + padded,)
                return
            owner_reg = x86.UC_X86_REG_RSI if site == KEY else x86.UC_X86_REG_R8
            owner = vm.reg_read(owner_reg) + (0x28 if site == KEY else 0)
            address, = probe.get(owner + 0x60, "Q")
            assert probe.functions[address] == owner
            if site == KEY:
                visited.append(address)
            else:
                assert vm.reg_read(x86.UC_X86_REG_RAX) == EMIT_PLAIN
                assert vm.reg_read(x86.UC_X86_REG_R9) == self.nodes[address]
                called.append(address)

        hooks = [self.vm.hook_add(UC_HOOK_CODE, trace, begin=site, end=site) for site in (ALIGNED, KEY, dispatch.EMIT_CALL)]
        self.run(START, DONE)
        for hook in hooks:
            self.vm.hook_del(hook)
        assert tuple(visited) == self.addresses and called == [a for a in self.addresses if a in self.nodes]
        data, end, _ = probe.get(writer + 0x20, "3Q")
        result = bytes(self.vm.mem_read(data, end - data))
        expected = bytearray(translated.code.ljust(padded, b"\0"))
        bounds, words, rows = [], [], []
        for i, address in enumerate(self.addresses):
            if address in self.nodes:
                origin = len(expected)
                row = (*extents[address], origin + 12)
                expected.extend(struct.pack("<3I", *row))
                expected.extend(self.unwind_bytes[address])
                bounds.append((origin, len(expected), origin, origin))
                words.extend(origin + k for k in (0, 4, 8))
                rows.append(tuple(self.static_rva + rva for rva in row))
            else:
                bounds.append((0, 0, 0, 0))
            assert probe.get(self.records + RECORD_SIZE * i + 0x58, "4I") == bounds[-1]
        assert result == expected and probe.get(self.frame + 0x3C0, "Q") == (len(expected),)
        first, last, _ = probe.get(writer + 0x38, "3Q")
        assert (last - first) // 4 == len(words) and probe.get(first, f"{len(words)}I") == tuple(words)
        return EmittedMetadata(result, padded - len(translated.code), tuple(words), bounds, self.source_rows, rows)
