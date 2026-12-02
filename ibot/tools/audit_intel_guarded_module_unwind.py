"""Follow the guarded module's final writer records into Intel's AMD64 exception directory."""

import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.translation_metadata import apply_runtime_relocations, rebase_static_exception_words
from ibot.reference.windows_unwind import PlainUnwindImage, append_plain_unwind
from . import audit_intel_exception_writer_registry as registry
from .audit_intel_basic_unwind_metadata import EMIT_PLAIN, PLAIN_WRITER
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_exception_writer_dispatch import EMIT_CALL
from .audit_intel_function_emission_order import CONTEXT, CONTROLLER, OPTIONS, ORIGINAL_BASE, WRITER
from .audit_intel_guarded_caller_image import MODULE_RVA, encodings, expected_paths
from .audit_intel_guarded_function_order import FunctionOrderDispatcher, FunctionOrderModule
from .audit_intel_guarded_module_image import ModuleExecution, PublicEntryWriter, call_trace, emit_module
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_multiblock_caller_image import assemble_source
from .audit_intel_optimized_static_execution import BASES, source_image
from .audit_intel_pass_dispatch import read_rva
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe
from .audit_intel_static_exception_directory import IMAGE_STATE, StaticExceptionDirectoryProbe
from .audit_intel_static_image_emission import NT, SECTION_TABLE
from .audit_intel_thunk_function_records import RECORD_SIZE
from .audit_intel_x86_shortening import map_ranges
from .profiled_plain_unwind import ALIGNED, DONE, KEY, RANGES, START, SUPPORT


FILE_ALIGNMENT = 0x1000


def source_directory(code, extents, covered, headers):
    layout, static_rva, raw, overlay = source_image(code, 2, MODULE_RVA, FILE_ALIGNMENT)
    pdata_rva = 2 * MODULE_RVA
    data = bytearray(FILE_ALIGNMENT)
    rows = []
    for n in covered:
        start, end = extents[n]
        offset = 0x100 + 16 * n
        header = headers[n]
        assert len(header) <= 16
        data[offset:offset + len(header)] = header
        row = (MODULE_RVA + start, MODULE_RVA + end, pdata_rva + offset)
        struct.pack_into("<3I", data, 12 * len(rows), *row)
        rows.append(row)
    layout[raw:raw] = data
    struct.pack_into("<I", layout, SECTION_TABLE + 8, len(code))
    struct.pack_into("<8s4I12xI", layout, SECTION_TABLE + 40, b".pdata", len(data), pdata_rva, len(data), raw, 0x40000040)
    struct.pack_into("<2I", layout, NT + 0xa0, pdata_rva, 12 * len(rows))
    return layout, static_rva, raw + len(data), overlay, rows


class GuardedUnwindWriter(PublicEntryWriter):
    def __init__(self, image, call_opcode, *, extra_opcodes=()):
        super().__init__(image, call_opcode, extra_opcodes=extra_opcodes)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, *registry.RANGES.values()),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, [(PLAIN_WRITER, PLAIN_WRITER + 40)], UC_PROT_READ, reuse_pages=True)
        method = int.from_bytes(read_rva(image, PLAIN_WRITER + 32, 8), "little") - image.OPTIONAL_HEADER.ImageBase
        assert method == EMIT_PLAIN
        self.put(PLAIN_WRITER + 32, "Q", method)

    def emit_unwind(self, pe, static_rva, code):
        source = {}
        for e in pe.DIRECTORY_ENTRY_EXCEPTION:
            row = e.struct
            prefix = pe.get_data(row.UnwindData, 4)
            assert prefix[0] == 1
            source[ORIGINAL_BASE + row.BeginAddress] = pe.get_data(row.UnwindData, 4 + 2 * ((prefix[2] + 1) & ~1))
        pe_records = []
        for address, header in source.items():
            raw, obj = self.reserve(len(header)), self.reserve(0x28)
            self.machine.mem_write(raw, header)
            self.put(obj + 0x10, "Q", raw)
            pe_records.append((address, obj))
        table, source_map, container = self.reserve(0x40 * (1 + len(source))), self.reserve(16), self.reserve(0x1a8)
        nodes = put_address_tree(self, table, pe_records, stride=0x40)
        self.put(source_map, "Q", table)
        self.put(container + 0x198, "Q", source_map)
        self.put(CONTROLLER + 0x288, "Q", container)
        self.put(CONTROLLER + 0x220, "Q", CONTEXT)
        self.put(CONTROLLER + 0x2a8, "Q", ORIGINAL_BASE + static_rva)
        self.put(FRAME + 0x1d0, "Q", CONTROLLER)
        head, buckets = self.reserve(0x30), self.reserve(128)
        self.put(CONTROLLER + 0x390, "f4x7Q", 1.0, head, 0, buckets, buckets + 128, buckets + 128, 7, 8)
        self.put(head, "2Q", head, head)
        self.put(buckets, "16Q", *([head] * 16))
        enabled, static = self.reserve(0x38), self.reserve(0x38)
        self.put(OPTIONS + 0x358, "2Q", enabled, static)
        self.put(enabled + 0x30, "I", 1)
        self.put(static + 0x30, "B", 1)
        self.run_span(registry.REGISTER, registry.DONE)
        assert self.get(CONTROLLER + 0x3a0, "Q") == (8,)
        self.put(WRITER + 0x38, "3Q", 0, 0, 0)
        start, end = self.get(WRITER + 0x20, "2Q")
        assert bytes(self.machine.mem_read(start, end - start)) == code
        rows = tuple(self.rows(WRITER + 0x60, RECORD_SIZE))
        order = tuple(ORIGINAL_BASE + self.get(row + 8, "I")[0] for row in rows)
        assert order == self.emission.emitted
        visited, emitted = [], []

        def observe(vm, ip, size, data):
            if ip == ALIGNED:
                assert self.get(FRAME + 0x3c0, "Q") == ((len(code) + 3) & -4,)
                return
            if ip == KEY:
                owner = vm.reg_read(reg.UC_X86_REG_RSI) + 0x28
                address, = self.get(owner + 0x60, "Q")
                assert self.function_records[address] == owner
                visited.append(address)
            else:
                owner = vm.reg_read(reg.UC_X86_REG_R8)
                address, = self.get(owner + 0x60, "Q")
                assert self.function_records[address] == owner and vm.reg_read(reg.UC_X86_REG_R9) == nodes[address]
                assert vm.reg_read(reg.UC_X86_REG_RAX) == EMIT_PLAIN
                emitted.append(address)

        hooks = [self.machine.hook_add(UC_HOOK_CODE, observe, begin=site, end=site) for site in (ALIGNED, KEY, EMIT_CALL)]
        try:
            self.run_span(START, DONE)
        finally:
            for hook in hooks:
                self.machine.hook_del(hook)
        assert tuple(visited) == order and emitted == [a for a in order if a in source]
        start, end = self.get(WRITER + 0x20, "2Q")
        first, last = self.get(WRITER + 0x38, "2Q")
        words = self.get(first, f"{(last - first) // 4}I") if last > first else ()
        bounds = tuple(self.get(row + 0x58, "4I") for row in rows)
        return PlainUnwindImage(bytes(self.machine.mem_read(start, end - start)), words, bounds)


class UnwindExecution(ModuleExecution):
    writer_class = GuardedUnwindWriter


def write_directory(directory, source_layout, native, metadata):
    source, rva, raw, overlay, original_rows = source_layout
    words, bounds = metadata.word_offsets, metadata.metadata_ranges
    assert directory.size_check([row[:2] for row in original_rows], len(metadata.payload))["accepted"]
    result = directory.write_image(source, metadata.payload, rva, raw, FILE_ALIGNMENT, MODULE_RVA, True,
                                   fixups=(native.fixups, native.original_fixups), exception_words=words, exception_ranges=bounds)
    assert result["status"] == "appended"
    translated_rows = [tuple(rva + word for word in struct.unpack_from("<3I", metadata.payload, start))
                       for start, end, _, _ in bounds if end > start]
    result = directory.collect_directory(original_rows, b"", translated_rows, bounds, active=True, rva=rva,
                                         payload_size=len(metadata.payload), file_alignment=FILE_ALIGNMENT, section_alignment=MODULE_RVA)
    state, = directory.get(IMAGE_STATE, "Q")
    _, data = directory.get_current_image(state)
    pe = pefile.PE(data=data)
    entries = [(e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in pe.DIRECTORY_ENTRY_EXCEPTION]
    assert entries == sorted(original_rows + translated_rows)
    assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == MODULE_RVA and overlay in data
    assert [s.Name.rstrip(b"\0") for s in pe.sections] == [b".s0", b".pdata0", b".static", b".pdata"]
    assert pe.get_data(MODULE_RVA, len(pe.sections[0].get_data())) == pefile.PE(data=bytes(source)).sections[0].get_data()
    assert hashlib.sha256(data).hexdigest() == result["file_sha256"]
    return pe, result["file_sha256"]


def instruction_owners(vm, selected, native, cs):
    sources = defaultdict(set)
    for f, function in vm.source.items():
        for b in function.blocks:
            for row in b.code:
                if row.location:
                    sources[row.location].add(f)
    pcs = {}
    for f in selected:
        address = ORIGINAL_BASE + vm.rvas[f]
        for i, (_, rows) in enumerate(vm.writer_blocks(f)):
            start = native.positions[address, i]
            instructions = cs.disasm(native.code[start:], start)
            for (_, location, _), ins in zip(rows, instructions):
                assert ins.address not in pcs
                owners = sources[location]
                origin = next(iter(owners)) if len(owners) == 1 else None
                pcs[ins.address] = f, origin, ins.mnemonic, location
    assert list(sorted(pcs)) == [i.address for i in cs.disasm(native.code, 0)]
    return pcs


def guarded_cases(dll, temp, *, module_type=FunctionOrderModule, cases=None, frame_headers=None, shape="backedge"):
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=FunctionOrderDispatcher, module_type=module_type)
    image = pefile.PE(str(dll), fast_load=True)
    engine, directory, discovery = UnwindExecution(image), StaticExceptionDirectoryProbe(image), FunctionDiscoveryProbe(image)
    vm = dispatcher.module
    encode, describe = encodings(temp)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if cases is None:
        coverage = ((0, 1, 2, 3, 4, 5), (0,), (1, 2, 3), (4, 5))
        cases = product((False, True), (0, 99), (100, 5000), (3, 7), coverage)
    for inline, percentage, vm.root_count, mask, covered in cases:
        vm.shape, vm.nested, vm.swapped, vm.prefix_call = shape, True, True, True
        settings = dict(DoICP=bool(percentage), DoInline=inline, StaticBT=True, FunctionReorder=True)
        _, _, final = compare_setting(dispatcher, "balanced", percentage, False, settings, True, True, False, False,
                                      with_block_layout=True, describe=describe, verify_schedule=vm.verify_schedule,
                                      on_function_order=vm.compare_order)
        root = vm.owners[0]
        included = {root, *(f for n, f in enumerate(vm.owners[2:]) if mask & (1 << n))}
        selected = [f for f in vm.reconstructed.emission.emitted if f in included]
        source, extents, order = assemble_source(vm, temp)
        headers = [bytes((1, 0 if n in (0, 5) else next(cs.disasm(source[a:b], a)).size, 0, 0)) for n, (a, b) in enumerate(extents)]
        for n, header in (frame_headers or {}).items():
            headers[n] = header
        _, native, portable, _, _ = emit_module(engine, vm, encode, final, selected, source, extents, indices=vm.placement.indices)
        layout = source_directory(source, extents, covered, headers)
        original, rva, _, _, source_rows = layout
        source_pe = pefile.PE(data=bytes(original))
        assert discovery.discover(original, BASES[0], True) == (tuple(row[:2] for row in source_rows), 12 * len(covered))
        code = portable.image.unrelocated
        ranges = {ORIGINAL_BASE + vm.rvas[f]: portable.image.extents[f] for f in selected}
        expected = append_plain_unwind(code, ranges, {ORIGINAL_BASE + row[0]: headers[n] for n, row in zip(covered, source_rows, strict=True)})
        actual = engine.writer.emit_unwind(source_pe, rva, native.code)
        assert actual == expected
        pe, digest = write_directory(directory, layout, native, actual)
        linked = bytearray(expected.payload)
        spans = (pair[k:k+2] for pair in expected.metadata_ranges for k in (0, 2))
        rebase_static_exception_words(linked, expected.word_offsets, spans, rva)
        assert apply_runtime_relocations(linked, portable.image.relocations, portable.original_relocations, 0, rva, static=True)
        assert bytes(linked) == pe.get_data(rva, len(linked))
        translated = {n: portable.image.extents[f] for n, f in enumerate(vm.owners[2:]) if f in included}
        nested = any(r.location == 0x5870 and r.opcode == "CALL64pcrel32" for b in final[vm.owners[2]].blocks for r in b.code)
        calls, _ = call_trace(source, bytes(linked[:len(code)]), BASES[0], rva, translated, order, expected_paths(dispatcher),
                              vm.shape, True, nested, caller_offset=portable.image.extents[root][0])
        pcs = instruction_owners(vm, selected, native, cs)
        yield sha, (inline, percentage, vm.root_count, mask, covered), pe, rva, selected, vm, native, pcs, calls, digest


def audit(dll):
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    with TemporaryDirectory() as directory:
        for sha, case, pe, rva, selected, vm, native, pcs, calls, pe_hash in guarded_cases(dll, Path(directory)):
            entries = [e.struct for e in pe.DIRECTORY_ENTRY_EXCEPTION]
            source_by_start = {e.BeginAddress: e for e in entries if e.BeginAddress < rva}
            translated = [e for e in entries if e.BeginAddress >= rva]
            covered_bytes = set()
            for entry in translated:
                covered_bytes.update(range(entry.BeginAddress - rva, entry.EndAddress - rva))
            comparison, copied = Counter(), []
            for pc, (f, origin, mnemonic, location) in sorted(pcs.items()):
                row = next((e for e in translated if e.BeginAddress <= rva + pc < e.EndAddress), None)
                ref = source_by_start.get(vm.rvas[f])
                assert bool(row) == bool(ref) and (pc in covered_bytes) == bool(row)
                if row:
                    lo, hi = native.metadata[ORIGINAL_BASE + vm.rvas[f], 0]
                    assert (row.BeginAddress, row.EndAddress) == (rva + lo, rva + hi)
                    assert pe.get_data(row.UnwindData, 4) == pe.get_data(ref.UnwindData, 4)
                comparison["translated_instructions_with_row" if row else "translated_instructions_without_row"] += 1
                if origin is not None and origin != f:
                    assert case[0]
                    comparison["copied_instructions_with_row" if row else "copied_instructions_without_row"] += 1
                    if ref is None and vm.rvas[origin] in source_by_start:
                        comparison["copy_has_only_callee_source_row"] += 1
                    if ref is not None and vm.rvas[origin] not in source_by_start:
                        comparison["copy_has_only_owner_source_row"] += 1
                    copied.append((pc, mnemonic, location, vm.rvas[f], vm.rvas[origin], row.UnwindData if row else None))
            assert len(covered_bytes) == sum(e.EndAddress - e.BeginAddress for e in translated)
            assert not covered_bytes or max(covered_bytes) < len(native.code)
            inside = native.positions[ORIGINAL_BASE + MODULE_RVA, 0] != 0
            totals.update(images=1, caller_after_section_start=inside, source_rows=len(source_by_start), translated_rows=len(translated),
                          native_local_code_relocations=len(native.fixups), native_original_code_relocations=len(native.original_fixups),
                          exception_reference_words=3 * len(translated), executions=calls["executions"])
            totals.update(comparison)
            record = dict(case=case, pe_sha256=pe_hash, order=[vm.rvas[f] for f in selected], translated_code_bytes=len(native.code),
                          directory=[(e.BeginAddress, e.EndAddress, e.UnwindData) for e in entries], comparison=dict(comparison),
                          copied_instruction_examples=copied[:6])
            digest.update(json.dumps(record, sort_keys=True).encode() + b"\n")
            if copied and inside:
                if comparison["copy_has_only_callee_source_row"]:
                    witnesses.setdefault("source_row_only_on_inlined_callee", record)
                if comparison["copy_has_only_owner_source_row"]:
                    witnesses.setdefault("source_row_only_on_emitted_owner", record)
                if len(case[-1]) == 6:
                    witnesses.setdefault("covered_copy_in_moved_caller", record)
    assert len(witnesses) == 3 and totals["copied_instructions_with_row"] and totals["copied_instructions_without_row"]
    return dict(sha256=sha, totals=dict(totals), comparisons_sha256=digest.hexdigest(), witnesses=witnesses,
                scope=["generated single-fragment AMD64 functions with plain version-one source unwind data",
                       "the native exception pass consumes the code buffer, source index, block map and extent records of the guarded code writer",
                       "supplied plain source objects contain the headers at the original PE's recorded RVAs"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
