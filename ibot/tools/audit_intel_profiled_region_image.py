"""Carry an original iBOT conditional-move rewrite through cleanup, placement and PE emission."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.alignment import AlignmentOptions
from . import audit_intel_block_alignment_selection as align
from .audit_intel_direct_call_layout import block_padding_limits, encode_module
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import RETURN, TABLE
from .audit_intel_inlined_call_emission import place_blocks, repair_blocks
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter, check_linked_bytes
from .audit_intel_optimized_static_execution import BASES, source_image
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_mispredict_regions import FINISHED
from .audit_intel_profiled_region_conversion import AFTER_REGION, ProfiledConversionProbe
from .audit_intel_secondary_entry_layout import REGISTERS, STACK, STOP
from .audit_intel_static_exception_directory import IMAGE_STATE, StaticExceptionDirectoryProbe
from .audit_intel_tpause import WORKER as WAIT_WORKER, install_wait_worker
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT, VTABLE, map_ranges
from .profiled_plain_unwind import PlainUnwindWriter


END_DRIVER = 0x36A38E
METADATA_LOOP, METADATA_NEXT, METADATA_FOUND = 0x15A2CF, 0x15A330, 0x15A4C9
RANGES = {
    "finish_region_loop_and_retire_unreachable_blocks": (AFTER_REGION, 0x36A159),
    "destroy_region_and_return_from_driver": (0x36A159, END_DRIVER),
    "mark_reachable_from_function_entries": (0x29D280, 0x29D5D1),
    "destroy_selected_region": (0x858460, 0x8585AC),
    "release_owned_region_nodes": (0x85A7D0, 0x85A855),
    "find_original_function_and_its_source_exception_record": (METADATA_LOOP, METADATA_FOUND),
}
FILE_ALIGNMENT, SECTION_ALIGNMENT = 0x200, TABLE - BASES[0]


def finish_driver(probe, converted, *, start=AFTER_REGION):
    vm, owner, blocks = probe.machine, probe.region_owner, probe.owned
    earlier_retired = tuple(b for b in probe.vector(owner + 0x3F0) if b not in blocks)
    stats = probe.get(vm.reg_read(x86.UC_X86_REG_R14) + 0x20, "Q")[0] if start == FINISHED else probe.stats
    result_pointer, = probe.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x20, "Q")
    entered = []
    marked = []

    def trace(vm, site, size, data):
        entered.append(site)
        if site == 0x36A143:
            marked.extend(i for i, block in enumerate(blocks) if probe.get(block + 0xC1, "B")[0])

    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=site, end=site) for site in (0x36A137, 0x36A143, 0x36A152)]
    map_ranges(vm, probe.image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    vm.ctl_flush_tb()
    vm.emu_start(start, RETURN, count=1_000_000)
    for hook in hooks:
        vm.hook_del(hook)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == RETURN and vm.reg_read(x86.UC_X86_REG_RSP) == probe.stack_pointer + 8
    assert vm.reg_read(x86.UC_X86_REG_RAX) == result_pointer and probe.get(result_pointer, "Q") == (0,)
    if getattr(probe, "state_hooks", ()):
        probe.restore_state_services()
    selected, installed = converted["selected_for_rewrite"], converted["installed"]
    assert entered == ([0x36A137, 0x36A143, 0x36A152] if selected else [])
    survivors = [blocks.index(b) for b in probe.vector(owner + 0x3E0)]
    all_retired = tuple(probe.vector(owner + 0x3F0))
    assert all_retired[:len(earlier_retired)] == earlier_retired
    retired = [blocks.index(b) for b in all_retired[len(earlier_retired):]]
    expected_retired = sorted(set(probe.staged)) if installed else []
    assert retired == expected_retired and survivors == [i for i in range(len(blocks)) if i not in expected_retired]
    assert marked == (survivors if selected else [])
    assert list(probe.vector(owner + 0x410)) == [blocks[i] for i in survivors]
    assert all(probe.get(blocks[i] + 0xC1, "B") == (0,) for i in retired)
    assert probe.get(stats, "2I") == (int(selected), int(selected))
    return dict(reachability_scan=bool(entered), marked=marked, surviving=survivors, retired=retired,
                region_and_function_counters=probe.get(stats, "2I"))


def align_functions(probe):
    vm, image = probe.machine, probe.image
    options = tuple((site, site + 10) for _, _, _, site in align.OPTION_SITES)
    map_ranges(vm, image, (*align.CODE.values(), *options), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    map_ranges(vm, image, [(align.QUALITY_ONE, align.QUALITY_ONE + 4)], UC_PROT_READ, reuse_pages=True)
    probe.put(VTABLE + 0x68, "Q", align.SKIP_PSEUDO)
    for (_, address, _, init), value in zip(align.OPTION_SITES, AlignmentOptions(), strict=True):
        if not any(a <= address <= b for a, b, _ in vm.mem_regions()):
            vm.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        vm.emu_start(init, init + 10, count=1)
        assert probe.get(address, "I") == (value,)
    for owner in probe.functions.values():
        layout = probe.vector(owner + 0x410)
        before = [probe.get(b + 0x90, "2I") for b in layout]
        stats = probe.reserve(0x48)
        probe.call(align.WORKER, ((x86.UC_X86_REG_RCX, stats), (x86.UC_X86_REG_RDX, owner), (x86.UC_X86_REG_R8, 0)),
                   count=100_000)
        selected, = probe.get(stats + 0x40, "Q")
        assert selected in (0, 1)
        if not selected:
            assert [probe.get(b + 0x90, "2I") for b in layout] == before


def finish_function_passes(probe, *, wait_enabled=True):
    if wait_enabled:
        install_wait_worker(probe, probe.image)
        stats, callback = probe.reserve(0x20), probe.reserve(0x10)
        probe.put(callback + 8, "Q", stats)
        for owner in probe.functions.values():
            probe.call(WAIT_WORKER, ((x86.UC_X86_REG_RCX, callback), (x86.UC_X86_REG_RDX, owner)), count=120_000)
    align_functions(probe)


def place_functions(probe, writer, encoder, shape):
    original = {a: probe.vector(fn + 0x3E0) for a, fn in probe.functions.items()}
    orders = {a: place_blocks(probe, fn)[0] for a, fn in probe.functions.items()}
    bodies, _, _ = encode_module(probe, encoder)
    sizes = {a: sum(len(code) for (address, _), (_, rows) in bodies.items() if address == a for _, code in rows)
             for a in original}
    writer.put(FRAGMENT_MODE, "I", 1)
    function_order, _ = probe.order_functions(sizes, (), writer)
    assert not probe.graph.arcs and set(function_order) == set(original)
    for fn in probe.functions.values():
        repair_blocks(probe, fn)
    forwarded = {}
    for address, fn in probe.functions.items():
        noops, count, duplicate = probe.normalize_native(fn, False)
        assert not noops and not duplicate and count == int(address == CALLER and shape == "triangle")
        forwarded[address] = count
    finish_function_passes(probe)
    bodies, transfers, fragments = encode_module(probe, encoder)
    layout, warnings = writer.flatten(fragments)
    assert not warnings
    out = writer.write_with_fixups(layout, fragments, bodies, transfers, optional_alignments=block_padding_limits(probe))
    assert len(out.fixups) == len(transfers) and not out.original_fixups
    caller = probe.functions[CALLER]
    return out, dict(block_order=orders, hfsort_sizes=sizes, function_order=function_order, late_forwarded=forwarded,
                     caller_final_layout=[probe.owned.index(b) for b in probe.vector(caller + 0x410)],
                     caller_retired=[probe.owned.index(b) for b in probe.vector(caller + 0x3F0)])


def emit_image(probe, writer, translated, source, cs, *, source_layout=None, unwind=None):
    offsets = {a: a - TABLE for a in source}
    baseline = (b"\x90" * offsets[CALLEE] + source[CALLEE]).ljust(offsets[CALLER], b"\x90") + source[CALLER]
    if source_layout is None:
        source_layout = source_image(baseline, 1, SECTION_ALIGNMENT, FILE_ALIGNMENT, entry_offset=offsets[CALLER])
    raw_source, static_rva, raw, _ = source_layout
    source_pe = pefile.PE(data=bytes(raw_source), fast_load=True)
    if unwind is None:
        unwind = PlainUnwindWriter(probe, source_pe, static_rva)
        assert not unwind.source_rows
    metadata = unwind.emit(translated)
    extents = [(a - BASES[0], a - BASES[0] + len(body)) for a, body in source.items()]
    assert writer.size_check(extents, len(metadata.payload))["accepted"]
    result = writer.write_image(raw_source, metadata.payload, static_rva, raw, FILE_ALIGNMENT, SECTION_ALIGNMENT, True,
                                fixups=(translated.fixups, translated.original_fixups), exception_words=metadata.references,
                                exception_ranges=metadata.bounds)
    assert result["status"] == "appended"
    directory = writer.collect_directory(metadata.source_rows, b"", metadata.translated_rows, metadata.bounds, active=True,
                                         rva=static_rva, payload_size=len(metadata.payload), file_alignment=FILE_ALIGNMENT,
                                         section_alignment=SECTION_ALIGNMENT)
    state, = writer.get(IMAGE_STATE, "Q")
    _, data = writer.get_current_image(state)
    final = pefile.PE(data=data)
    found = [(e.struct.BeginAddress, e.struct.EndAddress, e.struct.UnwindData) for e in getattr(final, "DIRECTORY_ENTRY_EXCEPTION", ())]
    assert found == sorted(metadata.source_rows + metadata.translated_rows)
    assert directory["enabled"] and directory["emitted_rows"] == len(found)
    assert final.OPTIONAL_HEADER.AddressOfEntryPoint == CALLER - BASES[0]
    section = final.get_section_by_rva(static_rva)
    assert section.Name.rstrip(b"\0") == b".static" and section.Misc_VirtualSize == len(metadata.payload)
    assert len(final.sections) == len(source_pe.sections) + 1 + bool(found)
    assert final.get_data(SECTION_ALIGNMENT, len(baseline)) == baseline
    emitted = final.get_data(static_rva, len(translated.code))
    check_linked_bytes(cs, translated, emitted, static_rva)
    assert hashlib.sha256(data).hexdigest() == directory["file_sha256"]
    return final, emitted, directory["file_sha256"], metadata


def check_execution(pe, positions, condition, shape, installed):
    compared = changed = 0
    static, = (s for s in pe.sections if s.Name.rstrip(b"\0") == b".static")
    stack = bytes(range(32)) + struct.pack("<Q", STOP) + bytes(range(40, 72))
    for base in BASES:
        vm = Uc(UC_ARCH_X86, UC_MODE_64)
        for section in pe.sections:
            if not section.Characteristics & 0x20000000:
                continue
            vm.mem_map(base + section.VirtualAddress, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            vm.mem_write(base + section.VirtualAddress, section.get_data())
        vm.mem_map(STACK - 0x1000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for cf, pf, af, zf, sf, of in product((0, 1), repeat=6):
            flags = 0x202 | cf | pf << 2 | af << 4 | zf << 6 | sf << 7 | of << 11
            tests = (of, cf, zf, cf or zf, sf, pf, sf != of, zf or sf != of)
            taken = bool(tests[condition // 2]) != bool(condition & 1)
            values = {r: (base ^ flags ^ i * 0x8D58AC26AFE12E47) & ((1 << 64) - 1) for i, r in enumerate(REGISTERS, 1)}
            for fn in (CALLEE, CALLER):
                if shape == "triangle":
                    taken_register = x86.UC_X86_REG_RCX if fn == CALLER else x86.UC_X86_REG_RAX
                    expected = values[taken_register if taken else x86.UC_X86_REG_RDX]
                else:
                    expected = values[x86.UC_X86_REG_RDX if taken else x86.UC_X86_REG_RCX]
                for output, entry in enumerate((fn - BASES[0], static.VirtualAddress + positions[fn, 0])):
                    vm.mem_write(STACK - 32, stack)
                    for register, value in values.items():
                        vm.reg_write(register, value)
                    vm.reg_write(x86.UC_X86_REG_RSP, STACK)
                    vm.reg_write(x86.UC_X86_REG_EFLAGS, flags)
                    vm.emu_start(base + entry, STOP, count=32)
                    assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == STACK + 8
                    assert vm.reg_read(x86.UC_X86_REG_RAX) == expected
                    assert all(vm.reg_read(r) == value for r, value in values.items() if r != x86.UC_X86_REG_RAX)
                    memory = bytes(vm.mem_read(STACK - 32, len(stack)))
                    assert memory[:8] == stack[:8] and memory[32:] == stack[32:]
                    difference = vm.reg_read(x86.UC_X86_REG_EFLAGS) ^ flags
                    allowed_changes = 0x8D5 if output and installed and fn == CALLER else 0
                    assert difference & ~allowed_changes == 0
                    changed += bool(difference)
                compared += 1
    return compared, changed


def compare(image):
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    call_opcode = next(i for i in range(OPCODE_COUNT) if encoder.opcode_name(i) == "CALL64pcrel32")
    writer = ModuleRelocationWriter(image, call_opcode)
    directory = StaticExceptionDirectoryProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    digest, totals, witnesses = hashlib.sha256(), Counter(), []
    for cc, shape, control in product(range(16), ("triangle", "diamond"), ("default", "dry_run", "zero_stack_limit")):
        probe = ProfiledConversionProbe(image)
        body = bytes((0x70 + cc, 4)) + bytes.fromhex("4889d090c3" if shape == "triangle" else "4889c8c34889d0c3")
        source, _, _, _ = probe.profile(decoder, registers, cs, 1, 0, "missing", 200_000, False,
                                        caller_entries=100_000, registered=(), taken_profile=(200_000, 20_001), callee_body=body)
        probe.inline(False)
        assert probe.clone_count == 1 and probe.regions(probe.functions[CALLER], 10, 2)["regions"] == 1
        converted = probe.run_conversion(shape, cc, control)
        cleanup = finish_driver(probe, converted)
        translated, placement = place_functions(probe, writer, encoder, shape)
        pe, code, image_hash, metadata = emit_image(probe, directory, translated, source, cs)
        caller_start = translated.positions[CALLER, 0]
        assert all(offset < caller_start for (fn, _), offset in translated.positions.items() if fn == CALLEE)
        caller_code = code[caller_start:]
        instructions = list(cs.disasm(caller_code, caller_start))
        installed = converted["installed"]
        assert sum(r.size for r in instructions) == len(caller_code)
        assert any(r.mnemonic.startswith("cmov") for r in instructions) == installed
        assert any(r.group(capstone.CS_GRP_JUMP) for r in instructions) == (not installed)
        compared, changed = check_execution(pe, translated.positions, cc, shape, installed)
        totals.update(images=1, converted_callers=installed, reachability_scans=cleanup["reachability_scan"],
                      retired_by_driver=len(cleanup["retired"]), empty_blocks_forwarded=placement["late_forwarded"][CALLER],
                      native_fixups=len(translated.fixups), source_metadata_lookups=len(source), emitted_unwind_rows=len(metadata.translated_rows),
                      metadata_alignment_bytes=metadata.padding,
                      execution_pairs=compared, differing_return_status_flags=changed)
        record = dict(condition=cc, shape=shape, control=control, installed=installed, cleanup=cleanup, placement=placement,
                      static_code=code.hex(), converted_section_rva=pe.sections[1].VirtualAddress, caller_section_offset=caller_start,
                      caller_size=len(caller_code), metadata_padding=metadata.padding, fixups=translated.fixups,
                      image_sha256=image_hash, executions=compared, flags_changed=changed)
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if cc == 5:
            witnesses.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, operand in ((0x36A13E, "0x29d280"), (0x36A14D, "0x29d5e0"),
                          (0x15A4AF, hex(METADATA_NEXT)), (0x15A4BA, hex(METADATA_NEXT)), (0x15A4C3, hex(METADATA_NEXT))):
        assert code[site].op_str == operand
    result = dict(sha256=REFERENCE_SHA256, ranges=ranges,
                  components=["profiled-region-conversion.json", "inlined-call-emission.json", "native-exception-directory.json"],
                  fixtures=["two constructed source functions with no input exception directory",
                            "original function objects from raw counts through conversion, cleanup, layout and final alignment",
                            "assembled block records and an empty source metadata index derived from the input PE",
                            "native section and exception directory writers with both source and translated RVAs executed in emulation"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
