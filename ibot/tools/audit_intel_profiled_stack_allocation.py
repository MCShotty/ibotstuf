"""Compare a source allocation's Windows unwind code with the stack used by the converted caller."""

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

from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe
from .audit_intel_profiled_region_conversion import ProfiledConversionProbe
from .audit_intel_profiled_region_image import emit_image, finish_driver, place_functions
from .audit_intel_profiled_region_unwind import source_with_metadata
from .audit_intel_secondary_entry_layout import REGISTERS, STACK, STOP
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .profiled_plain_unwind import PlainUnwindWriter


def source_module(allocation, condition, shape):
    prefix = bytes.fromhex("4883ec") + bytes([allocation]) + bytes.fromhex("4889c84d39c8")
    suffix = bytes.fromhex("4883c4") + bytes([allocation]) + b"\xc3"
    call = b"\xe8" + struct.pack("<i", CALLEE - (CALLER + len(prefix) + 5))
    arm = "4889d090c3" if shape == "triangle" else "4889c8c34889d0c3"
    return {CALLEE: bytes([0x70 + condition, 4]) + bytes.fromhex(arm), CALLER: prefix + call + suffix}, len(prefix)


def allocation_record(pe, row, cs):
    begin, end, unwind = row
    header = pe.get_data(unwind, 8)
    assert header[:4] == bytes.fromhex("01040100") and header[4] == 4 and header[5] & 15 == 2
    described = ((header[5] >> 4) + 1) * 8
    code = pe.get_data(begin, end - begin)
    insns = {i.address: i for i in cs.disasm(code, 0)}
    assert sum(i.size for i in insns.values()) == len(code)
    assert insns[0].bytes == bytes([0x48, 0x83, 0xEC, described])
    epilogue, = (i.address for i in insns.values() if i.bytes == bytes([0x48, 0x83, 0xC4, described]))
    assert insns[epilogue + 4].mnemonic == "ret"
    # All other instructions lie after the prologue and outside the source ADD/RET epilogue.
    body = set(insns) - {0, epilogue, epilogue + 4}
    return described, insns, body


def check_stack(pe, row, cs, condition, shape, installed):
    entry, end, _ = row
    described, insns, body = allocation_record(pe, row, cs)
    # A caller that reserved shadow space before CALL enters this function eight bytes off the 16-byte boundary.
    entry_sp = STACK + 8
    stack = bytes((i * 73 + 19) & 255 for i in range(256)) + struct.pack("<Q", STOP) + bytes(range(32))
    depths, slot_deltas, results = {}, {}, []
    for base in BASES:
        vm = Uc(UC_ARCH_X86, UC_MODE_64)
        for section in pe.sections:
            if section.Characteristics & 0x20000000:
                vm.mem_map(base + section.VirtualAddress, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
                vm.mem_write(base + section.VirtualAddress, section.get_data())
        vm.mem_map(STACK - 0x1000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)

        def trace(vm, address, size, data):
            offset = address - base - entry
            rsp = vm.reg_read(x86.UC_X86_REG_RSP)
            assert depths.setdefault(offset, entry_sp - rsp) == entry_sp - rsp
            if offset in body:
                slot = rsp + described
                assert slot_deltas.setdefault(offset, slot - entry_sp) == slot - entry_sp
                word, = struct.unpack("<Q", vm.mem_read(slot, 8))
                assert (word == STOP) == (slot == entry_sp)

        vm.hook_add(UC_HOOK_CODE, trace, begin=base + entry, end=base + end - 1)
        for equal, bits in product((False, True), range(64)):
            flags = 0x202 | sum(((bits >> i) & 1) << bit for i, bit in enumerate((0, 2, 4, 6, 7, 11)))
            regs = {r: (base ^ (bits + 1) * i * 0x94D049BB133111EB) & ((1 << 64) - 1)
                    for i, r in enumerate(REGISTERS, 1)}
            regs[x86.UC_X86_REG_R9] = regs[x86.UC_X86_REG_R8] ^ int(not equal)
            for reg, value in regs.items():
                vm.reg_write(reg, value)
            vm.reg_write(x86.UC_X86_REG_RSP, entry_sp)
            vm.reg_write(x86.UC_X86_REG_EFLAGS, flags)
            vm.mem_write(entry_sp - 256, stack)
            vm.emu_start(base + entry, STOP, count=40)
            assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == entry_sp + 8
            taken = equal if condition == 4 else not equal
            returns_rcx = taken if shape == "triangle" else not taken
            result = vm.reg_read(x86.UC_X86_REG_RAX)
            assert result == regs[x86.UC_X86_REG_RCX if returns_rcx else x86.UC_X86_REG_RDX]
            assert all(vm.reg_read(r) == value for r, value in regs.items() if r != x86.UC_X86_REG_RAX)
            guard = 256 - described - 24
            assert vm.mem_read(entry_sp - 256, guard) == stack[:guard]
            assert vm.mem_read(entry_sp, len(stack) - 256) == stack[256:]
            results.append((result, vm.reg_read(x86.UC_X86_REG_EFLAGS)))
    assert set(depths) == set(insns) and set(slot_deltas) == body
    wrong = sorted(offset for offset, delta in slot_deltas.items() if delta)
    assert all(slot_deltas[offset] == -24 for offset in wrong)
    assert wrong == ([15, 19, 24, 29, 34, 39, 43, 44, 49, 53] if installed else [])
    return dict(described_allocation=described, code_size=end - entry, depths=sorted(depths.items()),
                return_slot_deltas=sorted(slot_deltas.items()), displaced_offsets=wrong), results


def compare(image):
    decoder, encoder = FunctionDiscoveryProbe(image), EmissionProbe(image)
    directory = StaticExceptionDirectoryProbe(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    cases = (("triangle", "default"), ("triangle", "dry_run"), ("diamond", "default"))
    for frame, cc, (shape, control) in product((40, 72, 120), (4, 5), cases):
        source, call_at = source_module(frame, cc, shape)
        header = bytes([1, 4, 1, 0, 4, ((frame // 8 - 1) << 4) | 2, 0, 0])
        layout, rows, _ = source_with_metadata(source, (CALLER,), caller_header=header)
        for base in BASES:
            assert decoder.discover(layout[0], base, True) == ((tuple(rows[0][:2]),), 12)
        probe = ProfiledConversionProbe(image)
        probe.profile(decoder, regs, cs, 1, 0, "missing", 200_000, False, caller_entries=100_000, registered=(),
                      taken_profile=(200_000, 20_001), source_module=(source, call_at))
        unwind = PlainUnwindWriter(probe, pefile.PE(data=bytes(layout[0])), layout[1])
        assert unwind.unwind_bytes == {CALLER: header}
        unwind.bind()
        probe.inline(False)
        assert probe.clone_count == 1 and probe.regions(probe.functions[CALLER], 10, 2)["regions"] == 1
        converted = probe.run_conversion(shape, cc, control, head_prefix=("SUB64ri8", "MOV64rr", "CMP64rr"))
        finish_driver(probe, converted)
        writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
        translated, _ = place_functions(probe, writer, encoder, shape)
        pe, _, image_hash, metadata = emit_image(probe, directory, translated, source, cs, source_layout=layout, unwind=unwind)
        original, = metadata.source_rows
        emitted, = metadata.translated_rows
        assert pe.get_data(original[2], 8) == pe.get_data(emitted[2], 8) == header
        installed = converted["installed"]
        before, plain_returns = check_stack(pe, original, cs, cc, shape, False)
        after, optimized_returns = check_stack(pe, emitted, cs, cc, shape, installed)
        assert plain_returns == optimized_returns and before["code_size"] == len(source[CALLER])
        totals.update(images=1, converted_callers=installed, source_rows=1, translated_rows=1,
                      original_directory_scans=2, copied_bytes=len(header), paired_returns_and_flags=len(plain_returns),
                      displaced_instruction_offsets=len(after["displaced_offsets"]))
        record = dict(allocation=frame, condition=cc, shape=shape, control=control, source_code=source[CALLER].hex(),
                      translated_code=pe.get_data(emitted[0], emitted[1] - emitted[0]).hex(), unwind_bytes=header.hex(),
                      source_row=original, translated_row=emitted, installed=installed, source=before, translated=after,
                      paired_returns_and_flags=len(plain_returns), file_sha256=image_hash)
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if cc == 5 and (frame == 40 or installed):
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
    image.parse_data_directories(directories=[5])
    result = dict(sha256=REFERENCE_SHA256, components=["profiled-region-unwind.json", "profiled-region-conversion.json"],
                  fixtures=["source caller with Windows shadow space, an explicit compare and one UWOP_ALLOC_SMALL",
                            "native source table scan followed by supplied plain-kind source metadata",
                            "source and translated callers executed with aligned call sites, both compare outcomes and two PE bases",
                            "body return slot checked against the saved return address using the serialized allocation opcode"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
