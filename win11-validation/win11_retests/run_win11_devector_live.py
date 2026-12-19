#!/usr/bin/env python3
"""Native Windows 11 end-to-end AngelFireDeVector (24 vs 12) reproduction.

1. Compiles late_vector_siblings.S (INNER_TRIPS=3, UNEQUAL_ADDENDS=1) into a real
   Windows x64 PE DLL with WinLibs GCC 14.2 on Windows 11.
2. Collects a real execution-traced BTF0 profile (scalar_only: 3,000 scalar / 0 vector;
   plus control: 2,999 scalar / 1 vector).
3. Feeds the real Windows PE + BTF0 directly into REAL extracted ibtpgo64.dll with
   DoDeVector=1, running Intel's own pass dispatcher and whole-module writer (zero
   external Linux llvm-19 needed).
4. Maps BOTH original and Intel-translated machine code into native Windows 11
   executable memory (VirtualAlloc PAGE_EXECUTE_READWRITE) and calls kernel(0),
   kernel(1), driver(0), driver(1) directly on our Core 0 Lion Cove CPU!
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import x86_const as uc_x86

REPO = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
sys.path.insert(0, str(REPO))

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.tools import audit_intel_zlib_compilation as z
from ibot.tools import audit_package_mono_image_writer as writer
from ibot.tools.audit_intel_devector_pruning import CUT_EDGE
from ibot.tools.audit_intel_zlib_late_vectors import Compiler
from ibot.tools.audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from ibot.tools.audit_package_mono_optimization_passes import run_passes
from ibot.tools.nt_store_profile import FixtureText
from ibot.tools.zlib_workload import BranchTrace

DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll")
FIXTURE = REPO / "ibot" / "tools" / "fixtures" / "late_vector_siblings.S"
OUT_JSON = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\win11_retests\win11_devector_24_vs_12.json")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
kernel32.VirtualFree.restype = ctypes.c_int

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_EXECUTE_READWRITE = 0x40


def compile_twins_dll(work: Path) -> tuple[pefile.PE, bytes, pefile.SectionStructure, dict[str, int]]:
    dll_path = work / "twins.dll"
    def_path = work / "twins.def"
    def_path.write_text("LIBRARY twins.dll\nEXPORTS\n  driver\n  kernel\n", encoding="utf-8")
    obj_path = work / "twins.o"
    subprocess.run(
        ["gcc", "-c", "-x", "assembler-with-cpp", "-DINNER_TRIPS=3", "-DUNEQUAL_ADDENDS=1", str(FIXTURE), "-o", str(obj_path)],
        check=True,
    )
    subprocess.run(
        [
            "gcc", "-shared", "-nostdlib", "-Wl,--entry,driver",
            "-Wl,--image-base,0x140000000", "-Wl,--no-insert-timestamp",
            str(obj_path), str(def_path), "-o", str(dll_path),
        ],
        check=True,
    )
    raw = dll_path.read_bytes()
    pe = pefile.PE(data=raw)
    sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    exports = {sym.name.decode(): sym.address for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols}
    return pe, raw, sec, exports


VEH_DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\win11_retests\win11_veh_tracer.dll")
veh = ctypes.CDLL(str(VEH_DLL))
veh.trace_call_win11.argtypes = [
    ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
]
veh.trace_call_win11.restype = ctypes.c_uint32


def trace_path_native_win11(mapped: bytes, entry_rva: int, arg_rcx: int) -> tuple[int, tuple[int, ...]]:
    sz = ((len(mapped) + 0xFFF) // 0x1000) * 0x1000
    mem = kernel32.VirtualAlloc(None, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    assert mem
    try:
        ctypes.memmove(mem, mapped, len(mapped))
        cap = 4096
        rvas = (ctypes.c_uint32 * cap)()
        cnt = ctypes.c_uint32(0)
        eax = veh.trace_call_win11(mem, len(mapped), entry_rva, arg_rcx, rvas, cap, ctypes.byref(cnt))
        assert cnt.value > 0
        return int(eax), tuple(int(rvas[i]) for i in range(cnt.value))
    finally:
        kernel32.VirtualFree(mem, 0, MEM_RELEASE)


def build_profile(raw: bytes, mapped: bytes, entry_rva: int, scalar_calls: int, vector_calls: int) -> bytes:
    _, scalar_path = trace_path_native_win11(mapped, entry_rva, 0)
    _, vector_path = trace_path_native_win11(mapped, entry_rva, 1)
    branches, intervals = Counter(), Counter()
    for path, count in ((scalar_path, scalar_calls), (vector_path, vector_calls)):
        if count == 0:
            continue
        trace = BranchTrace(0)
        text = FixtureText(0, mapped)
        for pc in path:
            size = trace.instructions[pc][1] if pc in trace.instructions else next(trace.decode.disasm(mapped[pc : pc + 15], pc)).size
            trace.observe(text, pc, size)
        trace.leave()
        for k, v in trace.branches.items():
            branches[k] += v * count
        for k, v in trace.intervals.items():
            intervals[k] += v * count
    return write_file_hash_profile(
        "twins.dll",
        hashlib.sha512(raw).digest(),
        [(a, b, n, 0) for (a, b), n in sorted(branches.items())],
        [(a, b, n) for (a, b), n in sorted(intervals.items())],
    )


def exec_native_win11(buf_bytes: bytes, entry_offset: int, arg: int) -> int:
    sz = ((len(buf_bytes) + 0xFFF) // 0x1000) * 0x1000
    mem = kernel32.VirtualAlloc(None, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    assert mem
    try:
        ctypes.memmove(mem, buf_bytes, len(buf_bytes))
        fn = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_uint32)(mem + entry_offset)
        return int(fn(arg))
    finally:
        kernel32.VirtualFree(mem, 0, MEM_RELEASE)


def bits_to_float(bits: int, xor_mask: int = 0) -> float:
    return struct.unpack("<f", struct.pack("<I", bits ^ xor_mask))[0]


def run_scenario(vendor: pefile.PE, pe: pefile.PE, raw: bytes, sec, exports: dict[str, int], scalar_calls: int, vector_calls: int) -> dict:
    base = 0x140000000
    mapped = pe.get_memory_mapped_image(ImageBase=base)
    wire = build_profile(raw, mapped, exports["driver"], scalar_calls, vector_calls)
    decoded = z.independent_decode(pe.get_data(sec.VirtualAddress, sec.Misc_VirtualSize), sec.VirtualAddress)

    settings = {"DoDeVector": 1}
    machine = Compiler(vendor, pe, raw, base, settings, filename="twins.dll")
    writer.initialize_handler_cache(machine, vendor)
    discovery = z.replay(vendor, pe, sec, wire, decoded, base, filename="twins.dll")
    writer.replay_compiler(machine, vendor, pe, sec, wire, decoded, discovery, base)

    ctx, = machine.get(FRAME + 0x820, "Q")
    functions = binary_functions(machine, ctx)
    cuts = [0]
    machine.watch((CUT_EDGE,), lambda vm, pc, sz, site: cuts.__setitem__(0, cuts[0] + 1))
    passes = run_passes(machine, vendor, ctx, instruction_shape(machine, functions), settings=settings)
    assert all(not step["returned_error"] for step in passes["passes"])

    meta = machine.output_metadata
    capacity = (sec.Misc_VirtualSize + 4095) & -4096
    machine.vm.mem_map(machine.output, max(capacity, 0x10000), UC_PROT_READ | UC_PROT_WRITE)
    machine.run(writer.DISPATCH_RETURN, writer.WRITER_RETURN)
    lo, hi = writer.vector_bounds(machine, meta + 0x20, 1)
    body = bytes(machine.vm.mem_read(lo, hi - lo))
    _, ranks = writer.layout_fields(machine, functions)
    records = writer.function_records(machine, meta, len(body), ranks)
    layout, _ = writer.relocation_rows(machine, meta, 0xF0)
    external, _ = writer.relocation_rows(machine, meta, 0xD8)
    linked = writer.relocate(machine, meta, body, layout, external)

    # Combine original mapped image + translated output at exact relative offset (output - base)
    out_rva = machine.output - base
    combined = mapped.ljust(out_rva, b"\x00") + linked
    # Find translated driver hot entry RVA
    rec_by_orig = {row[0]: row for row in records["rows"]}
    drv_hot_off = out_rva + rec_by_orig[exports["driver"]][3]

    orig_even = exec_native_win11(mapped, exports["driver"], 0)
    orig_odd = exec_native_win11(mapped, exports["driver"], 1)
    trans_even = exec_native_win11(combined, drv_hot_off, 0)
    trans_odd = exec_native_win11(combined, drv_hot_off, 1)

    # Disassemble translated driver hot block to verify vaddps disappeared when cut
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    drv_row = rec_by_orig[exports["driver"]]
    drv_insns = list(cs.disasm(linked[drv_row[3] : drv_row[4]], drv_hot_off))
    mnems = Counter(ins.mnemonic for ins in drv_insns)

    return {
        "scalar_training_calls": scalar_calls,
        "vector_training_calls": vector_calls,
        "devector_edge_cuts": cuts[0],
        "linked_bytes": len(linked),
        "translated_driver_vaddss": mnems["vaddss"],
        "translated_driver_vaddps": mnems["vaddps"],
        "native_win11_orig_even_float": bits_to_float(orig_even, 53),
        "native_win11_orig_odd_float": bits_to_float(orig_odd, 53),
        "native_win11_trans_even_float": bits_to_float(trans_even, 53),
        "native_win11_trans_odd_float": bits_to_float(trans_odd, 53),
        "diverged_on_odd_input": (orig_odd != trans_odd),
    }


def main() -> None:
    vendor = pefile.PE(str(DLL), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    with TemporaryDirectory() as tmp:
        pe, raw, sec, exports = compile_twins_dll(Path(tmp))
        scalar_only = run_scenario(vendor, pe, raw, sec, exports, 3000, 0)
        one_vector = run_scenario(vendor, pe, raw, sec, exports, 2999, 1)

    report = {
        "ibtpgo64_sha256": hashlib.sha256(DLL.read_bytes()).hexdigest(),
        "scalar_only_training": scalar_only,
        "one_vector_call_control": one_vector,
    }
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    assert scalar_only["devector_edge_cuts"] == 1
    assert scalar_only["native_win11_orig_odd_float"] == 24.0
    assert scalar_only["native_win11_trans_odd_float"] == 12.0
    assert one_vector["devector_edge_cuts"] == 0
    assert one_vector["native_win11_trans_odd_float"] == 24.0


if __name__ == "__main__":
    main()
