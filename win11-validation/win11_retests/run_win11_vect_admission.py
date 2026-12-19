#!/usr/bin/env python3
"""Native Windows 11 AngelFireVect admission test against REAL extracted ibtpgo64.dll.

Compiles vectorizer_kernels.c (saxpy, three_calls, signature_control, twice) with
Windows 11 WinLibs GCC 14.2 across all 6 variants (HELPER_LOADS = 0, 15, 16, 17;
OMIT_DIVIDE = 1; and GCC -O3 auto-vectorized), traces real Windows 11 execution via
VEH single-stepping, and feeds the compiled Windows PE + BTF0 trace directly into
REAL extracted ibtpgo64.dll with DoVect = 1 (ZERO Linux llvm-19 needed!).
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as uc_x86

REPO = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
sys.path.insert(0, str(REPO))

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.tools import audit_intel_zlib_compilation as z
from ibot.tools import audit_package_mono_image_writer as writer
from ibot.tools.audit_intel_zlib_late_vectors import Compiler
from ibot.tools.audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from ibot.tools.audit_package_mono_optimization_passes import run_passes
from ibot.tools.nt_store_profile import FixtureText
from ibot.tools.zlib_workload import BranchTrace

DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll")
SRC = REPO / "ibot" / "tools" / "fixtures" / "vectorizer_kernels.c"
VEH_DLL = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\win11_retests\win11_veh_tracer.dll")
OUT_JSON = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\win11_retests\win11_vect_admission.json")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
kernel32.VirtualFree.restype = ctypes.c_int

veh = ctypes.CDLL(str(VEH_DLL))
veh.trace_call_win11.argtypes = [
    ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
]
veh.trace_call_win11.restype = ctypes.c_uint32

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_EXECUTE_READWRITE = 0x40

DRIVER_C = r"""
#include <stdint.h>
extern void saxpy(float *out, const float *in, unsigned count, float scale);
extern void three_calls(unsigned char *out, const float *in, unsigned count);
extern void signature_control(unsigned char *out, const float *in, unsigned count);

static float g_in[16] = {
    0.25f, 0.50f, 0.75f, 1.00f, 0.25f, 0.50f, 0.75f, 1.00f,
    0.25f, 0.50f, 0.75f, 1.00f, 0.25f, 0.50f, 0.75f, 1.00f
};
static float g_fout[16];
static unsigned char g_bout[16];

__attribute__((noipa))
uint32_t run_all(uint32_t n) {
    saxpy(g_fout, g_in, n, 1.5f);
    three_calls(g_bout, g_in, n);
    signature_control(g_bout, g_in, n);
    return (uint32_t)g_bout[0] + (uint32_t)(int)g_fout[0];
}
"""


def compile_variant(work: Path, loads: int, omit_divide: bool, auto_o3: bool):
    drv_c = work / "drv.c"
    drv_c.write_text(DRIVER_C, encoding="utf-8")
    def_f = work / "vk.def"
    def_f.write_text("LIBRARY vk.dll\nEXPORTS\n  run_all\n  saxpy\n  three_calls\n  signature_control\n", encoding="utf-8")
    opts = ["-O3"] if auto_o3 else ["-O2", "-fno-tree-vectorize"]
    k_obj = work / "kernels.o"
    d_obj = work / "drv.o"
    dll_out = work / "vk.dll"
    subprocess.run(
        ["gcc", *opts, "-mavx2", "-mfma", "-fno-stack-protector", "-fno-ident",
         f"-DHELPER_LOADS={loads}", f"-DOMIT_DIVIDE={int(omit_divide)}", "-c", str(SRC), "-o", str(k_obj)],
        check=True,
    )
    subprocess.run(
        ["gcc", "-O2", "-mavx2", "-mfma", "-fno-stack-protector", "-fno-ident", "-c", str(drv_c), "-o", str(d_obj)],
        check=True,
    )
    subprocess.run(
        ["gcc", "-shared", "-nostdlib", "-Wl,--entry,run_all", "-Wl,--image-base,0x140000000",
         "-Wl,--no-insert-timestamp", str(k_obj), str(d_obj), str(def_f), "-o", str(dll_out)],
        check=True,
    )
    raw = dll_out.read_bytes()
    pe = pefile.PE(data=raw)
    sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    exports = {sym.name.decode(): sym.address for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols}
    return pe, raw, sec, exports


def trace_native_win11(mapped: bytes, entry_rva: int, arg: int) -> tuple[int, tuple[int, ...]]:
    sz = ((len(mapped) + 0xFFF) // 0x1000) * 0x1000
    mem = kernel32.VirtualAlloc(None, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    assert mem
    try:
        ctypes.memmove(mem, mapped, len(mapped))
        cap = 65536
        rvas = (ctypes.c_uint32 * cap)()
        cnt = ctypes.c_uint32(0)
        eax = veh.trace_call_win11(mem, len(mapped), entry_rva, arg, rvas, cap, ctypes.byref(cnt))
        assert 0 < cnt.value < cap
        return int(eax), tuple(int(rvas[i]) for i in range(cnt.value))
    finally:
        kernel32.VirtualFree(mem, 0, MEM_RELEASE)


def run_variant(vendor: pefile.PE, work: Path, loads: int, omit_divide: bool, auto_o3: bool) -> dict:
    pe, raw, sec, exports = compile_variant(work, loads, omit_divide, auto_o3)
    base = 0x140000000
    mapped = pe.get_memory_mapped_image(ImageBase=base)

    # Trace real Windows 11 execution of all 3 kernels (n=16, scaled x5000 for hot profile)
    _, path = trace_native_win11(mapped, exports["run_all"], 16)
    trace = BranchTrace(0)
    text = FixtureText(0, mapped)
    for pc in path:
        size = trace.instructions[pc][1] if pc in trace.instructions else next(trace.decode.disasm(mapped[pc : pc + 15], pc)).size
        trace.observe(text, pc, size)
    trace.leave()
    scale = 5000
    wire = write_file_hash_profile(
        "vk.dll",
        hashlib.sha512(raw).digest(),
        [(a, b, n * scale, 0) for (a, b), n in sorted(trace.branches.items())],
        [(a, b, n * scale) for (a, b), n in sorted(trace.intervals.items())],
    )

    decoded = z.independent_decode(pe.get_data(sec.VirtualAddress, sec.Misc_VirtualSize), sec.VirtualAddress)
    settings = {"DoVect": 1, "DoInline": 0}
    machine = Compiler(vendor, pe, raw, base, settings, filename="vk.dll")
    writer.initialize_handler_cache(machine, vendor)
    discovery = z.replay(vendor, pe, sec, wire, decoded, base, filename="vk.dll")
    writer.replay_compiler(machine, vendor, pe, sec, wire, decoded, discovery, base)

    ctx, = machine.get(FRAME + 0x820, "Q")
    functions = binary_functions(machine, ctx)

    # Watch AngelFireVect's memory_bases gate (0x347a4a) and loop-selected collector verdict!
    base_gate_hits = []
    # 0x347a4a is right after checkMemoryBases returns AL (1=invariant, 0=reject)
    # 0x347a45 calls checkMemoryBases; let's also record AngelFireVect changed_function_rvas!
    machine.watch((0x347A4A,), lambda vm, pc, sz, site: base_gate_hits.append(int(vm.reg_read(uc_x86.UC_X86_REG_RAX) & 1)))

    passes = run_passes(machine, vendor, ctx, instruction_shape(machine, functions), settings=settings)
    vect_step = next(s for s in passes["passes"] if s["name"] == "AngelFireVect")
    rva_to_name = {v: k for k, v in exports.items()}
    changed_names = [rva_to_name.get(r, hex(r)) for r in vect_step["changed_function_rvas"]]

    return {
        "helper_loads": loads,
        "omit_divide": omit_divide,
        "gcc_o3_autovect": auto_o3,
        "traced_instructions_native_win11": len(path),
        "vect_pass_ran": True,
        "vect_returned_error": vect_step["returned_error"],
        "memory_bases_gate_hits": base_gate_hits,
        "changed_functions": changed_names,
        "saxpy_changed": "saxpy" in changed_names,
        "three_calls_changed": "three_calls" in changed_names,
        "signature_control_entered_filter": len(base_gate_hits) > 0,
    }


def main() -> None:
    vendor = pefile.PE(str(DLL), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    variants = [
        (0, False, False),
        (15, False, False),
        (16, False, False),
        (17, False, False),
        (16, True, False),
        (16, False, True),
    ]
    results = []
    with TemporaryDirectory() as tmp:
        for i, (loads, omit, auto) in enumerate(variants):
            sub = Path(tmp) / str(i)
            sub.mkdir()
            res = run_variant(vendor, sub, loads, omit, auto)
            results.append(res)
            print(f"variant {i} (loads={loads}, omit_div={omit}, O3={auto}): gate_hits={res['memory_bases_gate_hits']} changed={res['changed_functions']}")

    report = {
        "ibtpgo64_sha256": hashlib.sha256(DLL.read_bytes()).hexdigest(),
        "gcc_version": subprocess.check_output(["gcc", "-dumpfullversion"], text=True).strip(),
        "variants": results,
    }
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
