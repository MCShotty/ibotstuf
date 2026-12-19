#!/usr/bin/env python3
"""Native Windows 11 C:\\Windows\\System32\\ntdll.dll RtlVirtualUnwind verification.

Tests REAL Microsoft Windows 11 ntdll!RtlAddFunctionTable, RtlLookupFunctionEntry,
and RtlVirtualUnwind (zero Wine) on:
  Part A: Real ibtpgo64.dll-emitted .pdata/.xdata + 0x21 UNW_FLAG_CHAININFO .cold
          records in our translated zlib1.dll (11,910 & 11,911 linked outputs),
          executing each function's actual emitted prologue instructions in Unicorn
          to produce the authentic stack frame before unwinding every prologue,
          hot-body (non-epilogue), and chained .cold instruction boundary with
          real Windows 11 ntdll.dll!
  Part B: GSWriter co-translated SEH handler + UNW_FLAG_EHANDLER + 0x21 chained
          .cold fragment + 5-byte E9 entry-thunk matrix directly against real
          Windows 11 ntdll.dll!
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import platform
import struct
import sys
from pathlib import Path

import capstone
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc
from unicorn import x86_const as uc_x86

REPO = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
sys.path.insert(0, str(REPO))
from ibot.reference.pdata_unwind_index import UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UWOP_ALLOC_SMALL, UWOP_PUSH_NONVOL, UWOP_SAVE_XMM128
from ibot.reference.seh_handler_unwind import (
    GPR_INDEX,
    NONVOLATILE_GPRS,
    NONVOLATILE_XMMS,
    RuntimeFunctionEntry,
    encode_amd64_unwind_info,
    synthesize_gswriter_handler_binding,
)

BASE_DIR = Path(r"C:\Users\23j20\Downloads\iBOT Article")
HELPER_DLL = BASE_DIR / "work" / "win11_retests" / "win11_ntdll_unwind_helper.dll"
REGEN_DIR = BASE_DIR / "work" / "runtime_bench" / "regenerated_evidence"
OUT_JSON = BASE_DIR / "work" / "win11_retests" / "win11_native_ntdll_unwind.json"

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
kernel32.VirtualAlloc.restype = ctypes.c_void_p
kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
kernel32.VirtualFree.restype = ctypes.c_int

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
UNW_FLAG_NHANDLER = 0
UNW_FLAG_EHANDLER_TYPE = 1


class UnwindCheckResult(ctypes.Structure):
    _fields_ = [
        ("rsp", ctypes.c_uint64),
        ("rip", ctypes.c_uint64),
        ("rbx", ctypes.c_uint64),
        ("rbp", ctypes.c_uint64),
        ("rsi", ctypes.c_uint64),
        ("rdi", ctypes.c_uint64),
        ("r12", ctypes.c_uint64),
        ("r13", ctypes.c_uint64),
        ("r14", ctypes.c_uint64),
        ("r15", ctypes.c_uint64),
        ("xmm", (ctypes.c_uint8 * 16) * 10),
        ("handler_va", ctypes.c_uint64),
        ("establisher_frame", ctypes.c_uint64),
        ("found_rf", ctypes.c_uint32),
        ("rf_begin", ctypes.c_uint32),
        ("rf_end", ctypes.c_uint32),
        ("rf_unwind", ctypes.c_uint32),
    ]


helper = ctypes.CDLL(str(HELPER_DLL))
helper.run_ntdll_virtual_unwind.argtypes = [
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.c_uint32,
    ctypes.POINTER(UnwindCheckResult),
    ctypes.POINTER(UnwindCheckResult),
]
helper.run_ntdll_virtual_unwind.restype = ctypes.c_int
helper.register_func_table.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64]
helper.register_func_table.restype = ctypes.c_int
helper.unregister_func_table.argtypes = [ctypes.c_void_p]
helper.unregister_func_table.restype = ctypes.c_int


def make_sentinel_regs(caller_rsp: int, caller_rip: int) -> UnwindCheckResult:
    r = UnwindCheckResult()
    r.rsp = caller_rsp
    r.rip = caller_rip
    r.rbx = 0x1111222233334444
    r.rbp = 0x2222333344445555
    r.rsi = 0x3333444455556666
    r.rdi = 0x4444555566667777
    r.r12 = 0x5555666677778888
    r.r13 = 0x6666777788889999
    r.r14 = 0x777788889999AAAA
    r.r15 = 0x88889999AAAABBBB
    for i in range(10):
        val = bytes((0x60 + i * 16 + j) & 0xFF for j in range(16))
        for j in range(16):
            r.xmm[i][j] = val[j]
    return r


def compare_20_regs(got: UnwindCheckResult, exp: UnwindCheckResult) -> list[str]:
    diffs = []
    for name in ("rsp", "rip", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"):
        if getattr(got, name) != getattr(exp, name):
            diffs.append(f"{name.upper()}:{getattr(got, name):#x}!={getattr(exp, name):#x}")
    for i in range(10):
        gb = bytes(got.xmm[i])
        eb = bytes(exp.xmm[i])
        if gb != eb:
            diffs.append(f"XMM{i+6}:{gb.hex()}!={eb.hex()}")
    return diffs


def clobber_regs(base: UnwindCheckResult, saved_gprs: set[str], saved_xmms: set[int]) -> UnwindCheckResult:
    c = UnwindCheckResult()
    ctypes.memmove(ctypes.byref(c), ctypes.byref(base), ctypes.sizeof(UnwindCheckResult))
    for name in saved_gprs:
        setattr(c, name.lower(), 0xDEAD000000000000 ^ hash(name) & 0xFFFF)
    for xi in saved_xmms:
        for j in range(16):
            c.xmm[xi - 6][j] = (0xA0 + xi + j) & 0xFF
    return c


def step_real_prologue_unicorn(code_bytes: bytes, prolog_size: int, caller_rsp: int, caller_rip: int, sentinel: UnwindCheckResult):
    """Execute the actual x86-64 prologue bytes emitted by ibtpgo64.dll on a clean stack
    so the stack frame is generated by real machine instructions (NOT from UNWIND_INFO!)."""
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(cs.disasm(code_bytes[:prolog_size], 0))
    # Verify prologue instructions cover exact prolog_size bytes
    covered = sum(ins.size for ins in insns)
    assert covered == prolog_size, f"Prologue decode mismatch: {covered} != {prolog_size}"

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    code_base = 0x100000
    stack_base = 0x200000
    stack_size = 0x10000
    uc.mem_map(code_base, 0x10000, UC_PROT_ALL)
    uc.mem_map(stack_base, stack_size, UC_PROT_ALL)
    uc.mem_write(code_base, code_bytes[: max(prolog_size, 16)])

    # Place caller return address at [entry_rsp] = caller_rsp - 8
    entry_rsp_off = 0x8000
    uc_entry_rsp = stack_base + entry_rsp_off
    uc.mem_write(uc_entry_rsp, struct.pack("<Q", caller_rip))

    uc.reg_write(uc_x86.UC_X86_REG_RSP, uc_entry_rsp)
    uc.reg_write(uc_x86.UC_X86_REG_RBX, sentinel.rbx)
    uc.reg_write(uc_x86.UC_X86_REG_RBP, sentinel.rbp)
    uc.reg_write(uc_x86.UC_X86_REG_RSI, sentinel.rsi)
    uc.reg_write(uc_x86.UC_X86_REG_RDI, sentinel.rdi)
    uc.reg_write(uc_x86.UC_X86_REG_R12, sentinel.r12)
    uc.reg_write(uc_x86.UC_X86_REG_R13, sentinel.r13)
    uc.reg_write(uc_x86.UC_X86_REG_R14, sentinel.r14)
    uc.reg_write(uc_x86.UC_X86_REG_R15, sentinel.r15)
    xmm_regs = [
        uc_x86.UC_X86_REG_XMM6, uc_x86.UC_X86_REG_XMM7, uc_x86.UC_X86_REG_XMM8,
        uc_x86.UC_X86_REG_XMM9, uc_x86.UC_X86_REG_XMM10, uc_x86.UC_X86_REG_XMM11,
        uc_x86.UC_X86_REG_XMM12, uc_x86.UC_X86_REG_XMM13, uc_x86.UC_X86_REG_XMM14,
        uc_x86.UC_X86_REG_XMM15,
    ]
    for i, xr in enumerate(xmm_regs):
        uc.reg_write(xr, int.from_bytes(bytes(sentinel.xmm[i]), "little"))

    snapshots = []
    # Snapshot at offset 0 (before any prologue instruction)
    snapshots.append((0, 0, bytes(uc.mem_read(stack_base, stack_size))))

    pc = code_base
    for ins in insns:
        uc.emu_start(pc, pc + ins.size)
        pc += ins.size
        cur_rsp = uc.reg_read(uc_x86.UC_X86_REG_RSP)
        rsp_delta = uc_entry_rsp - cur_rsp
        snapshots.append((pc - code_base, rsp_delta, bytes(uc.mem_read(stack_base, stack_size))))

    return snapshots, entry_rsp_off


def is_epilogue_or_after_pop(insns: list[capstone.CsInsn]) -> set[int]:
    """Identify instruction addresses inside or after epilogue pops/add rsp so post-prologue
    body checks only test live-frame instruction boundaries (where the full frame is intact).
    In Windows x64, epilogues tear down RSP/pops right before ret/jmp tail-call."""
    epilogue_addrs = set()
    # Mark contiguous epilogue windows ending at ret / jmp (tail)
    n = len(insns)
    for i, ins in enumerate(insns):
        if ins.mnemonic == "ret":
            epilogue_addrs.add(ins.address)
            j = i - 1
            while j >= 0:
                m = insns[j].mnemonic
                op = insns[j].op_str
                if m in ("pop", "vzeroupper") or (m == "add" and op.startswith("rsp,")) or (m in ("movaps", "movdqa", "vmovaps") and "[rsp" in op and not op.startswith("[rsp")) or (m == "lea" and op.startswith("rsp,")):
                    epilogue_addrs.add(insns[j].address)
                    j -= 1
                else:
                    break
        elif ins.mnemonic in ("pop",) or (ins.mnemonic == "add" and ins.op_str.startswith("rsp,")):
            # Tail-call epilogue: mark from here through next jmp/ret within 12 insns
            epilogue_addrs.add(ins.address)
            for k in range(i + 1, min(n, i + 12)):
                epilogue_addrs.add(insns[k].address)
                if insns[k].mnemonic in ("ret", "jmp"):
                    break
    return epilogue_addrs


def verify_real_intel_zlib(label: str, bin_path: Path, rec_path: Path) -> dict:
    raw = bin_path.read_bytes()
    rows = json.loads(rec_path.read_text(encoding="utf-8"))
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    img_size = ((len(raw) + 0xFFF) // 0x1000) * 0x1000
    img_mem = kernel32.VirtualAlloc(None, img_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    stack_size = 0x10000
    stack_mem = kernel32.VirtualAlloc(None, stack_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    assert img_mem and stack_mem

    try:
        ctypes.memmove(img_mem, raw, len(raw))
        # Collect all real ibtpgo64.dll-emitted RUNTIME_FUNCTION records
        rf_list = []
        fn_meta = []
        for idx, r in enumerate(rows):
            orig, elig, tag, h0, h1, c0, c1, a0, a1, t0, t1, hu0, hu1, cu0, cu1 = r
            if hu1 > hu0:
                b, e, u = struct.unpack_from("<3I", raw, hu0)
                rf_list.append((b, e, u))
                cold_rf = None
                if cu1 > cu0:
                    cb, ce, cu = struct.unpack_from("<3I", raw, cu0)
                    rf_list.append((cb, ce, cu))
                    cold_rf = (cb, ce, cu)
                fn_meta.append((idx, orig, (b, e, u), cold_rf))

        # Sort RUNTIME_FUNCTION table by BeginAddress (required by Windows RtlAddFunctionTable)
        rf_list.sort(key=lambda x: x[0])
        rf_bytes = b"".join(struct.pack("<3I", *rf) for rf in rf_list)
        rf_buf = ctypes.create_string_buffer(rf_bytes, len(rf_bytes))
        ok = helper.register_func_table(ctypes.byref(rf_buf), len(rf_list), img_mem)
        assert ok == 1, "RtlAddFunctionTable failed"

        prologue_checks = 0
        hot_body_checks = 0
        cold_fragment_checks = 0
        differences = 0
        diff_samples = []

        try:
            for idx, orig, (hb, he, hu), cold_rf in fn_meta:
                prolog_size = raw[hu + 1]
                caller_rip = 0x7FFE00001234 + idx * 0x100
                entry_rsp_off = 0x8000
                caller_rsp = stack_mem + entry_rsp_off + 8
                sentinel = make_sentinel_regs(caller_rsp, caller_rip)

                # Step REAL emitted machine-code prologue bytes in Unicorn!
                snapshots, _ = step_real_prologue_unicorn(raw[hb:he], prolog_size, caller_rsp, caller_rip, sentinel)

                # 1) Check EVERY prologue instruction boundary (0 .. prolog_size) with real Windows 11 ntdll!
                for off, rsp_delta, stk_bytes in snapshots:
                    ctypes.memmove(stack_mem, stk_bytes, stack_size)
                    # Only clobber regs whose push/save has already completed? Even safer:
                    # keep sentinel in regs at prologue entry, and at full prologue (off == prolog_size)
                    # verify full clobbering of all saved regs below!
                    in_r = UnwindCheckResult()
                    ctypes.memmove(ctypes.byref(in_r), ctypes.byref(sentinel), ctypes.sizeof(UnwindCheckResult))
                    in_r.rsp = stack_mem + entry_rsp_off - rsp_delta
                    in_r.rip = img_mem + hb + off
                    out_r = UnwindCheckResult()
                    found = helper.run_ntdll_virtual_unwind(img_mem, in_r.rip, UNW_FLAG_NHANDLER, ctypes.byref(in_r), ctypes.byref(out_r))
                    assert found == 1
                    d = compare_20_regs(out_r, sentinel)
                    prologue_checks += 1
                    if d:
                        differences += len(d)
                        if len(diff_samples) < 10:
                            diff_samples.append((label, hex(orig), f"pro+{off}", d))

                # Full post-prologue stack frame from executing the real prologue!
                full_off, full_delta, full_stk = snapshots[-1]
                assert full_off == prolog_size
                ctypes.memmove(stack_mem, full_stk, stack_size)

                # Detect which non-volatile registers were genuinely saved by executing the prologue
                pro_insns = list(cs.disasm(raw[hb : hb + prolog_size], 0))
                saved_gprs = set()
                saved_xmms = set()
                for pi in pro_insns:
                    if pi.mnemonic == "push" and pi.op_str.upper() in NONVOLATILE_GPRS:
                        saved_gprs.add(pi.op_str.upper())
                    elif pi.mnemonic in ("movaps", "movups", "movdqa", "vmovaps") and "xmm" in pi.op_str:
                        parts = [x.strip() for x in pi.op_str.split(",")]
                        if len(parts) == 2 and parts[1].startswith("xmm"):
                            xn = int(parts[1][3:])
                            if 6 <= xn <= 15:
                                saved_xmms.add(xn)

                clob = clobber_regs(sentinel, saved_gprs, saved_xmms)
                clob.rsp = stack_mem + entry_rsp_off - full_delta

                # 2) Check EVERY non-epilogue hot body instruction boundary with real Windows 11 ntdll!
                hot_insns = list(cs.disasm(raw[hb:he], hb))
                epi_hot = is_epilogue_or_after_pop(hot_insns)
                for ins in hot_insns:
                    if ins.address < hb + prolog_size or ins.address in epi_hot:
                        continue
                    clob.rip = img_mem + ins.address
                    out_r = UnwindCheckResult()
                    found = helper.run_ntdll_virtual_unwind(img_mem, clob.rip, UNW_FLAG_NHANDLER, ctypes.byref(clob), ctypes.byref(out_r))
                    assert found == 1 and out_r.rf_begin == hb and out_r.rf_end == he
                    d = compare_20_regs(out_r, sentinel)
                    hot_body_checks += 1
                    if d:
                        differences += len(d)
                        if len(diff_samples) < 10:
                            diff_samples.append((label, hex(orig), f"hot+{ins.address - hb}", d))

                # 3) Check EVERY non-epilogue chained .cold fragment instruction boundary with real Windows 11 ntdll!
                if cold_rf is not None:
                    cb, ce, cu = cold_rf
                    assert raw[cu] == 0x21, f"Expected 0x21 UNW_FLAG_CHAININFO, got {raw[cu]:#x}"
                    cold_insns = list(cs.disasm(raw[cb:ce], cb))
                    epi_cold = is_epilogue_or_after_pop(cold_insns)
                    for ins in cold_insns:
                        if ins.address in epi_cold:
                            continue
                        clob.rip = img_mem + ins.address
                        out_r = UnwindCheckResult()
                        found = helper.run_ntdll_virtual_unwind(img_mem, clob.rip, UNW_FLAG_NHANDLER, ctypes.byref(clob), ctypes.byref(out_r))
                        assert found == 1 and out_r.rf_begin == cb and out_r.rf_end == ce
                        d = compare_20_regs(out_r, sentinel)
                        cold_fragment_checks += 1
                        if d:
                            differences += len(d)
                            if len(diff_samples) < 10:
                                diff_samples.append((label, hex(orig), f"cold+{ins.address - cb}", d))
        finally:
            helper.unregister_func_table(ctypes.byref(rf_buf))
    finally:
        kernel32.VirtualFree(img_mem, 0, MEM_RELEASE)
        kernel32.VirtualFree(stack_mem, 0, MEM_RELEASE)

    return {
        "image": label,
        "runtime_functions_registered": len(rf_list),
        "hot_functions": len(fn_meta),
        "chained_cold_fragments": sum(1 for x in fn_meta if x[3] is not None),
        "prologue_boundary_checks": prologue_checks,
        "hot_body_boundary_checks": hot_body_checks,
        "cold_fragment_boundary_checks": cold_fragment_checks,
        "total_boundary_checks": prologue_checks + hot_body_checks + cold_fragment_checks,
        "registers_per_check": 20,
        "differences": differences,
        "diff_samples": diff_samples,
    }


def verify_gswriter_seh_matrix_native_ntdll() -> dict:
    """Run the 12-configuration GSWriter co-translated SEH handler + UNW_FLAG_EHANDLER +
    0x21 UNW_FLAG_CHAININFO .cold fragment + E9 entry-thunk matrix directly through
    REAL Windows 11 C:\\Windows\\System32\\ntdll.dll!RtlVirtualUnwind."""
    profiles = (
        ("mixed", (0x100, 0x160), (0x400, 0x450)),
        ("even", (0x120, 0x170), None),
        ("odd", (0x140, 0x190), (0x480, 0x4C0)),
    )
    modes = ("runtime", "staticbt")
    alloc_runs = 2  # Two distinct OS-allocated virtual bases (ASLR)

    dispatches_verified = 0
    entry_thunk_checks = 0
    hot_body_checks = 0
    cold_checks = 0
    differences = 0
    bases_used = []

    stack_size = 0x10000
    stack_mem = kernel32.VirtualAlloc(None, stack_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    assert stack_mem

    try:
        img_mems = [
            kernel32.VirtualAlloc(None, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
            for _ in range(alloc_runs)
        ]
        assert all(img_mems) and len(set(img_mems)) == alloc_runs
        bases_used = [hex(m) for m in img_mems]
        try:
            for img_mem in img_mems:
                for _prof_name, hot_span, cold_span in profiles:
                    for mode in modes:
                        is_static = mode == "staticbt"
                        mapped = bytearray(0x4000)
                        source_handler_rva = 0x1200
                        bridge_hot_rva = 0x2000
                        handler_hot_rva = 0x2000 + hot_span[0]
                        handler_hot_end = 0x2000 + hot_span[1]

                        binding = synthesize_gswriter_handler_binding(
                            image_base=img_mem,
                            source_handler_rva=source_handler_rva,
                            handler_translated=True,
                            translated_handler_hot_rva=handler_hot_rva,
                            static_bt=is_static,
                        )
                        assert binding.stub_elided and binding.unwind_handler_rva == handler_hot_rva
                        mapped[source_handler_rva : source_handler_rva + 5] = binding.source_entry_thunk_bytes

                        # Fill non-epilogue NOPs in hot & cold bodies so ntdll sees valid code (no false epilogue match)
                        for off in range(bridge_hot_rva, bridge_hot_rva + 0x40):
                            mapped[off] = 0x90
                        for off in range(handler_hot_rva, handler_hot_end):
                            mapped[off] = 0x90
                        if cold_span is not None:
                            for off in range(0x2000 + cold_span[0], 0x2000 + cold_span[1]):
                                mapped[off] = 0x90

                        handler_u_rva = 0x3000
                        handler_u_bytes = encode_amd64_unwind_info(
                            version=1,
                            flags=0,
                            prolog_size=20,
                            unwind_codes=(
                                (20, UWOP_SAVE_XMM128, 15, (1,)),
                                (15, UWOP_SAVE_XMM128, 6, (0,)),
                                (10, UWOP_ALLOC_SMALL, 7, ()),
                                (6, UWOP_PUSH_NONVOL, GPR_INDEX["RDI"], ()),
                                (4, UWOP_PUSH_NONVOL, GPR_INDEX["RSI"], ()),
                                (2, UWOP_PUSH_NONVOL, GPR_INDEX["RBX"], ()),
                            ),
                        )
                        mapped[handler_u_rva : handler_u_rva + len(handler_u_bytes)] = handler_u_bytes
                        root_rf = RuntimeFunctionEntry(handler_hot_rva, handler_hot_end, handler_u_rva)

                        bridge_u_rva = 0x3100
                        bridge_u_bytes = encode_amd64_unwind_info(
                            version=1,
                            flags=UNW_FLAG_EHANDLER,
                            prolog_size=4,
                            unwind_codes=((4, UWOP_ALLOC_SMALL, 4, ()),),
                            handler_rva=binding.unwind_handler_rva,
                        )
                        mapped[bridge_u_rva : bridge_u_rva + len(bridge_u_bytes)] = bridge_u_bytes
                        bridge_rf = RuntimeFunctionEntry(bridge_hot_rva, bridge_hot_rva + 0x40, bridge_u_rva)

                        fn_table = [bridge_rf, root_rf]
                        if cold_span is not None:
                            cold_u_rva = 0x3200
                            cold_u_bytes = encode_amd64_unwind_info(
                                version=1,
                                flags=UNW_FLAG_CHAININFO,
                                prolog_size=0,
                                chained_parent=root_rf,
                            )
                            mapped[cold_u_rva : cold_u_rva + len(cold_u_bytes)] = cold_u_bytes
                            fn_table.append(RuntimeFunctionEntry(0x2000 + cold_span[0], 0x2000 + cold_span[1], cold_u_rva))

                        fn_table.sort(key=lambda r: r.begin_rva)
                        ctypes.memmove(img_mem, bytes(mapped), len(mapped))
                        rf_bytes = b"".join(struct.pack("<3I", r.begin_rva, r.end_rva, r.unwind_rva) for r in fn_table)
                        rf_buf = ctypes.create_string_buffer(rf_bytes, len(rf_bytes))
                        assert helper.register_func_table(ctypes.byref(rf_buf), len(fn_table), img_mem) == 1

                        try:
                            caller_rsp = stack_mem + 0x8100
                            caller_rip = img_mem + 0x1055
                            sentinel = make_sentinel_regs(caller_rsp, caller_rip)

                            # Build stack for bridge (alloc 40B + return RIP)
                            stk = bytearray(stack_size)
                            struct.pack_into("<Q", stk, 0x8100 - 8, caller_rip)
                            ctypes.memmove(stack_mem, bytes(stk), stack_size)

                            bridge_in = UnwindCheckResult()
                            ctypes.memmove(ctypes.byref(bridge_in), ctypes.byref(sentinel), ctypes.sizeof(UnwindCheckResult))
                            bridge_in.rsp = caller_rsp - 8 - 40
                            bridge_in.rip = img_mem + bridge_hot_rva + 12
                            bridge_out = UnwindCheckResult()
                            found = helper.run_ntdll_virtual_unwind(
                                img_mem, bridge_in.rip, UNW_FLAG_EHANDLER_TYPE, ctypes.byref(bridge_in), ctypes.byref(bridge_out)
                            )
                            assert found == 1
                            assert bridge_out.handler_va == img_mem + handler_hot_rva, (
                                f"Handler mismatch: {bridge_out.handler_va:#x} != {img_mem + handler_hot_rva:#x}"
                            )
                            differences += len(compare_20_regs(bridge_out, sentinel))
                            dispatches_verified += 1

                            # Entry-thunk boundaries (no RUNTIME_FUNCTION entry -> leaf unwind pops [RSP])
                            for thunk_off in (0, 1, 2, 4):
                                th_in = UnwindCheckResult()
                                ctypes.memmove(ctypes.byref(th_in), ctypes.byref(sentinel), ctypes.sizeof(UnwindCheckResult))
                                th_in.rsp = caller_rsp - 8
                                th_in.rip = img_mem + source_handler_rva + thunk_off
                                th_out = UnwindCheckResult()
                                found = helper.run_ntdll_virtual_unwind(
                                    img_mem, th_in.rip, UNW_FLAG_NHANDLER, ctypes.byref(th_in), ctypes.byref(th_out)
                                )
                                assert found == 0
                                differences += len(compare_20_regs(th_out, sentinel))
                                entry_thunk_checks += 1

                            # Build full handler stack frame (push RBX, RSI, RDI; sub rsp, 64; save XMM6@0, XMM15@16)
                            full_rsp_off = 0x8100 - 8 - 24 - 64
                            struct.pack_into("<Q", stk, 0x8100 - 8, caller_rip)
                            struct.pack_into("<Q", stk, 0x8100 - 16, sentinel.rbx)
                            struct.pack_into("<Q", stk, 0x8100 - 24, sentinel.rsi)
                            struct.pack_into("<Q", stk, 0x8100 - 32, sentinel.rdi)
                            stk[full_rsp_off : full_rsp_off + 16] = bytes(sentinel.xmm[0])
                            stk[full_rsp_off + 16 : full_rsp_off + 32] = bytes(sentinel.xmm[9])
                            ctypes.memmove(stack_mem, bytes(stk), stack_size)

                            clob = clobber_regs(sentinel, {"RBX", "RSI", "RDI"}, {6, 15})
                            clob.rsp = stack_mem + full_rsp_off

                            # Walk EVERY hot body byte boundary past prologue
                            for body_rva in range(handler_hot_rva + 20, handler_hot_end):
                                clob.rip = img_mem + body_rva
                                out_r = UnwindCheckResult()
                                found = helper.run_ntdll_virtual_unwind(
                                    img_mem, clob.rip, UNW_FLAG_NHANDLER, ctypes.byref(clob), ctypes.byref(out_r)
                                )
                                assert found == 1 and out_r.rf_begin == handler_hot_rva
                                differences += len(compare_20_regs(out_r, sentinel))
                                hot_body_checks += 1

                            # Walk EVERY chained .cold fragment byte boundary
                            if cold_span is not None:
                                for cold_rva in range(0x2000 + cold_span[0], 0x2000 + cold_span[1]):
                                    clob.rip = img_mem + cold_rva
                                    out_r = UnwindCheckResult()
                                    found = helper.run_ntdll_virtual_unwind(
                                        img_mem, clob.rip, UNW_FLAG_NHANDLER, ctypes.byref(clob), ctypes.byref(out_r)
                                    )
                                    assert found == 1 and out_r.rf_begin == 0x2000 + cold_span[0]
                                    differences += len(compare_20_regs(out_r, sentinel))
                                    cold_checks += 1
                        finally:
                            helper.unregister_func_table(ctypes.byref(rf_buf))
        finally:
            for m in img_mems:
                kernel32.VirtualFree(m, 0, MEM_RELEASE)
    finally:
        kernel32.VirtualFree(stack_mem, 0, MEM_RELEASE)

    return {
        "configs": len(profiles) * len(modes) * alloc_runs,
        "bases_used": bases_used,
        "ehandler_direct_dispatches_verified": dispatches_verified,
        "entry_thunk_checks": entry_thunk_checks,
        "hot_body_checks": hot_body_checks,
        "cold_fragment_checks": cold_checks,
        "total_boundary_checks": entry_thunk_checks + hot_body_checks + cold_checks,
        "registers_per_check": 20,
        "differences": differences,
    }


def main() -> None:
    ntdll_path = Path(r"C:\Windows\System32\ntdll.dll")
    ntdll_sha = hashlib.sha256(ntdll_path.read_bytes()).hexdigest()

    zlib_11910 = verify_real_intel_zlib(
        "zlib_intel_11910",
        REGEN_DIR / "zlib_intel_11910_linked.bin",
        REGEN_DIR / "zlib_intel_11910_records.json",
    )
    zlib_11911 = verify_real_intel_zlib(
        "zlib_intel_11911",
        REGEN_DIR / "zlib_intel_11911_linked.bin",
        REGEN_DIR / "zlib_intel_11911_records.json",
    )
    seh_matrix = verify_gswriter_seh_matrix_native_ntdll()

    report = {
        "os": platform.platform(),
        "ntdll_path": str(ntdll_path),
        "ntdll_sha256": ntdll_sha,
        "real_intel_zlib_11910": zlib_11910,
        "real_intel_zlib_11911": zlib_11911,
        "gswriter_seh_handler_matrix": seh_matrix,
        "grand_total_boundary_checks": (
            zlib_11910["total_boundary_checks"]
            + zlib_11911["total_boundary_checks"]
            + seh_matrix["total_boundary_checks"]
        ),
        "grand_total_differences": (
            zlib_11910["differences"]
            + zlib_11911["differences"]
            + seh_matrix["differences"]
        ),
    }
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    assert report["grand_total_differences"] == 0, f"Found {report['grand_total_differences']} unwind register diffs!"


if __name__ == "__main__":
    main()
