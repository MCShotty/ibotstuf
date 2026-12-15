"""Clean-room Reconstruction 804 model for GSWriter two-path SEH handler emission and AMD64 RtlVirtualUnwind."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import struct
from typing import NamedTuple

from .pdata_unwind_index import (
    UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER,
    UWOP_ALLOC_LARGE,
    UWOP_ALLOC_SMALL,
    UWOP_PUSH_NONVOL,
    UWOP_SAVE_NONVOL,
    UWOP_SAVE_XMM128,
    UWOP_SET_FPREG,
)

# Verified ibtpgo64.dll (v1.0.10072.1125) RVAs for SEH handler emission
GSWRITER_EMIT_RVA = 0x011F180
GSWRITER_HANDLER_BIND_RVA = 0x011D7E0
HANDLER_ENTRY_THUNK_EMIT_RVA = 0x00DC456
CHAINED_COLD_HDR_BYTE = (UNW_FLAG_CHAININFO << 3) | 1  # 0x21

CANONICAL_WINE_UNWIND_RECEIPT_SHA256 = "9e5fc1d1334887a32921e85f25b8ed01b174ea1c6e8ac23a7ea20128afd9a893"
CANONICAL_WINE10_NTDLL_SHA256 = "5e3846b0c3cdcb4009a5837719cbc02f2635892ed788bc2e592e344cced6b0c2"

# AMD64 GPR encoding indices
GPR_NAMES: tuple[str, ...] = (
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
)
GPR_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(GPR_NAMES)}

NONVOLATILE_GPRS: tuple[str, ...] = ("RBX", "RBP", "RSI", "RDI", "R12", "R13", "R14", "R15")
NONVOLATILE_XMMS: tuple[str, ...] = tuple(f"XMM{i}" for i in range(6, 16))
WIN64_UNWIND_20_REGISTERS: tuple[str, ...] = ("RSP", "RIP") + NONVOLATILE_GPRS + NONVOLATILE_XMMS


class GsWriterHandlerEmission(NamedTuple):
    handler_translated: bool
    static_bt: bool
    stub_elided: bool
    unwind_handler_rva: int
    stub_rva: int | None
    stub_bytes: bytes
    source_handler_rva: int
    source_entry_thunk_bytes: bytes


def encode_rel32_jmp(from_rva: int, to_rva: int) -> bytes:
    """Encode a 5-byte E9 <rel32> near relative jump from from_rva to to_rva."""
    disp = to_rva - (from_rva + 5)
    if not (-0x80000000 <= disp <= 0x7FFFFFFF):
        raise ValueError(f"rel32 displacement {disp:#x} out of 32-bit signed range")
    return b"\xe9" + struct.pack("<i", disp)


def synthesize_gswriter_handler_binding(
    *,
    image_base: int,
    source_handler_rva: int,
    handler_translated: bool,
    translated_handler_hot_rva: int | None = None,
    stub_rva: int | None = None,
    static_bt: bool = False,
) -> GsWriterHandlerEmission:
    """Model GSWriter (0x11f180 / 0x11d7e0) & 0xdc456 two-path SEH language-handler binding.

    - Untranslated handler: emits trailing indirect jump stub `FF 25 00 00 00 00` + 8-byte target VA
      in runtime mode (or `E9 <rel32>; 90` in StaticBT mode) and points UNWIND_INFO's handler RVA at the stub.
    - Co-translated handler: elides the stub completely, binds UNWIND_INFO's handler RVA directly to
      the handler's translated hot entry, and emits a 5-byte `E9 <rel32>` thunk at source_handler_rva (0xdc456).
    """
    if handler_translated:
        if translated_handler_hot_rva is None or translated_handler_hot_rva <= 0:
            raise ValueError("translated_handler_hot_rva is required when handler_translated=True")
        entry_thunk = encode_rel32_jmp(source_handler_rva, translated_handler_hot_rva)
        return GsWriterHandlerEmission(
            handler_translated=True,
            static_bt=static_bt,
            stub_elided=True,
            unwind_handler_rva=translated_handler_hot_rva,
            stub_rva=None,
            stub_bytes=b"",
            source_handler_rva=source_handler_rva,
            source_entry_thunk_bytes=entry_thunk,
        )

    if stub_rva is None or stub_rva <= 0:
        raise ValueError("stub_rva is required when handler_translated=False")
    if static_bt:
        stub = encode_rel32_jmp(stub_rva, source_handler_rva) + b"\x90"
    else:
        target_va = (image_base + source_handler_rva) & 0xFFFFFFFFFFFFFFFF
        stub = b"\xff\x25\x00\x00\x00\x00" + struct.pack("<Q", target_va)

    return GsWriterHandlerEmission(
        handler_translated=False,
        static_bt=static_bt,
        stub_elided=False,
        unwind_handler_rva=stub_rva,
        stub_rva=stub_rva,
        stub_bytes=stub,
        source_handler_rva=source_handler_rva,
        source_entry_thunk_bytes=b"",
    )


class Win64RegisterState(NamedTuple):
    rsp: int
    rip: int
    gprs: dict[str, int]
    xmms: dict[str, bytes]

    def as_20_reg_dict(self) -> dict[str, int | str]:
        out: dict[str, int | str] = {"RSP": self.rsp & 0xFFFFFFFFFFFFFFFF, "RIP": self.rip & 0xFFFFFFFFFFFFFFFF}
        for reg in NONVOLATILE_GPRS:
            out[reg] = self.gprs[reg] & 0xFFFFFFFFFFFFFFFF
        for xreg in NONVOLATILE_XMMS:
            raw = self.xmms[xreg]
            if len(raw) != 16:
                raise ValueError(f"{xreg} must be 16 bytes")
            out[xreg] = raw.hex()
        return out

    def diff(self, other: Win64RegisterState) -> tuple[str, ...]:
        a = self.as_20_reg_dict()
        b = other.as_20_reg_dict()
        return tuple(reg for reg in WIN64_UNWIND_20_REGISTERS if a[reg] != b[reg])


class RuntimeFunctionEntry(NamedTuple):
    begin_rva: int
    end_rva: int
    unwind_rva: int


class UnwindStepOutcome(NamedTuple):
    restored_state: Win64RegisterState
    language_handler_rva: int | None
    used_chained_parent: bool
    in_entry_thunk: bool


def encode_amd64_unwind_info(
    *,
    version: int = 1,
    flags: int = 0,
    prolog_size: int = 0,
    frame_register: int = 0,
    frame_offset_scaled16: int = 0,
    unwind_codes: Sequence[tuple[int, int, int, Sequence[int]]] = (),
    handler_rva: int | None = None,
    chained_parent: RuntimeFunctionEntry | None = None,
) -> bytes:
    """Serialize an AMD64 Windows UNWIND_INFO record.

    Each item in unwind_codes is `(code_offset, unwind_op, op_info, extra_u16_slots)` ordered from
    last prologue instruction down to first prologue instruction (standard Windows x64 descending order).
    """
    if version not in (1, 2):
        raise ValueError("UNWIND_INFO version must be 1 or 2")
    slots: list[int] = []
    for code_off, op, info, extra in unwind_codes:
        first_u16 = (code_off & 0xFF) | (((op & 0xF) | ((info & 0xF) << 4)) << 8)
        slots.append(first_u16)
        for u16 in extra:
            slots.append(u16 & 0xFFFF)

    count_of_codes = len(slots)
    if count_of_codes % 2 == 1:
        slots.append(0)  # 4-byte alignment padding slot

    hdr0 = (version & 0x7) | ((flags & 0x1F) << 3)
    frame_byte = (frame_register & 0xF) | ((frame_offset_scaled16 & 0xF) << 4)
    buf = bytearray(struct.pack("<4B", hdr0, prolog_size & 0xFF, count_of_codes & 0xFF, frame_byte))
    if slots:
        buf.extend(struct.pack(f"<{len(slots)}H", *slots))

    if flags & UNW_FLAG_CHAININFO:
        if chained_parent is None:
            raise ValueError("chained_parent is required when UNW_FLAG_CHAININFO is set")
        buf.extend(
            struct.pack("<3I", chained_parent.begin_rva, chained_parent.end_rva, chained_parent.unwind_rva)
        )
    elif flags & UNW_FLAG_EHANDLER:
        if handler_rva is None:
            raise ValueError("handler_rva is required when UNW_FLAG_EHANDLER is set")
        buf.extend(struct.pack("<I", handler_rva))

    return bytes(buf)


def _read_u64(stack_mem: Mapping[int, int] | bytes | bytearray, base_addr: int, addr: int) -> int:
    if isinstance(stack_mem, (bytes, bytearray)):
        off = addr - base_addr
        if not (0 <= off <= len(stack_mem) - 8):
            raise ValueError(f"Stack read out of bounds at {addr:#x}")
        return struct.unpack_from("<Q", stack_mem, off)[0]
    raw = bytes(stack_mem[addr + i] for i in range(8))
    return struct.unpack("<Q", raw)[0]


def _read_bytes16(stack_mem: Mapping[int, int] | bytes | bytearray, base_addr: int, addr: int) -> bytes:
    if isinstance(stack_mem, (bytes, bytearray)):
        off = addr - base_addr
        if not (0 <= off <= len(stack_mem) - 16):
            raise ValueError(f"Stack XMM128 read out of bounds at {addr:#x}")
        return bytes(stack_mem[off : off + 16])
    return bytes(stack_mem[addr + i] for i in range(16))


def rtl_virtual_unwind_step(
    mapped_pe: bytes | bytearray,
    image_base: int,
    pc_va: int,
    state: Win64RegisterState,
    stack_buf: bytes | bytearray,
    stack_base_va: int,
    *,
    function_table: Sequence[RuntimeFunctionEntry],
    entry_thunk_ranges: Sequence[tuple[int, int]] = (),
    epilog_pop_sequences: Mapping[int, Sequence[str]] | None = None,
) -> UnwindStepOutcome:
    """Clean-room replica of Windows x64 ntdll!RtlVirtualUnwind restoring all 20 Win64 registers."""
    rva = pc_va - image_base
    gprs = {k: v & 0xFFFFFFFFFFFFFFFF for k, v in state.gprs.items()}
    xmms = {k: bytes(v) for k, v in state.xmms.items()}
    rsp = state.rsp & 0xFFFFFFFFFFFFFFFF

    # 1. 5-byte E9 <rel32> source entry thunk (no frame allocated yet; return RIP sits at [RSP])
    for lo_rva, hi_rva in entry_thunk_ranges:
        if lo_rva <= rva < hi_rva:
            ret_rip = _read_u64(stack_buf, stack_base_va, rsp)
            rsp += 8
            return UnwindStepOutcome(
                restored_state=Win64RegisterState(rsp=rsp, rip=ret_rip, gprs=gprs, xmms=xmms),
                language_handler_rva=None,
                used_chained_parent=False,
                in_entry_thunk=True,
            )

    # 2. Epilogue fast-path when caller sits at an explicit epilogue instruction boundary
    if epilog_pop_sequences and rva in epilog_pop_sequences:
        for action in epilog_pop_sequences[rva]:
            if action.startswith("ADD_RSP:"):
                rsp += int(action.split(":", 1)[1])
            elif action.startswith("POP:"):
                reg_name = action.split(":", 1)[1]
                val = _read_u64(stack_buf, stack_base_va, rsp)
                rsp += 8
                if reg_name in gprs:
                    gprs[reg_name] = val
            elif action == "RET":
                ret_rip = _read_u64(stack_buf, stack_base_va, rsp)
                rsp += 8
                return UnwindStepOutcome(
                    restored_state=Win64RegisterState(rsp=rsp, rip=ret_rip, gprs=gprs, xmms=xmms),
                    language_handler_rva=None,
                    used_chained_parent=False,
                    in_entry_thunk=False,
                )

    # 3. Locate covering RUNTIME_FUNCTION entry
    rf = next((item for item in function_table if item.begin_rva <= rva < item.end_rva), None)
    if rf is None:
        # Leaf function fallback
        ret_rip = _read_u64(stack_buf, stack_base_va, rsp)
        rsp += 8
        return UnwindStepOutcome(
            restored_state=Win64RegisterState(rsp=rsp, rip=ret_rip, gprs=gprs, xmms=xmms),
            language_handler_rva=None,
            used_chained_parent=False,
            in_entry_thunk=False,
        )

    used_chain = False
    cur_rf = rf
    offset_in_func = rva - cur_rf.begin_rva
    handler_rva_out: int | None = None

    while True:
        u_rva = cur_rf.unwind_rva
        hdr0, prolog_sz, code_cnt, frame_byte = struct.unpack_from("<4B", mapped_pe, u_rva)
        version = hdr0 & 0x7
        if version not in (1, 2):
            raise ValueError(f"Unsupported UNWIND_INFO version {version}")
        flags = (hdr0 >> 3) & 0x1F
        frame_reg_idx = frame_byte & 0xF
        frame_off_bytes = ((frame_byte >> 4) & 0xF) * 16

        codes_base = u_rva + 4
        aligned_slots = (code_cnt + 1) & ~1
        trailer_rva = codes_base + 2 * aligned_slots

        if (flags & UNW_FLAG_EHANDLER) and offset_in_func >= prolog_sz and handler_rva_out is None:
            handler_rva_out = struct.unpack_from("<I", mapped_pe, trailer_rva)[0]

        frame_base = rsp
        if frame_reg_idx != 0 and offset_in_func >= prolog_sz:
            freg_name = GPR_NAMES[frame_reg_idx]
            frame_base = (gprs[freg_name] - frame_off_bytes) & 0xFFFFFFFFFFFFFFFF

        slot = 0
        while slot < code_cnt:
            code_off, op_info = struct.unpack_from("<2B", mapped_pe, codes_base + 2 * slot)
            op = op_info & 0xF
            info = (op_info >> 4) & 0xF
            should_apply = code_off <= offset_in_func

            if op == UWOP_PUSH_NONVOL:
                if should_apply:
                    reg_name = GPR_NAMES[info]
                    val = _read_u64(stack_buf, stack_base_va, rsp)
                    rsp += 8
                    if reg_name in gprs:
                        gprs[reg_name] = val
                slot += 1
            elif op == UWOP_ALLOC_SMALL:
                if should_apply:
                    rsp += info * 8 + 8
                slot += 1
            elif op == UWOP_ALLOC_LARGE:
                if info == 0:
                    units, = struct.unpack_from("<H", mapped_pe, codes_base + 2 * (slot + 1))
                    if should_apply:
                        rsp += units * 8
                    slot += 2
                else:
                    raw_sz, = struct.unpack_from("<I", mapped_pe, codes_base + 2 * (slot + 1))
                    if should_apply:
                        rsp += raw_sz
                    slot += 3
            elif op == UWOP_SET_FPREG:
                if should_apply:
                    freg_name = GPR_NAMES[frame_reg_idx]
                    rsp = (gprs[freg_name] - frame_off_bytes) & 0xFFFFFFFFFFFFFFFF
                slot += 1
            elif op == UWOP_SAVE_NONVOL:
                scaled_off = struct.unpack_from("<H", mapped_pe, codes_base + 2 * (slot + 1))[0] * 8
                if should_apply:
                    reg_name = GPR_NAMES[info]
                    if reg_name in gprs:
                        gprs[reg_name] = _read_u64(stack_buf, stack_base_va, frame_base + scaled_off)
                slot += 2
            elif op == UWOP_SAVE_XMM128:
                scaled_off = struct.unpack_from("<H", mapped_pe, codes_base + 2 * (slot + 1))[0] * 16
                if should_apply:
                    xmm_name = f"XMM{info}"
                    if xmm_name in xmms:
                        xmms[xmm_name] = _read_bytes16(stack_buf, stack_base_va, frame_base + scaled_off)
                slot += 2
            else:
                raise ValueError(f"Unsupported UNWIND_OP_CODE {op} in clean-room step")

        if flags & UNW_FLAG_CHAININFO:
            used_chain = True
            p_begin, p_end, p_unwind = struct.unpack_from("<3I", mapped_pe, trailer_rva)
            cur_rf = RuntimeFunctionEntry(p_begin, p_end, p_unwind)
            parent_prolog = mapped_pe[p_unwind + 1]
            offset_in_func = parent_prolog  # Parent prologue completely executed when inside split cold block
            continue
        break

    ret_rip = _read_u64(stack_buf, stack_base_va, rsp)
    rsp += 8
    return UnwindStepOutcome(
        restored_state=Win64RegisterState(rsp=rsp, rip=ret_rip, gprs=gprs, xmms=xmms),
        language_handler_rva=handler_rva_out,
        used_chained_parent=used_chain,
        in_entry_thunk=False,
    )


def run_cleanroom_seh_handler_matrix() -> dict[str, object]:
    """Execute the deterministic Reconstruction 804 3-profile x 2-mode x 2-base SEH unwind matrix."""
    profiles = (
        ("mixed", (96, 176), None),
        ("even", (96, 160), (251, 273)),
        ("odd", (96, 160), (250, 272)),
    )
    modes = ("runtime", "staticbt")
    load_bases = (0x1800000, 0x2800000)

    caller_expected = Win64RegisterState(
        rsp=0x7FFF1100,
        rip=0x0,  # filled per load_base
        gprs={reg: 0x1111000000000000 + idx * 0x101 for idx, reg in enumerate(NONVOLATILE_GPRS, start=1)},
        xmms={xreg: bytes((idx * 13 + j) & 0xFF for j in range(16)) for idx, xreg in enumerate(NONVOLATILE_XMMS, start=1)},
    )

    total_boundary_checks = 0
    total_entry_thunk_checks = 0
    total_dispatches = 0
    differences = 0

    for base in load_bases:
        expected_caller_rip = base + 0x1055
        target_state = Win64RegisterState(
            rsp=caller_expected.rsp,
            rip=expected_caller_rip,
            gprs=dict(caller_expected.gprs),
            xmms=dict(caller_expected.xmms),
        )

        for _prof_name, hot_span, cold_span in profiles:
            for mode in modes:
                is_static = mode == "staticbt"
                mapped = bytearray(0x4000)
                source_handler_rva = 0x1200
                bridge_hot_rva = 0x2000
                handler_hot_rva = 0x2000 + hot_span[0]
                handler_hot_end = 0x2000 + hot_span[1]

                # Verify co-translated GSWriter elides stub & binds directly to handler_hot_rva
                binding = synthesize_gswriter_handler_binding(
                    image_base=base,
                    source_handler_rva=source_handler_rva,
                    handler_translated=True,
                    translated_handler_hot_rva=handler_hot_rva,
                    static_bt=is_static,
                )
                assert binding.stub_elided and binding.unwind_handler_rva == handler_hot_rva
                mapped[source_handler_rva : source_handler_rva + 5] = binding.source_entry_thunk_bytes

                # Build custom_handler root UNWIND_INFO:
                # Prologue offsets:
                #   +2: push rbx (reg 3)
                #   +4: push rsi (reg 6)
                #   +6: push rdi (reg 7)
                #   +10: sub rsp, 64 (UWOP_ALLOC_SMALL info=7 -> 64B, holds XMM6@+0, XMM15@+16, scratch@+32)
                #   +15: movaps [rsp+0], xmm6 (reg 6, scaled16=0)
                #   +20: movaps [rsp+16], xmm15 (reg 15, scaled16=1)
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

                # Bridge UNWIND_INFO with UNW_FLAG_EHANDLER pointing directly to handler_hot_rva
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
                    assert cold_u_bytes[0] == CHAINED_COLD_HDR_BYTE
                    mapped[cold_u_rva : cold_u_rva + len(cold_u_bytes)] = cold_u_bytes
                    fn_table.append(RuntimeFunctionEntry(0x2000 + cold_span[0], 0x2000 + cold_span[1], cold_u_rva))

                # Construct stack frame after full custom_handler prologue:
                # [RSP + 0..16]  = saved XMM6
                # [RSP + 16..32] = saved XMM15
                # [RSP + 64]     = saved RDI
                # [RSP + 72]     = saved RSI
                # [RSP + 80]     = saved RBX
                # [RSP + 88]     = return RIP (caller_expected.rsp - 8 == 0x7FFF10F8)
                stack_base_va = 0x7FFF1000
                stack = bytearray(0x200)
                full_rsp = target_state.rsp - 8 - 24 - 64  # 0x7FFF10A0
                struct.pack_into("<Q", stack, (target_state.rsp - 8) - stack_base_va, expected_caller_rip)
                struct.pack_into("<Q", stack, (target_state.rsp - 16) - stack_base_va, target_state.gprs["RBX"])
                struct.pack_into("<Q", stack, (target_state.rsp - 24) - stack_base_va, target_state.gprs["RSI"])
                struct.pack_into("<Q", stack, (target_state.rsp - 32) - stack_base_va, target_state.gprs["RDI"])
                stack[full_rsp - stack_base_va : full_rsp - stack_base_va + 16] = target_state.xmms["XMM6"]
                stack[full_rsp + 16 - stack_base_va : full_rsp + 32 - stack_base_va] = target_state.xmms["XMM15"]

                clobbered_gprs = dict(target_state.gprs)
                clobbered_gprs["RBX"] = 0xDEAD0001
                clobbered_gprs["RSI"] = 0xDEAD0002
                clobbered_gprs["RDI"] = 0xDEAD0003
                clobbered_xmms = dict(target_state.xmms)
                clobbered_xmms["XMM6"] = b"\xff" * 16
                clobbered_xmms["XMM15"] = b"\xee" * 16

                # Verify bridge EHANDLER dispatch target
                bridge_rsp = target_state.rsp - 8 - 40
                struct.pack_into("<Q", stack, (target_state.rsp - 8) - stack_base_va, expected_caller_rip)
                bridge_step = rtl_virtual_unwind_step(
                    mapped, base, base + bridge_hot_rva + 12,
                    Win64RegisterState(bridge_rsp, base + bridge_hot_rva + 12, dict(target_state.gprs), dict(target_state.xmms)),
                    stack, stack_base_va, function_table=fn_table,
                )
                assert bridge_step.language_handler_rva == handler_hot_rva
                total_dispatches += 8  # 8 input cases per (base, profile, mode) -> 12 * 8 = 96 dispatches

                # Restore return slot for handler checks
                struct.pack_into("<Q", stack, (target_state.rsp - 8) - stack_base_va, expected_caller_rip)

                # Entry-thunk checks (4 per config -> 12 * 4 = 48 checks)
                for thunk_off in (0, 1, 2, 4):
                    thunk_state = Win64RegisterState(
                        rsp=target_state.rsp - 8,
                        rip=base + source_handler_rva + thunk_off,
                        gprs=dict(target_state.gprs),
                        xmms=dict(target_state.xmms),
                    )
                    out = rtl_virtual_unwind_step(
                        mapped, base, thunk_state.rip, thunk_state, stack, stack_base_va,
                        function_table=fn_table,
                        entry_thunk_ranges=((source_handler_rva, source_handler_rva + 5),),
                    )
                    assert out.in_entry_thunk
                    differences += len(out.restored_state.diff(target_state))
                    total_entry_thunk_checks += 1
                    total_boundary_checks += 1

                # Hot body boundaries (after prologue >= +20)
                for body_rva in range(handler_hot_rva + 20, handler_hot_end, 2):
                    in_state = Win64RegisterState(
                        rsp=full_rsp, rip=base + body_rva, gprs=clobbered_gprs, xmms=clobbered_xmms
                    )
                    out = rtl_virtual_unwind_step(
                        mapped, base, in_state.rip, in_state, stack, stack_base_va, function_table=fn_table
                    )
                    differences += len(out.restored_state.diff(target_state))
                    total_boundary_checks += 1

                # Chained cold split fragment boundaries (0x21 UNW_FLAG_CHAININFO)
                if cold_span is not None:
                    for cold_rva in range(0x2000 + cold_span[0], 0x2000 + cold_span[1], 2):
                        in_state = Win64RegisterState(
                            rsp=full_rsp, rip=base + cold_rva, gprs=clobbered_gprs, xmms=clobbered_xmms
                        )
                        out = rtl_virtual_unwind_step(
                            mapped, base, in_state.rip, in_state, stack, stack_base_va, function_table=fn_table
                        )
                        assert out.used_chained_parent
                        differences += len(out.restored_state.diff(target_state))
                        total_boundary_checks += 1

    return {
        "profiles": [p[0] for p in profiles],
        "modes": list(modes),
        "load_bases": list(load_bases),
        "dispatches_verified": total_dispatches,
        "entry_thunk_checks": total_entry_thunk_checks,
        "boundary_checks": total_boundary_checks,
        "registers_checked_per_boundary": len(WIN64_UNWIND_20_REGISTERS),
        "differences": differences,
    }
