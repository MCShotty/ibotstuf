"""Unit tests for Reconstruction 804 GSWriter two-path SEH handler emission and AMD64 RtlVirtualUnwind."""

from __future__ import annotations

import json
import struct
import unittest

from ibot.reference.pdata_unwind_index import (
    UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER,
    UWOP_ALLOC_LARGE,
    UWOP_ALLOC_SMALL,
    UWOP_PUSH_NONVOL,
    UWOP_SAVE_NONVOL,
    UWOP_SAVE_XMM128,
    UWOP_SET_FPREG,
)
from ibot.reference.seh_handler_unwind import (
    CHAINED_COLD_HDR_BYTE,
    GPR_INDEX,
    GSWRITER_EMIT_RVA,
    GSWRITER_HANDLER_BIND_RVA,
    HANDLER_ENTRY_THUNK_EMIT_RVA,
    NONVOLATILE_GPRS,
    NONVOLATILE_XMMS,
    RuntimeFunctionEntry,
    WIN64_UNWIND_20_REGISTERS,
    Win64RegisterState,
    encode_amd64_unwind_info,
    encode_rel32_jmp,
    rtl_virtual_unwind_step,
    run_cleanroom_seh_handler_matrix,
    synthesize_gswriter_handler_binding,
)
try:
    from ibot.tools.check_translated_handler_unwind import validate_wine_unwind_receipt
    _HAS_PEFILE = True
except ImportError:
    validate_wine_unwind_receipt = None  # type: ignore[assignment]
    _HAS_PEFILE = False


class TranslatedHandlerUnwindTests(unittest.TestCase):
    def test_20_register_abi_set_and_landmarks(self) -> None:
        self.assertEqual(len(WIN64_UNWIND_20_REGISTERS), 20)
        self.assertEqual(WIN64_UNWIND_20_REGISTERS[:2], ("RSP", "RIP"))
        self.assertEqual(len(NONVOLATILE_GPRS), 8)
        self.assertEqual(len(NONVOLATILE_XMMS), 10)
        self.assertEqual(GSWRITER_EMIT_RVA, 0x011F180)
        self.assertEqual(GSWRITER_HANDLER_BIND_RVA, 0x011D7E0)
        self.assertEqual(HANDLER_ENTRY_THUNK_EMIT_RVA, 0x00DC456)
        self.assertEqual(CHAINED_COLD_HDR_BYTE, 0x21)

    def test_gswriter_untranslated_handler_emits_ff25_in_runtime_and_e9_nop_in_staticbt(self) -> None:
        base = 0x1800000
        src_handler_rva = 0x1420
        stub_rva = 0x2900

        live = synthesize_gswriter_handler_binding(
            image_base=base,
            source_handler_rva=src_handler_rva,
            handler_translated=False,
            stub_rva=stub_rva,
            static_bt=False,
        )
        self.assertFalse(live.stub_elided)
        self.assertEqual(live.unwind_handler_rva, stub_rva)
        self.assertEqual(live.source_entry_thunk_bytes, b"")
        self.assertEqual(len(live.stub_bytes), 14)
        self.assertEqual(live.stub_bytes[:6], b"\xff\x25\x00\x00\x00\x00")
        self.assertEqual(struct.unpack_from("<Q", live.stub_bytes, 6)[0], base + src_handler_rva)

        static = synthesize_gswriter_handler_binding(
            image_base=base,
            source_handler_rva=src_handler_rva,
            handler_translated=False,
            stub_rva=stub_rva,
            static_bt=True,
        )
        self.assertFalse(static.stub_elided)
        self.assertEqual(static.unwind_handler_rva, stub_rva)
        self.assertEqual(len(static.stub_bytes), 6)
        self.assertEqual(static.stub_bytes, encode_rel32_jmp(stub_rva, src_handler_rva) + b"\x90")

    def test_gswriter_cotranslated_handler_elides_stub_and_emits_source_e9_thunk(self) -> None:
        base = 0x2800000
        src_handler_rva = 0x1200
        translated_hot_rva = 0x2060

        co = synthesize_gswriter_handler_binding(
            image_base=base,
            source_handler_rva=src_handler_rva,
            handler_translated=True,
            translated_handler_hot_rva=translated_hot_rva,
            static_bt=False,
        )
        self.assertTrue(co.stub_elided)
        self.assertIsNone(co.stub_rva)
        self.assertEqual(co.stub_bytes, b"")
        self.assertEqual(co.unwind_handler_rva, translated_hot_rva)
        self.assertEqual(len(co.source_entry_thunk_bytes), 5)
        self.assertEqual(co.source_entry_thunk_bytes[0], 0xE9)
        disp, = struct.unpack_from("<i", co.source_entry_thunk_bytes, 1)
        self.assertEqual(src_handler_rva + 5 + disp, translated_hot_rva)

    def test_rtl_virtual_unwind_partial_prologue_epilogue_and_frame_pointer_restoration(self) -> None:
        base = 0x1800000
        mapped = bytearray(0x4000)
        fn_rva = 0x2000
        u_rva = 0x3000

        # Frame-pointer + SAVE_NONVOL + ALLOC_LARGE +SAVE_XMM128 test function:
        # +2: push rbp
        # +6: sub rsp, 128 (UWOP_ALLOC_LARGE info=0, 16 * 8 = 128)
        # +10: lea rbp, [rsp + 32] (frame_register=RBP(5), frame_offset_scaled16=2 -> 32B)
        # +15: mov [rbp + 16], r12 (SAVE_NONVOL R12 at frame_base + 48 -> scaled8 = 6)
        # +20: movaps [rbp + 32], xmm8 (SAVE_XMM128 XMM8 at frame_base + 64 -> scaled16 = 4)
        u_bytes = encode_amd64_unwind_info(
            version=1,
            flags=0,
            prolog_size=20,
            frame_register=GPR_INDEX["RBP"],
            frame_offset_scaled16=2,
            unwind_codes=(
                (20, UWOP_SAVE_XMM128, 8, (4,)),
                (15, UWOP_SAVE_NONVOL, GPR_INDEX["R12"], (6,)),
                (10, UWOP_SET_FPREG, 0, ()),
                (6, UWOP_ALLOC_LARGE, 0, (16,)),
                (2, UWOP_PUSH_NONVOL, GPR_INDEX["RBP"], ()),
            ),
        )
        mapped[u_rva : u_rva + len(u_bytes)] = u_bytes
        fn_table = (RuntimeFunctionEntry(fn_rva, fn_rva + 0x80, u_rva),)

        caller = Win64RegisterState(
            rsp=0x7FFF2000,
            rip=base + 0x1110,
            gprs={reg: 0x220000 + idx for idx, reg in enumerate(NONVOLATILE_GPRS)},
            xmms={xreg: bytes((idx + k) & 0xFF for k in range(16)) for idx, xreg in enumerate(NONVOLATILE_XMMS)},
        )

        stack_base = 0x7FFF1E00
        stack = bytearray(0x300)
        # Return RIP at [0x7FFF1FF8], pushed RBP at [0x7FFF1FF0], alloc 128 -> frame_base = 0x7FFF1F70, RBP = frame_base + 32 = 0x7FFF1F90
        struct.pack_into("<Q", stack, 0x7FFF1FF8 - stack_base, caller.rip)
        struct.pack_into("<Q", stack, 0x7FFF1FF0 - stack_base, caller.gprs["RBP"])
        frame_base = 0x7FFF1F70
        struct.pack_into("<Q", stack, (frame_base + 48) - stack_base, caller.gprs["R12"])
        stack[(frame_base + 64) - stack_base : (frame_base + 80) - stack_base] = caller.xmms["XMM8"]

        # Body unwind even after dynamic alloca modified RSP (restored via RBP frame pointer!)
        mutated_gprs = dict(caller.gprs)
        mutated_gprs["RBP"] = frame_base + 32
        mutated_gprs["R12"] = 0xBAD012
        mutated_xmms = dict(caller.xmms)
        mutated_xmms["XMM8"] = b"\x00" * 16

        body_state = Win64RegisterState(
            rsp=frame_base - 0x40,  # dynamic stack adjustment below frame_base!
            rip=base + fn_rva + 0x30,
            gprs=mutated_gprs,
            xmms=mutated_xmms,
        )
        out_body = rtl_virtual_unwind_step(mapped, base, body_state.rip, body_state, stack, stack_base, function_table=fn_table)
        self.assertEqual(out_body.restored_state.diff(caller), ())

        # Partial prologue unwind right after `push rbp` (+2 bytes executed, before sub rsp, 128)
        prolog_gprs = dict(caller.gprs)
        prolog_state = Win64RegisterState(
            rsp=0x7FFF1FF0,
            rip=base + fn_rva + 2,
            gprs=prolog_gprs,
            xmms=dict(caller.xmms),
        )
        out_prolog = rtl_virtual_unwind_step(
            mapped, base, prolog_state.rip, prolog_state, stack, stack_base, function_table=fn_table
        )
        self.assertEqual(out_prolog.restored_state.diff(caller), ())

        # Epilogue unwind at trailing `pop rbp; ret`
        epilog_gprs = dict(caller.gprs)
        epilog_gprs["RBP"] = 0x999999
        epilog_state = Win64RegisterState(
            rsp=0x7FFF1FF0,
            rip=base + fn_rva + 0x7E,
            gprs=epilog_gprs,
            xmms=dict(caller.xmms),
        )
        out_epilog = rtl_virtual_unwind_step(
            mapped,
            base,
            epilog_state.rip,
            epilog_state,
            stack,
            stack_base,
            function_table=fn_table,
            epilog_pop_sequences={fn_rva + 0x7E: ("POP:RBP", "RET")},
        )
        self.assertEqual(out_epilog.restored_state.diff(caller), ())

    def test_cleanroom_3_profile_2_mode_2_base_matrix(self) -> None:
        matrix = run_cleanroom_seh_handler_matrix()
        self.assertEqual(matrix["profiles"], ["mixed", "even", "odd"])
        self.assertEqual(matrix["modes"], ["runtime", "staticbt"])
        self.assertEqual(matrix["load_bases"], [0x1800000, 0x2800000])
        self.assertEqual(matrix["dispatches_verified"], 96)
        self.assertEqual(matrix["entry_thunk_checks"], 48)
        self.assertEqual(matrix["registers_checked_per_boundary"], 20)
        self.assertEqual(matrix["differences"], 0)
        self.assertGreater(matrix["boundary_checks"], 400)

    @unittest.skipUnless(_HAS_PEFILE, "pefile is required for check_translated_handler_unwind receipt validation")
    def test_wine_unwind_receipt_validator(self) -> None:
        valid_receipt = json.dumps({
            "dispatches": 96,
            "boundary_checks": 2124,
            "differences": 0,
        }).encode("utf-8")
        res = validate_wine_unwind_receipt(valid_receipt)
        self.assertEqual(res["dispatches"], 96)
        self.assertEqual(res["boundary_checks"], 2124)
        self.assertEqual(res["differences"], 0)

        bad_receipt = json.dumps({"differences": 2}).encode("utf-8")
        with self.assertRaises(ValueError):
            validate_wine_unwind_receipt(bad_receipt)


if __name__ == "__main__":
    unittest.main()
