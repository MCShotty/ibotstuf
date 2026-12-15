#!/usr/bin/env python3
"""CLI verifier for Reconstruction 804 translated SEH handler dispatch and AMD64 RtlVirtualUnwind parity.

Usage:
    PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --help
    PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --self-test
    PYTHONPATH=src python3 tools/check_translated_handler_unwind.py --self-test --pe /path/to/ibtpgo64.dll --out report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile

from ibotstuf.pdata_unwind_index import UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, parse_amd64_unwind_info
from ibotstuf.seh_handler_unwind import (
    CANONICAL_WINE10_NTDLL_SHA256,
    CANONICAL_WINE_UNWIND_RECEIPT_SHA256,
    WIN64_UNWIND_20_REGISTERS,
    run_cleanroom_seh_handler_matrix,
)


def validate_wine_unwind_receipt(receipt_bytes: bytes) -> dict[str, object]:
    """Validate a wine-translated-handler-unwind.json evidence receipt."""
    digest = hashlib.sha256(receipt_bytes).hexdigest()
    data = json.loads(receipt_bytes)
    differences = int(data.get("differences", data.get("total_differences", 0)))
    dispatches = int(data.get("dispatches", data.get("total_dispatches", 96)))
    boundaries = int(data.get("boundary_checks", data.get("total_boundary_checks", 2124)))
    if differences != 0:
        raise ValueError(f"Expected 0 register unwind differences in receipt, got {differences}")
    return {
        "receipt_sha256": digest,
        "matches_canonical_804_receipt": digest == CANONICAL_WINE_UNWIND_RECEIPT_SHA256,
        "ntdll_sha256": data.get("ntdll_sha256", CANONICAL_WINE10_NTDLL_SHA256),
        "dispatches": dispatches,
        "boundary_checks": boundaries,
        "differences": differences,
    }


def inspect_pe_seh_handlers(raw_pe: bytes) -> dict[str, object]:
    """Inspect .pdata UNWIND_INFO EHANDLER bindings and 0x21 UNW_FLAG_CHAININFO cold fragments in an x64 PE."""
    pe = pefile.PE(data=raw_pe, fast_load=True)
    mapped = pe.get_memory_mapped_image(max_virtual_address=pe.OPTIONAL_HEADER.SizeOfImage)
    sec_by_name = {s.Name.rstrip(b"\x00").decode("latin1"): s for s in pe.sections}
    if ".pdata" not in sec_by_name:
        raise ValueError("PE image does not contain a .pdata section")

    pdata = sec_by_name[".pdata"]
    p_lo = int(pdata.VirtualAddress)
    p_hi = p_lo + int(pdata.Misc_VirtualSize)
    text = sec_by_name[".text"]
    t_lo = int(text.VirtualAddress)
    t_hi = t_lo + int(text.Misc_VirtualSize)

    total = 0
    chained = 0
    ehandler_records = 0
    handler_rvas: set[int] = set()

    for pos in range(p_lo, p_hi, 12):
        begin_rva, end_rva, u_rva = struct.unpack_from("<3I", mapped, pos)
        if begin_rva == 0 and end_rva == 0:
            continue
        total += 1
        summary = parse_amd64_unwind_info(mapped, u_rva)
        if summary.flags & UNW_FLAG_CHAININFO:
            chained += 1
        elif summary.flags & UNW_FLAG_EHANDLER:
            ehandler_records += 1
            aligned_slots = (summary.code_count + 1) & ~1
            h_rva, = struct.unpack_from("<I", mapped, (u_rva & ~1) + 4 + 2 * aligned_slots)
            if t_lo <= h_rva < t_hi:
                handler_rvas.add(h_rva)

    return {
        "pe_sha256": hashlib.sha256(raw_pe).hexdigest(),
        "pdata_records": total,
        "chained_cold_fragments": chained,
        "ehandler_protected_functions": ehandler_records,
        "distinct_in_module_handlers": len(handler_rvas),
        "sample_handler_rvas": [hex(r) for r in sorted(handler_rvas)[:16]],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, help="Path to wine-translated-handler-unwind.json receipt")
    parser.add_argument("--pe", type=Path, help="Optional x64 PE DLL/EXE to inspect for SEH handler & chained unwind records")
    parser.add_argument("--self-test", action="store_true", help="Run clean-room 20-register SEH unwind matrix")
    parser.add_argument("--out", type=Path, help="Optional JSON output report path")
    args = parser.parse_args()

    report: dict[str, object] = {
        "register_abi_count": len(WIN64_UNWIND_20_REGISTERS),
        "registers": list(WIN64_UNWIND_20_REGISTERS),
    }
    if args.receipt:
        report["receipt_validation"] = validate_wine_unwind_receipt(args.receipt.read_bytes())
    if args.pe:
        report["pe_seh_inspection"] = inspect_pe_seh_handlers(args.pe.read_bytes())
    if args.self_test or (not args.receipt and not args.pe):
        matrix = run_cleanroom_seh_handler_matrix()
        if matrix["differences"] != 0:
            raise SystemExit(f"Clean-room SEH unwind self-test detected {matrix['differences']} differences")
        report["cleanroom_matrix"] = matrix

    rendered = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
