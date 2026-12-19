#!/usr/bin/env python3
"""Verify APO_PROCS64.dll ApoInit HookMask 4-bit topology hook dispatch and apo.config usage."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

import capstone
import pefile

DEFAULT_DLL = Path(
    r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\APO_PROCS64.dll"
)
DEFAULT_SEGS = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\regenerated_evidence\apo_segments")
DEFAULT_OUT = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\static_re\apo_hookmask_bitmask.json")


def verify_apo_hookmask(dll_path: Path, segs_dir: Path) -> dict:
    raw = dll_path.read_bytes()
    pe = pefile.PE(data=raw)
    base = pe.OPTIONAL_HEADER.ImageBase
    iat = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            iat[imp.address] = f"{entry.dll.decode()}!{imp.name.decode() if imp.name else imp.ordinal}"

    apoin = next(s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name == b"ApoInit")
    text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = [i for i in cs.disasm(text.get_data(), base + text.VirtualAddress) if apoin <= (i.address - base) < apoin + 0x220]

    def iat_at(rva: int) -> str:
        ins = next(i for i in insns if (i.address - base) == rva)
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        assert m, f"No RIP-rel operand at {rva:#x}: {ins.mnemonic} {ins.op_str}"
        disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        return iat[ins.address + ins.size + disp]

    bit_map = [
        {"bit": 0, "mask": 1, "check_rva": "0x2123", "iat_load_rva": "0x2128", "api": iat_at(0x2128)},
        {"bit": 1, "mask": 2, "check_rva": "0x2153", "iat_load_rva": "0x2159", "api": iat_at(0x2159)},
        {"bit": 2, "mask": 4, "check_rva": "0x2184", "iat_load_rva": "0x2190", "api": iat_at(0x2190)},
        {"bit": 3, "mask": 8, "check_rva": "0x21b8", "iat_load_rva": "0x21c5", "api": iat_at(0x21c5)},
    ]
    assert bit_map[0]["api"] == "KERNEL32.dll!GetSystemInfo"
    assert bit_map[1]["api"] == "KERNEL32.dll!GetNativeSystemInfo"
    assert bit_map[2]["api"] == "KERNEL32.dll!GetLogicalProcessorInformation"
    assert bit_map[3]["api"] == "KERNEL32.dll!GetLogicalProcessorInformationEx"

    hook_entries = []
    if segs_dir.exists():
        for p in sorted(segs_dir.glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            env = d.get("ApplicableEnvironment", {})
            for app in d.get("Configuration", {}).get("Applications", []):
                if app.get("HookEnabled") or app.get("HookMask"):
                    hook_entries.append({
                        "segment_file": p.name,
                        "platform": env.get("PlatformName"),
                        "sku": env.get("PlatformSKU"),
                        "file_name": app.get("FileName"),
                        "hook_enabled": app.get("HookEnabled"),
                        "hook_mask": app.get("HookMask"),
                        "ibt_supported": app.get("IBTSupported"),
                        "e_cores_enabled": app.get("ECoresEnabled"),
                        "lpe_cores_enabled": app.get("LPECoresEnabled"),
                    })

    return {
        "dll": dll_path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "apo_init_rva": hex(apoin),
        "hook_mask_zero_behavior": "Hooks all 4 topology APIs when HookEnabled is true",
        "bitmask": bit_map,
        "apo_config_hook_enabled_entries": hook_entries,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    ap.add_argument("--segs", type=Path, default=DEFAULT_SEGS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    res = verify_apo_hookmask(args.dll, args.segs)
    args.out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
