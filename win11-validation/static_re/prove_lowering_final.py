"""Disassemble exact Intel IBTMispredictOpt flag-lowering code (0x1161390..0x1161de9)
directly from extracted ibtpgo64.dll, plus check DoVect/DoMispredictOpt defaults,
571eddeb KPE CAB origin, and geekbench_avx2.exe 4 xref messages.
"""
import hashlib
import json
import pathlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
KPE_DIR = ROOT / r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
OUT = ROOT / "work" / "static_re" / "lowering_final.json"


def disasm(pe, data, start_rva, end_rva):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    out = []
    for ins in md.disasm(data[off:off + (end_rva - start_rva)], imgbase + start_rva):
        rva = ins.address - imgbase
        note = ""
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        if m:
            delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            tgt = rva + ins.size + delta
            if 0x1753000 <= tgt < 0x215b000:
                try:
                    toff = pe.get_offset_from_rva(tgt)
                    end = data.find(b"\x00", toff, toff + 96)
                    if end != -1:
                        s = data[toff:end].decode("ascii", "replace")
                        if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s[:min(8, len(s))]):
                            note = f' ; "{s}"'
                except Exception:
                    pass
        out.append(f"0x{rva:x}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}{note}")
    return out


def main():
    data = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=data)

    # 1. Exact disassembly of lower_flag_record (0x1161390..0x116160f) and lower_predicate_formula (0x1161890..0x1161de9)
    dis_lower = disasm(pe, data, 0x1161390, 0x1161610)
    dis_compute = disasm(pe, data, 0x1161890, 0x1161df0)

    # Also check vtable slot +0x898 (`0x3ab1d0`) and find what `ADD8mi`/`SETCCm` builder vtable slot is called!
    # Look at `dis_compute` lines calling `[rax + 0x...]` and pass-in `0x1161890`!
    calls_in_compute = [l for l in dis_compute if "call" in l]

    # 2. Verify DoVect / DoMispredictOpt default initialization!
    # Read ibot/evidence/intel-1.0.10072.1125/application-presets.json DoVect initial value check
    # Find ALL RIP-rel LEAs to 0x1ed29c0 ("DoVect") and 0x1ed26ae/0x1ed26c1/0x1ed26f3
    def find_leas(target_rvas):
        res = {hex(r): [] for r in target_rvas}
        text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
        tr = data[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.Misc_VirtualSize]
        tb = text_sec.VirtualAddress
        for i in range(len(tr) - 7):
            if tr[i] in (0x48, 0x4c) and tr[i + 1] == 0x8D and (tr[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tr, i + 3)[0]
                tgt = tb + i + 7 + disp
                if tgt in target_rvas:
                    res[hex(tgt)].append(hex(tb + i))
        return res

    # Also check exact strings at 0x1ed29c0, 0x1ed26ae, 0x1ed26c1, 0x1ed26f3
    strs = {}
    for r in (0x1ed29c0, 0x1ed26ae, 0x1ed26c1, 0x1ed26f3):
        off = pe.get_offset_from_rva(r)
        strs[hex(r)] = data[off:data.find(b"\x00", off, off + 80)].decode("ascii", "replace")
    leas = find_leas([0x1ed29c0, 0x1ed26ae, 0x1ed26c1, 0x1ed26f3])

    # Check the enclosing options init for DoVect (0x190 = slot 400) and DoMispredictOpt (0x180 = slot 384)
    # In pass dispatcher:
    #   mov rax, qword ptr [0x22502b0]
    #   mov rcx, qword ptr [rax + 0x190]  ; DoVect
    #   mov rcx, qword ptr [rax + 0x180]  ; DoMispredictOpt
    # Wait: let's search `0x176800..0x176930` and also search for `mov dword ptr [rcx + 0x30],` or `cl::opt` constructor for DoVect!
    # Check 0x2030ca (SetIbtConfig case 0x21 = DoVect) — see what global it writes to!
    dis_set_21 = disasm(pe, data, 0x2030ca, 0x203120)
    # Check 0x202ac0..0x203a00 for DoMispredictOpt case? No, inspect `application-presets.json` or `dis_set_21`!

    # 3. Check `geekbench_avx2.exe` 4 xrefs' surrounding strings (log messages!)
    gb_logs = {}
    for xr in (0x13965b, 0x13988f, 0x18c7ac, 0x18c9f1):
        gb_logs[hex(xr)] = disasm(pe, data, xr - 0x20, xr + 0x50)

    # 4. Verify `571eddeb` (kpe_artifacts_cabinet_sha256) in `work/extracted`
    # Wait: `KPEInstallerPackage.msi` has cabinet inside at offset 0xa5000 size 54977193 (sha256 62b64fd2...)
    # Let's check if ANY file in work/extracted has sha256 starting with 571eddeb (or maybe compressed/uncompressed)!
    kpe_msi_bytes = (ROOT / "work/extracted/msi/KPEInstallerPackage.msi").read_bytes()
    # Notice `extractor` might have extracted MSI streams into `packages/KPEInstallerPackage` — check `manifest.json`!
    manifest_txt = (ROOT / "work/extracted/manifest.json").read_text(encoding="utf-8")
    has_571_in_manifest = "571eddeb" in manifest_txt.lower()
    has_62b_in_manifest = "62b64fd2" in manifest_txt.lower()

    # Check if 0x17694a (IBTMispredictOpt) option check is `[rax + 0x180]` (384)
    dis_misp_opt_check = disasm(pe, data, 0x1768f0, 0x17694f)

    out = {
        "dis_lower_0x1161390": dis_lower,
        "dis_compute_0x1161890": dis_compute,
        "calls_in_compute": calls_in_compute,
        "strs": strs,
        "leas": leas,
        "dis_set_21": dis_set_21,
        "dis_misp_opt_check": dis_misp_opt_check,
        "gb_logs": gb_logs,
        "has_571_in_manifest": has_571_in_manifest,
        "has_62b_in_manifest": has_62b_in_manifest,
        "kpe_msi_size": len(kpe_msi_bytes),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("strs:", strs)
    print("leas:", leas)
    print("has_571_in_manifest:", has_571_in_manifest, "has_62b_in_manifest:", has_62b_in_manifest)
    print("\n--- dis_compute_0x1161890 (key lines around calls / 0x11618b0..0x1161a50) ---")
    for line in dis_compute[:110]:
        print(" ", line)


if __name__ == "__main__":
    main()
