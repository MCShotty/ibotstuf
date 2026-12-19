"""Disassemble exact IBTMispredictOpt EFLAGS lowering, CLI defaults, and remaining checks."""
import json
import pathlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
KPE_DIR = ROOT / r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "eflags_exact.json"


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
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pr = data[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    pdata = [struct.unpack_from("<III", pr, i * 12) for i in range(len(pr) // 12)]

    def bounds(rva):
        for b, e, u in pdata:
            if b <= rva < e:
                return (b, e)
        return None

    # Disassemble the exact EFLAGS lowering functions from ibtpgo64.dll!
    # Check audit_intel_mispredict_stages.py RVAs: 0x855e80, 0x856070, 0x856410, 0x857a70
    b_855e80 = bounds(0x855e80)
    b_857a70 = bounds(0x857a70)
    b_85c620 = bounds(0x85c620)
    b_1fc4f0 = bounds(0x1fc4f0)

    # Disassemble 0x855e80..0x856100 (Wait: also check calls inside!)
    # Check what 0x855e80..0x856090 and 0x857a70..0x857bd0 do
    dis_855e80 = disasm(pe, data, 0x855e80, 0x8560a0)
    dis_857a70 = disasm(pe, data, 0x857a70, 0x857bd0)
    # Check 0x856410..0x856600 (SpillAndRestoreEFLAGS)
    dis_856410 = disasm(pe, data, 0x856410, 0x856600)
    # Also scan 0x850000..0x865000 for ALL callers of `0x855e80` or `0x856070` or `0x857a70` or check `mispredict_eflags`!
    # Also read ibot/tools/audit_intel_mispredict_stages.py lines mentioning 0x857a70 / AddComputeEFLAGS / ADD8mi!
    stages_src = (REPO / "ibot/tools/audit_intel_mispredict_stages.py").read_text(encoding="utf-8")
    # Extract the exact constants/RVAs context (just check where ADD8mi/SETCCm/COND_E are tested)
    misp_ctx = [line for line in stages_src.splitlines() if any(k in line for k in ("0x855", "0x856", "0x857", "ADD8", "SETCC", "COND_E", "EFLAGS", "0x85C", "0x85c"))]

    # Check Returnal-Win64-Shipping & KingdomCome preset init (check full bounds of 0x1fc4f0!)
    preset_init_end = b_1fc4f0[1] if b_1fc4f0 else 0x1fd000
    dis_preset_tail = disasm(pe, data, 0x1fcf20, min(preset_init_end, 0x1fd100))

    # Check `0x212310..0x212759` and `0x232e70..0x233640` for mispredict CLI option defaults
    cli_1 = disasm(pe, data, 0x212310, 0x212760)
    cli_2 = disasm(pe, data, 0x232e70, 0x233650)

    # Check `acquisition.json` for what `571eddeb` is!
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    acq_str = json.dumps(acq)
    has_571 = "571eddeb" in acq_str.lower()
    has_62b = "62b64fd2" in acq_str.lower()

    # Check `REVERSE-ENGINEERING.md` for `571eddeb`
    re_md = (REPO / "docs/reference/REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    re_571 = [line for line in re_md.splitlines() if "571eddeb" in line.lower() or "kpe artifacts" in line.lower() or "04:05:48" in line or "af1391d6" in line.lower()]

    # Check `package-trace-response.json` entries for all 32 profiles directly against `deep_dive_1.json`!
    repo_resp = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-response.json").read_text(encoding="utf-8"))
    dd1 = json.loads((ROOT / "work/static_re/deep_dive_1.json").read_text(encoding="utf-8"))
    resp_list = repo_resp["responses"]
    btf_by_json = {p["json"]: p for p in dd1["A-009_btf0"]["profiles"]}
    btf_by_bin = {p["bin"]: p for p in dd1["A-009_btf0"]["profiles"]}
    sample_resp_keys = list(resp_list[0].keys()) if isinstance(resp_list, list) and resp_list else list(resp_list.keys())[:5]
    resp_items = resp_list if isinstance(resp_list, list) else list(resp_list.values())
    exact_32 = 0
    resp_diffs = []
    tot_resp_bytes = 0
    for r in resp_items:
        # locate matching bin
        bid = r.get("trace_id") or r.get("trace_file") or r.get("bin") or ""
        if bid and not bid.endswith(".bin"):
            bid += ".bin"
        real = btf_by_bin.get(bid)
        if not real:
            jp = r.get("metadata_file") or r.get("json") or r.get("descriptor") or ""
            real = btf_by_json.get(pathlib.Path(jp).name)
        sz = r.get("response_bytes") or r.get("bytes") or r.get("size") or r.get("reply_bytes")
        br = r.get("branches") or r.get("branch_records") or r.get("branch_count")
        rg = r.get("ranges") or r.get("range_records") or r.get("range_count")
        if sz:
            tot_resp_bytes += sz
        if real and br == real["branches"] and rg == real["ranges"] and sz == real["bin_size"] + 72:
            exact_32 += 1
        else:
            resp_diffs.append({"r": r, "real": real})

    # Inspect `manifest_checks` MISSING 3rd item (in final_spotchecks.json)
    fsc = json.loads((ROOT / "work/static_re/final_spotchecks.json").read_text(encoding="utf-8"))
    missing_3 = [c for c in fsc["manifest_checks"] if c["status"] == "MISSING"]

    # Check actual `ADD8mi`, `SETCCm`, `CMOV` emission in `AddComputeEFLAGS` helper (search 0x855000..0x859000 for 0x856070 or `cmp ..., 0x` / `mov ..., opcode`)
    # First check what `dis_855e80` and `dis_857a70` call!
    out = {
        "bounds": {
            "0x855e80": [hex(b_855e80[0]), hex(b_855e80[1])] if b_855e80 else None,
            "0x857a70": [hex(b_857a70[0]), hex(b_857a70[1])] if b_857a70 else None,
            "0x85c620": [hex(b_85c620[0]), hex(b_85c620[1])] if b_85c620 else None,
            "0x1fc4f0": [hex(b_1fc4f0[0]), hex(b_1fc4f0[1])] if b_1fc4f0 else None,
        },
        "dis_855e80": dis_855e80,
        "dis_857a70": dis_857a70,
        "dis_856410": dis_856410[:45],
        "dis_preset_tail": dis_preset_tail[:45],
        "misp_stages_ctx": misp_ctx,
        "acq_has_571": has_571,
        "acq_has_62b": has_62b,
        "re_md_notes": re_571,
        "resp_sample_keys": sample_resp_keys,
        "resp_sample_0": resp_items[0] if resp_items else None,
        "resp_exact_32": exact_32,
        "resp_total_bytes": tot_resp_bytes,
        "resp_diffs_count": len(resp_diffs),
        "resp_diffs_0": resp_diffs[:2],
        "manifest_missing_3": missing_3,
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("bounds:", out["bounds"])
    print("acq_has_571:", has_571, "acq_has_62b:", has_62b)
    print("re_md_notes:", re_571)
    print("resp_exact_32:", exact_32, "tot_bytes:", tot_resp_bytes, "sample_keys:", sample_resp_keys, "sample_0:", resp_items[0] if resp_items else None)
    print("manifest_missing_3:", missing_3)
    print("\n--- dis_855e80 (first 30) ---")
    for line in dis_855e80[:30]:
        print(" ", line)
    print("\n--- dis_857a70 ---")
    for line in dis_857a70[:65]:
        print(" ", line)


if __name__ == "__main__":
    main()
