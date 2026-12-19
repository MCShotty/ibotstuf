"""Final targeted spot checks for A-001, A-005, A-007, A-008, A-009, A-012, A-013, A-014, A-015, A-017.

Every check reads directly from PlatformPerformancePackageInstaller (1).exe or work/extracted/.
"""
import hashlib
import json
import pathlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
EXTRACTED = ROOT / "work" / "extracted"
KPE_DIR = EXTRACTED / r"packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
SKR_DIR = KPE_DIR / "SKR"
DTT_DIR = EXTRACTED / r"packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "final_spotchecks.json"


def disasm_range(pe, data, start_rva, end_rva):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    return [{
        "rva": hex(ins.address - imgbase),
        "rva_dec": ins.address - imgbase,
        "bytes": ins.bytes.hex(),
        "size": ins.size,
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
    } for ins in md.disasm(data[off:off + (end_rva - start_rva)], imgbase + start_rva)]


def rip_target(d):
    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", d["op_str"])
    if not m:
        return None
    delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
    return d["rva_dec"] + d["size"] + delta


def read_cstr_rva(pe, data, rva, max_len=200):
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def fmt(insns, pe, data):
    out = []
    for d in insns:
        t = rip_target(d)
        note = ""
        if t and 0x1753000 <= t < 0x215b000:
            s = read_cstr_rva(pe, data, t, 80)
            if s and len(s) >= 2 and all(32 <= ord(c) < 127 for c in s[:min(8, len(s))]):
                note = f' ; "{s}"'
        out.append(f"{d['rva']}: {d['bytes']:20s} {d['mnemonic']} {d['op_str']}{note}")
    return out


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    imgbase = pe.OPTIONAL_HEADER.ImageBase

    # 1. Inspect acquisition.json keys & hashes (especially 571eddeb...)
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    dd1 = json.loads((ROOT / "work/static_re/deep_dive_1.json").read_text(encoding="utf-8"))

    # 2. Check ALL 57 preset entries using matrix JSON's application_presets_57 directly against ibtpgo64.dll!
    matrix = json.loads((ROOT / "work/audit/validation_matrix.json").read_text(encoding="utf-8"))
    ap57 = matrix["key_verified_constants"]["application_presets_57"]
    ap_verified = []
    ap_mismatches = []
    distinct_cbs = set()
    # Check 0x1fc4f0..0x1fcf55 for ALL RIP-rel LEAs targeting 0x87000..0x90000 OR 0x1ed0000..0x1ee0000
    init_insns = disasm_range(pe, ibtpgo_bytes, 0x1fc4f0, 0x1fcf55)
    init_str_targets = {rip_target(d) for d in init_insns if d["mnemonic"] == "lea" and rip_target(d) is not None}
    for row in ap57:
        actual_name = read_cstr_rva(pe, ibtpgo_bytes, row["text_rva"], 80)
        in_init = row["text_rva"] in init_str_targets
        cb = row["callback_rva"]
        cb_in_init = (cb in init_str_targets) if cb else True
        if cb:
            distinct_cbs.add(cb)
        if actual_name == row["name"] and in_init and cb_in_init:
            ap_verified.append(row["name"])
        else:
            ap_mismatches.append({"row": row, "actual_name": actual_name, "in_init": in_init, "cb_in_init": cb_in_init})

    # Also check how many distinct callbacks are in ap57 vs 15 claimed
    repo_ap = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/application-presets.json").read_text(encoding="utf-8"))
    repo_cap = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/compiler-application-presets.json").read_text(encoding="utf-8"))

    # Disassemble Cyberpunk2077 (0x8c7e0) & FarCry6 (0x89be0) full bodies!
    cp_dis = fmt(disasm_range(pe, ibtpgo_bytes, 0x8c7e0, 0x8c870), pe, ibtpgo_bytes)
    fc_dis = fmt(disasm_range(pe, ibtpgo_bytes, 0x89be0, 0x89c90), pe, ibtpgo_bytes)

    # Check ALL callbacks in distinct_cbs for any write/string referencing DoVect/DoDeVector/DoReVectorizer
    cb_vect_check = {}
    for cb in sorted(distinct_cbs):
        d = fmt(disasm_range(pe, ibtpgo_bytes, cb, cb + 0x200), pe, ibtpgo_bytes)
        hits = [line for line in d if any(k in line.lower() for k in ("vect", "pinhot", "hotthread", "fc_m64"))]
        cb_vect_check[hex(cb)] = hits[:12]

    # 3. Check 4 geekbench_avx2.exe xref contexts
    gb_contexts = {}
    for xr in (0x13965b, 0x13988f, 0x18c7ac, 0x18c9f1):
        gb_contexts[hex(xr)] = fmt(disasm_range(pe, ibtpgo_bytes, xr - 0x18, xr + 0x38), pe, ibtpgo_bytes)

    # 4. Compare all 32 BTF0 profiles against repo package-trace-response.json
    repo_resp = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-response.json").read_text(encoding="utf-8"))
    repo_resp_profiles = repo_resp.get("entries") or repo_resp.get("profiles") or repo_resp.get("results") or []
    btf_map = {p["bin"]: p for p in dd1["A-009_btf0"]["profiles"]}
    btf_diffs = []
    matched_32 = 0
    for rp in repo_resp_profiles:
        bid = rp.get("trace_id") or rp.get("bin") or ""
        if not bid.endswith(".bin"):
            bid += ".bin"
        real = btf_map.get(bid)
        if not real:
            btf_diffs.append({"missing": bid, "rp": rp})
            continue
        r_br = rp.get("branch_records") or rp.get("branches")
        r_rg = rp.get("range_records") or rp.get("ranges")
        r_sz = rp.get("response_bytes") or rp.get("reply_bytes")
        if r_br == real["branches"] and r_rg == real["ranges"] and r_sz == real["bin_size"] + 72:
            matched_32 += 1
        else:
            btf_diffs.append({"bin": bid, "real": real, "repo": {"br": r_br, "rg": r_rg, "sz": r_sz}})

    # 5. Deep-dive `AddComputeEFLAGS` and `SpillAndRestoreEFLAGS`!
    # Notice in deep_dive_misp.json, 0x856070 is inside a function; let's disassemble 0x855000..0x856900? No, targeted around 0x856070 & 0x856410 & search for the ACTUAL opcode-emission sequence in `AddComputeEFLAGS`!
    # First check what `ibot/reference/mispredict.py` says about the LLVM opcode IDs and AddComputeEFLAGS RVAs!
    misp_py = (REPO / "ibot/reference/mispredict.py").read_text(encoding="utf-8")
    misp_rvas = sorted(set(re.findall(r"0x[0-9a-fA-F]{4,8}", misp_py)))

    # Disassemble the exact mispredict option init & AddComputeEFLAGS!
    # Check 0x855f00..0x856900 for calls/constants, specifically ADD8mi / SETCCm
    # Also scan 0x855500..0x857500 for `0x4` (COND_E) or `SETCCm` opcode constants used in `mispredict.py`!
    add_eflags_dis = fmt(disasm_range(pe, ibtpgo_bytes, 0x856030, 0x856260), pe, ibtpgo_bytes)
    spill_eflags_dis = fmt(disasm_range(pe, ibtpgo_bytes, 0x8563d0, 0x856600), pe, ibtpgo_bytes)
    # Also check what `0x855800..0x856030` contains (in case AddComputeEFLAGS body is right before the debug print at 0x856070)
    # Wait: let's inspect the exact RVAs mentioned in ibot/tools/audit_intel_mispredict_stages.py!
    stages_tool = (REPO / "ibot/tools/audit_intel_mispredict_stages.py").read_text(encoding="utf-8")
    stages_rvas = sorted(set(re.findall(r"0x[0-9a-fA-F]{4,8}", stages_tool)))

    # 6. Check all 23 pass dispatcher sites' option slots AND default values!
    # Check ibtpgo64.dll for the exact struct initializer of the options object passed to 0x175ef0!
    # Also check pass-sequence.json keys & default_on values
    repo_ps = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/pass-sequence.json").read_text(encoding="utf-8"))

    # 7. Check exact `mt19937` & `PerformanceController` constants in ibtpgo64.dll (0x10a3ce..0x10c000)
    # Notice `5489 = 0x1571`, check whole .text for `71 15 00 00`!
    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    t_raw = ibtpgo_bytes[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.Misc_VirtualSize]
    mt_hits_all = [hex(text_sec.VirtualAddress + m.start()) for m in re.finditer(b"\x71\x15\x00\x00", t_raw)]
    # Check `PerformanceController` strings around 0x1ed6800..0x1ed7000
    pc_imm_5000 = [hex(text_sec.VirtualAddress + m.start()) for m in re.finditer(b"\x88\x13\x00\x00", t_raw[:0x150000])]

    # 8. Check `ibtpgo64.dll` for `1.0.10072.1125` vs `1.1.0.0`, and `IbtInit` export bounds, and `SetIbtConfig` cases 0x0d/0x21/0x5b strings
    set_cfg_0d = fmt(disasm_range(pe, ibtpgo_bytes, 0x2033b6, 0x2033e8), pe, ibtpgo_bytes)
    set_cfg_21 = fmt(disasm_range(pe, ibtpgo_bytes, 0x2030ca, 0x2030fc), pe, ibtpgo_bytes)
    set_cfg_5b = fmt(disasm_range(pe, ibtpgo_bytes, 0x202e78, 0x202eaa), pe, ibtpgo_bytes)

    # 9. Check `A-017` UPSTREAM-BUNDLE-MANIFEST.md exact hash checks!
    manifest_md = (REPO / "docs/reference/UPSTREAM-BUNDLE-MANIFEST.md").read_text(encoding="utf-8")
    manifest_checks = []
    for line in manifest_md.splitlines():
        m = re.search(r"`([^`]+)`.*?([0-9a-f]{64})", line)
        if m:
            path_s, exp_sha = m.group(1), m.group(2)
            # map patches/OPTIMIZATION-PARITY... -> docs/reference/
            cand = REPO / path_s
            if not cand.exists() and path_s.startswith("patches/OPTIMIZATION-PARITY"):
                cand = REPO / "docs/reference" / pathlib.Path(path_s).name
            if not cand.exists():
                manifest_checks.append({"path": path_s, "status": "MISSING", "expected": exp_sha})
            else:
                b = cand.read_bytes()
                raw_s = hashlib.sha256(b).hexdigest()
                lf_s = hashlib.sha256(b.replace(b"\r\n", b"\n")).hexdigest()
                if raw_s == exp_sha:
                    st = "EXACT_MATCH"
                elif lf_s == exp_sha:
                    st = "LF_MATCH_ONLY"
                else:
                    st = "MISMATCH"
                manifest_checks.append({"path": path_s, "status": st, "expected": exp_sha[:12], "raw": raw_s[:12], "lf": lf_s[:12]})

    # 10. Check `A-015` exact GSWriter & relocator disassembly from deep_dive_1? No, inline checks right here:
    a015_gsw = fmt(disasm_range(pe, ibtpgo_bytes, 0x11f180, 0x11f210), pe, ibtpgo_bytes)
    a015_reloc = fmt(disasm_range(pe, ibtpgo_bytes, 0xe1ba0, 0xe1c20), pe, ibtpgo_bytes)
    a015_kind0_live = fmt(disasm_range(pe, ibtpgo_bytes, 0xc3938, 0xc3970), pe, ibtpgo_bytes)
    a015_kind0_sbt = fmt(disasm_range(pe, ibtpgo_bytes, 0xc36f8, 0xc3730), pe, ibtpgo_bytes)
    a015_thunk = fmt(disasm_range(pe, ibtpgo_bytes, 0x183ed8, 0x183f20), pe, ibtpgo_bytes)

    out = {
        "acq_hashes": {k: v for k, v in acq.items() if "sha" in k.lower() or "cab" in k.lower() or "msi" in k.lower() or isinstance(v, dict)},
        "ap57_verified_count": len(ap_verified),
        "ap57_mismatches": ap_mismatches,
        "ap57_distinct_cbs_count": len(distinct_cbs),
        "ap57_distinct_cbs": [hex(x) for x in sorted(distinct_cbs)],
        "repo_ap_keys": list(repo_ap.keys()),
        "repo_cap_keys": list(repo_cap.keys()),
        "cb_vect_check": cb_vect_check,
        "cyberpunk_0x8c7e0": cp_dis,
        "farcry6_0x89be0": fc_dis,
        "geekbench_xref_contexts": gb_contexts,
        "btf0_matched_32": matched_32,
        "btf0_repo_len": len(repo_resp_profiles),
        "btf0_diffs": btf_diffs[:5],
        "repo_resp_keys": list(repo_resp.keys()),
        "mispredict_py_rvas": misp_rvas,
        "audit_stages_py_rvas": stages_rvas,
        "add_eflags_0x856030": add_eflags_dis[:60],
        "spill_eflags_0x8563d0": spill_eflags_dis[:40],
        "mt19937_5489_hits_in_text": mt_hits_all[:10],
        "pc_imm_5000_hits": pc_imm_5000[:15],
        "set_cfg_0d": set_cfg_0d,
        "set_cfg_21": set_cfg_21,
        "set_cfg_5b": set_cfg_5b,
        "manifest_checks": manifest_checks,
        "repo_ps_keys": list(repo_ps.keys()),
        "a015": {
            "gswriter_0x11f180": a015_gsw[:20],
            "reloc_0xe1ba0": a015_reloc[:20],
            "kind0_live_0xc3938": a015_kind0_live,
            "kind0_sbt_0xc36f8": a015_kind0_sbt,
            "thunk_0x183ed8": a015_thunk,
        },
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print(f"ap57 verified: {len(ap_verified)}/57, mismatches: {len(ap_mismatches)}, distinct_cbs: {len(distinct_cbs)}")
    if ap_mismatches:
        print("  sample mismatches:", ap_mismatches[:5])
    print("btf0 matched:", matched_32, "/", len(repo_resp_profiles), "repo_resp_keys:", list(repo_resp.keys()))
    print("mt5489_all:", mt_hits_all[:10])
    print("manifest_checks summary:", {st: sum(1 for c in manifest_checks if c["status"] == st) for st in ("EXACT_MATCH", "LF_MATCH_ONLY", "MISMATCH", "MISSING")})
    print("misp_py_rvas:", misp_rvas)
    print("audit_stages_rvas:", stages_rvas)


if __name__ == "__main__":
    main()
