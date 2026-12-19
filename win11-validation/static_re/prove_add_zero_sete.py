"""Prove the exact Intel IBTMispredictOpt lowering that emits `setb; add [rsp+9], 0; sete`,
plus close out remaining exact checks on A-001, A-007, A-008, A-009, A-012, A-014.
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
SKR_DIR = KPE_DIR / "SKR"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "prove_add_zero_sete.json"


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

    # 1. Exact disassembly of AddComputeEFLAGS execution (0x856ce0) and SpillAndRestoreEFLAGS helper (0x85d930)!
    b_6ce0 = bounds(0x856ce0)
    dis_6ce0 = disasm(pe, data, b_6ce0[0], min(b_6ce0[1], b_6ce0[0] + 0x700)) if b_6ce0 else disasm(pe, data, 0x856ce0, 0x857100)
    b_d930 = bounds(0x85d930)
    dis_d930 = disasm(pe, data, b_d930[0], min(b_d930[1], b_d930[0] + 0x200)) if b_d930 else disasm(pe, data, 0x85d930, 0x85db00)

    # Also locate the exact function in ibot/reference/mispredict.py & audit_intel_mispredict_stages.py
    # and check the `ADD8mi` / `SETCCm` / `COND_E` emission inside 0x856ce0..0x857400 (and any callee)!
    # Read lines mentioning AddComputeEFLAGS in ibot/tools/audit_intel_mispredict_stages.py and ibot/reference/mispredict.py
    misp_src = (REPO / "ibot/reference/mispredict.py").read_text(encoding="utf-8")
    # Search in 0x856ce0..0x857400 for `call` targets and `mov` opcodes
    b_856660 = bounds(0x856660)
    # Check 0x856ce0 -> full body for opcode constants (e.g. from LLVM 19.1.7 X86 table: let's check ADD8mi / SETCCm!)
    # Actually let's search 0x856ce0..0x857300 for `41 b8` / `ba` / `b9` loading opcode numbers or `4` (COND_E)
    # Wait: let's read mispredict.py lines 110-165 so we know what opcode IDs to cross-check directly in disassembly!
    misp_lines = misp_src.splitlines()
    misp_excerpt = [f"{i+1}: {misp_lines[i]}" for i in range(max(0, 100), min(len(misp_lines), 175))]

    # 2. Verify ALL 32 package-trace-response.json entries against direct BTF0 parse!
    repo_resp = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-response.json").read_text(encoding="utf-8"))
    dd1 = json.loads((ROOT / "work/static_re/deep_dive_1.json").read_text(encoding="utf-8"))
    btf_by_bin = {p["bin"]: p for p in dd1["A-009_btf0"]["profiles"]}
    resp_dict = repo_resp["responses"]
    resp_matched = 0
    resp_tot_bytes = 0
    resp_mismatches = []
    for bin_name, r in resp_dict.items():
        real = btf_by_bin.get(bin_name)
        resp_tot_bytes += r["size_bytes"]
        if real and r["rows"]["40"] == real["branches"] and r["rows"]["32"] == real["ranges"] and r["size_bytes"] == real["bin_size"] + 72:
            # Also check input_sha256 == real sha256!
            raw_b = (SKR_DIR / bin_name).read_bytes()
            if hashlib.sha256(raw_b).hexdigest() == r["input_sha256"]:
                resp_matched += 1
            else:
                resp_mismatches.append({"bin": bin_name, "reason": "sha256_mismatch"})
        else:
            resp_mismatches.append({"bin": bin_name, "r": r, "real": real})

    # 3. Verify `571eddeb` in acquisition.json (what exact file is it?)
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    def find_hash(obj, needle, path=""):
        hits = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and needle in v.lower():
                    hits.append((f"{path}.{k}", v))
                else:
                    hits.extend(find_hash(v, needle, f"{path}.{k}"))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                hits.extend(find_hash(v, needle, f"{path}[{i}]"))
        return hits
    acq_571_hits = find_hash(acq, "571eddeb")

    # 4. Check Returnal-Win64-Shipping & KingdomCome preset init (check where 0x1fc4f0 ends or where KingdomCome text_rva=32330949=0x1ed54c5 is loaded!)
    kc_rva = 32330949
    ret_cb = 580048
    kc_cb = 581536
    # Scan 0x1fb000..0x1fe000 for RIP-rel LEAs to kc_rva, ret_cb, kc_cb
    t_off = pe.get_offset_from_rva(0x1fb000)
    t_buf = data[t_off:t_off + 0x3000]
    preset_extra_refs = {}
    for label, tgt_rva in [("KingdomCome_str", kc_rva), ("Returnal_cb", ret_cb), ("KingdomCome_cb", kc_cb)]:
        hits = []
        for i in range(len(t_buf) - 7):
            if t_buf[i] in (0x48, 0x4c) and t_buf[i + 1] == 0x8D and (t_buf[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", t_buf, i + 3)[0]
                if 0x1fb000 + i + 7 + disp == tgt_rva:
                    hits.append(hex(0x1fb000 + i))
        preset_extra_refs[label] = hits

    # 5. Also check `0x2229e88`, `0x2229f68`, `0x222a048`, `0x222a128`, `0x222a208` globals (referenced by gate_0x85c5e6)
    # Check that CLI initializers write to those EXACT global RVAs!
    # Look back at CLI init RIP targets in deep_dive_misp.json:
    # 0x23316b: [0x233175 + 0x1ff7093] = [0x222a208] = 1000!
    # 0x23328b: [0x233295 + 0x1ff6cd3] = [0x2229f68] = 5!
    # 0x2333ab: [0x2333b5 + 0x1ff6ad3] = [0x2229e88] = 10!
    # 0x2334cb: [0x2334d5 + 0x1ff6c53] = [0x222a128] = 10000!
    # 0x2335eb: [0x2335f5 + 0x1ff6a53] = [0x222a048] = 2!
    # 0x232f3b: [0x232f45 + 0x1ff6e63] = [0x2229da8] = 5!

    # 6. Check pass default flags (`DoVect`, `DoMispredictOpt`, `DoReorderData`, `StaticBT`, etc.) in `.data` raw file bytes!
    # In pass dispatcher (0x175ef0), remember each pass checks `cmp dword ptr [rcx + 0x30], 0` where `rcx` is the LLVM cl::opt object!
    # Wait: let's inspect 0x1764ec (AngelFireVect), 0x17690f (IBTMispredictOpt), 0x176eba (AngelFireMAPAdder), 0x177244 (AngelFireSerialize) —
    # trace which `rcx` global cl::opt is loaded just before `cmp dword ptr [rcx + 0x30], 0`, then verify its static initializer writes 0 or 1!
    def find_opt_flag(site_rva):
        insns = disasm(pe, data, site_rva - 0x40, site_rva + 0x10)
        return insns

    pass_opt_ctx = {
        "RemoveNops": find_opt_flag(0x176362),
        "AngelFireVect": find_opt_flag(0x1764ec),
        "IBTMispredictOpt": find_opt_flag(0x17690f),
        "AngelFireMAPAdder": find_opt_flag(0x176eba),
        "AngelFireDeVector": find_opt_flag(0x17709e),
        "AngelFireReVectorizer": find_opt_flag(0x17714e),
        "AngelFireSerialize": find_opt_flag(0x177244),
    }

    # 7. Check `ibtpgo64.dll` `0x10b823` (PerformanceController) callers / nearby constants, and `0x26f26b` (mt19937 seed 5489),
    # and search `DptfPolicyApplicationOptimizer.dll` & `APO_PROCS64.dll` for `HookMask` (is HookMask a registry value in kpe_apo_win.inf?).
    inf_text = (KPE_DIR / "kpe_apo_win.inf").read_text(encoding="utf-8", errors="replace")
    inf_hookmask = [line.strip() for line in inf_text.splitlines() if "hook" in line.lower() or "mask" in line.lower() or "trace" in line.lower()]
    # Check ibtpgo64.dll and APO_PROCS64.dll for `HookMask` in any case or check `0x26f26b`
    dis_mt = disasm(pe, data, 0x26f255, 0x26f280)

    # 8. Check exact `AddComputeEFLAGS` disassembly snippet & `0x856ce0` -> find `0x856f..` or callees with `ADD8mi`/`SETCCm`!
    # Also check `ibt-mispredict` `0x369720` runOnFunctions strings
    gb_full = {}
    for xr in (0x13965b, 0x13988f, 0x18c7ac, 0x18c9f1):
        gb_full[hex(xr)] = disasm(pe, data, xr - 0x18, xr + 0x48)

    out = {
        "b_6ce0": [hex(b_6ce0[0]), hex(b_6ce0[1])] if b_6ce0 else None,
        "dis_6ce0_len": len(dis_6ce0),
        "dis_6ce0": dis_6ce0[:160],
        "b_d930": [hex(b_d930[0]), hex(b_d930[1])] if b_d930 else None,
        "dis_d930": dis_d930[:80],
        "mispredict_py_excerpt": misp_excerpt,
        "resp_matched_32": resp_matched,
        "resp_total_bytes": resp_tot_bytes,
        "resp_mismatches": resp_mismatches,
        "acq_571_hits": acq_571_hits,
        "preset_extra_refs": preset_extra_refs,
        "pass_opt_ctx": pass_opt_ctx,
        "inf_hookmask_trace": inf_hookmask,
        "dis_mt_0x26f26b": dis_mt,
        "geekbench_full_xrefs": gb_full,
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("resp_matched_32:", resp_matched, "/ 32, total_bytes:", resp_tot_bytes, "mismatches:", len(resp_mismatches))
    print("acq_571_hits:", acq_571_hits)
    print("preset_extra_refs:", preset_extra_refs)
    print("b_6ce0:", out["b_6ce0"], "dis_6ce0_len:", len(dis_6ce0))
    print("b_d930:", out["b_d930"])
    print("inf_hookmask_trace:", inf_hookmask[:10])
    print("dis_mt:", dis_mt[:8])


if __name__ == "__main__":
    main()
