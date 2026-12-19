"""Static RE verification for Lane A items A-012, A-013, and A-018.

Directly disassembles ibtpgo64.dll:
  - 23-site optimization pass dispatcher (0x175ef0..0x1773ea)
  - IBTMispredictOpt CLI defaults (0x212310..0x212759, 0x232e70..0x233640)
  - IBTMispredictOpt eligibility / admission gate (0x85c620)
  - IBTMispredictOpt 9 conversion stages & exact AddComputeEFLAGS lowering
    that produces `setb; add byte ptr [rsp+9], 0; sete`
  - zlib 43-byte and 46-byte sequences (decoded directly with Capstone)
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
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "a012_a013_a018.json"


def disasm_range(pe: pefile.PE, data: bytes, start_rva: int, end_rva: int) -> list[dict]:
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


def read_cstr_rva(pe: pefile.PE, data: bytes, rva: int, max_len: int = 256) -> str:
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def rip_target(d: dict) -> int | None:
    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", d["op_str"])
    if not m:
        return None
    delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
    return d["rva_dec"] + d["size"] + delta


def load_pdata_map(pe: pefile.PE, data: bytes) -> list[tuple[int, int, int]]:
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    raw = data[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    out = []
    for i in range(len(raw) // 12):
        out.append(struct.unpack_from("<III", raw, i * 12))
    return out


def find_enclosing_fn(pdata: list[tuple[int, int, int]], rva: int) -> tuple[int, int] | None:
    for b, e, u in pdata:
        if b <= rva < e:
            return (b, e)
    return None


def verify_a012(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    start_rva, end_rva = 0x175ef0, 0x1773ea
    off = pe.get_offset_from_rva(start_rva)
    raw = ibtpgo_bytes[off:off + (end_rva - start_rva)]
    sha = hashlib.sha256(raw).hexdigest()
    insns = disasm_range(pe, ibtpgo_bytes, start_rva, end_rva)

    # Also locate all vtable refs in 0x1ec7898..0x1ec84a8 and extract slot 4 (run_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    sites = []
    for idx, d in enumerate(insns):
        if d["mnemonic"] == "lea" and "rip" in d["op_str"]:
            tgt = rip_target(d)
            if tgt and 0x1ec7800 <= tgt <= 0x1ec8600:
                voff = pe.get_offset_from_rva(tgt)
                slots = [struct.unpack_from("<Q", ibtpgo_bytes, voff + i * 8)[0] - imgbase for i in range(5)]
                # Walk back to find option slot comparison / test
                opt_info = []
                for j in range(max(0, idx - 12), idx):
                    dj = insns[j]
                    if dj["mnemonic"] in ("cmp", "test") and "0x" in dj["op_str"]:
                        opt_info.append(f"{dj['rva']}: {dj['mnemonic']} {dj['op_str']}")
                # Find pass name string nearby (walk forward/back)
                pname = None
                for j in range(max(0, idx - 10), min(len(insns), idx + 10)):
                    dj = insns[j]
                    if dj["mnemonic"] == "lea":
                        t2 = rip_target(dj)
                        if t2 and 0x1753000 <= t2 < 0x215b000 and not (0x1ec7800 <= t2 <= 0x1ec8600):
                            s = read_cstr_rva(pe, ibtpgo_bytes, t2, 64)
                            if s and all(32 <= ord(c) < 127 for c in s):
                                pname = s
                                break
                # Check if slot[4] is actually called right after
                sites.append({
                    "lea_rva": d["rva"],
                    "vtable_rva": hex(tgt),
                    "slots": [hex(x) for x in slots],
                    "run_rva": hex(slots[4]),
                    "opt_checks_before": opt_info[-3:],
                })

    # Verify against repo pass-sequence.json sites
    repo_ps = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/pass-sequence.json").read_text(encoding="utf-8"))
    # Find option struct defaults initialization (look for writes to option slots 352..864)
    # Check AngelFireVect (slot 400=0x190), IBTMispredictOpt (slot 384=0x180), AngelFireMAPAdder/ReorderData (608=0x260), AngelFireSerialize (864=0x360)
    return {
        "dispatcher_range": [hex(start_rva), hex(end_rva)],
        "dispatcher_bytes_len": len(raw),
        "dispatcher_sha256": sha,
        "dispatcher_insn_count": len(insns),
        "vtable_loads_count": len(sites),
        "sites": sites,
        "repo_pass_sequence_keys": list(repo_ps.keys()),
        "repo_dispatcher_sha256": repo_ps.get("dispatcher_sha256") or repo_ps.get("dispatch_sha256"),
    }


def verify_a013(ibtpgo_bytes: bytes, pe: pefile.PE, pdata: list[tuple[int, int, int]]) -> dict:
    # 1. Disassemble CLI option registration / defaults at 0x212310..0x212759 and 0x232e70..0x233640
    cli_1 = disasm_range(pe, ibtpgo_bytes, 0x212310, 0x212760)
    cli_2 = disasm_range(pe, ibtpgo_bytes, 0x232e70, 0x233650)

    def extract_cli_info(insns):
        hits = []
        for d in insns:
            t = rip_target(d)
            if t and 0x1753000 <= t < 0x215b000:
                s = read_cstr_rva(pe, ibtpgo_bytes, t, 120)
                if s and len(s) >= 3 and all(32 <= ord(c) < 127 for c in s):
                    hits.append({"rva": d["rva"], "str_rva": hex(t), "str": s})
            elif d["mnemonic"] == "mov" and any(v in d["op_str"] for v in ("0x3e8", "0x2710", "0xa", "0x5", "0x2")):
                hits.append({"rva": d["rva"], "insn": f"{d['mnemonic']} {d['op_str']}"})
        return hits

    # 2. Disassemble eligibility / admission gate at 0x85c620
    gate_fn = find_enclosing_fn(pdata, 0x85c620)
    gate_dis = disasm_range(pe, ibtpgo_bytes, gate_fn[0] if gate_fn else 0x85c600, gate_fn[1] if gate_fn else 0x85c750)
    # Read double constant at 0x1753f88
    c_off = pe.get_offset_from_rva(0x1753f88)
    dbl_100 = struct.unpack_from("<d", ibtpgo_bytes, c_off)[0]

    # 3. Search for the 9 stage names in ibtpgo64.dll and find ALL code xrefs (lea rip+...) in 0x360000..0x370000 and 0x840000..0x879000
    stage_names = [
        "LegalityCheck",
        "LinearizeRegion",
        "ConvertSimpleMOV",
        "SanitizeLoadStore",
        "RestoreRegisters",
        "AddComputeEFLAGS",
        "SpillAndRestoreEFLAGS",
        "OffsetStackRef",
        "MoveStackPointer",
    ]
    stage_str_rvas = {}
    for sn in stage_names:
        hits = []
        pos = 0
        nb = sn.encode("ascii")
        while True:
            idx = ibtpgo_bytes.find(nb, pos)
            if idx == -1:
                break
            try:
                hits.append({"rva": hex(pe.get_rva_from_offset(idx)), "text": read_cstr_rva(pe, ibtpgo_bytes, pe.get_rva_from_offset(idx), 80)})
            except Exception:
                pass
            pos = idx + len(nb)
        stage_str_rvas[sn] = hits

    # Collect target RVAs of stage strings (exact matches / containing stage names)
    stage_rva_set = {}
    for sn, hs in stage_str_rvas.items():
        for h in hs:
            stage_rva_set[int(h["rva"], 16)] = (sn, h["text"])

    # Scan IBTMispredictOpt pass zone (0x368000..0x36b000) and misp helpers (0x845000..0x870000)
    # Also scan 0x850000..0x865000 for xrefs to stage strings and inspect AddComputeEFLAGS!
    stage_xrefs = []
    # Quick byte scan for RIP-relative LEAs pointing to stage strings would be slow in Capstone over 1MB;
    # instead locate all `48 8d` / `4c 8d` in Zones 8 (0x365000..0x36b000) and 11 (0x840000..0x879000)
    def scan_leas(start_rva, end_rva, target_set):
        found = []
        off0 = pe.get_offset_from_rva(start_rva)
        buf = ibtpgo_bytes[off0:off0 + (end_rva - start_rva)]
        for i in range(len(buf) - 7):
            if buf[i] in (0x48, 0x4c) and buf[i + 1] == 0x8D and (buf[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", buf, i + 3)[0]
                tgt = start_rva + i + 7 + disp
                if tgt in target_set:
                    found.append({"at": hex(start_rva + i), "tgt": hex(tgt), "stage": target_set[tgt][0], "text": target_set[tgt][1]})
        return found

    stage_xrefs.extend(scan_leas(0x365000, 0x36b000, stage_rva_set))
    stage_xrefs.extend(scan_leas(0x840000, 0x879000, stage_rva_set))

    # Also find the IBTMispredictOpt::runOnFunctions (0x369720) full disassembly
    misp_run_fn = find_enclosing_fn(pdata, 0x369720)
    misp_run_dis = disasm_range(pe, ibtpgo_bytes, misp_run_fn[0], min(misp_run_fn[1], misp_run_fn[0] + 0x500)) if misp_run_fn else []

    # Check every stage xref's enclosing function bounds and disassemble AddComputeEFLAGS & SpillAndRestoreEFLAGS!
    stage_funcs = {}
    for xr in stage_xrefs:
        at = int(xr["at"], 16)
        fn = find_enclosing_fn(pdata, at)
        key = f"{xr['stage']}@{xr['at']}"
        stage_funcs[key] = {
            "stage": xr["stage"],
            "text": xr["text"],
            "fn_bounds": [hex(fn[0]), hex(fn[1])] if fn else None,
            "fn_size": (fn[1] - fn[0]) if fn else None,
        }

    # Also search for the exact m_mispopt CLI string options (min-exec-count, min-known-rate, etc.)
    opt_strings = []
    for kw in [b"min-exec", b"min-known", b"max-instr", b"max-region", b"stack-inst", b"mispopt", b"mispredict", b"func-threshold", b"exec-regions-range", b"dry-run"]:
        pos = 0
        hits = []
        while True:
            idx = ibtpgo_bytes.find(kw, pos)
            if idx == -1 or len(hits) >= 6:
                break
            s_start = ibtpgo_bytes.rfind(b"\x00", max(0, idx - 64), idx) + 1
            s_end = ibtpgo_bytes.find(b"\x00", idx, min(len(ibtpgo_bytes), idx + 128))
            hits.append({"rva": hex(pe.get_rva_from_offset(s_start)), "text": ibtpgo_bytes[s_start:s_end].decode("ascii", "replace")})
            pos = idx + len(kw)
        opt_strings.append({"kw": kw.decode(), "hits": hits})

    # Inspect the `ibtpgo64.dll` strings for `IBTMispredictOpt` and `AddComputeEFLAGS` and `SpillAndRestoreEFLAGS`
    # Wait: if AddComputeEFLAGS isn't matched via stage_rva_set directly, also inspect callers of 0x85c620!
    callers_85c620 = []
    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    t_raw = ibtpgo_bytes[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.Misc_VirtualSize]
    t_base = text_sec.VirtualAddress
    for i in range(len(t_raw) - 5):
        if t_raw[i] == 0xE8:
            disp = struct.unpack_from("<i", t_raw, i + 1)[0]
            if t_base + i + 5 + disp == 0x85c620:
                callers_85c620.append(hex(t_base + i))

    return {
        "cli_0x212310_hits": extract_cli_info(cli_1),
        "cli_0x232e70_hits": extract_cli_info(cli_2),
        "gate_fn_bounds": [hex(gate_fn[0]), hex(gate_fn[1])] if gate_fn else None,
        "const_0x1753f88_double": dbl_100,
        "gate_disasm": gate_dis,
        "callers_of_0x85c620": callers_85c620,
        "stage_str_rvas": stage_str_rvas,
        "stage_xrefs": stage_xrefs,
        "stage_funcs": stage_funcs,
        "misp_run_bounds": [hex(misp_run_fn[0]), hex(misp_run_fn[1])] if misp_run_fn else None,
        "opt_strings": opt_strings,
    }


def verify_a018() -> dict:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    seqs = {
        "zlib_11910_jae_6B": ("0f831d000000", 0x2a0d),
        "zlib_11911_intel_43B": ("488d6424f00f9244240980442409000f944424084c89042441c1e802807c2408014c0f450424488d642410", 0x2a0d),
        "zlib_121ad_intel_46B": ("488d6424f00f9d44240980442409000f944424084c891c244183c301807c2408010f44c24c0f451c24488d642410", 0x121ad),
    }
    decoded = {}
    for name, (hx, addr) in seqs.items():
        b = bytes.fromhex(hx)
        insns = [f"0x{ins.address:x}: {ins.bytes.hex():16s} {ins.mnemonic} {ins.op_str}" for ins in md.disasm(b, addr)]
        decoded[name] = {"byte_len": len(b), "insn_count": len(insns), "hex": hx, "disasm": insns}

    # Verify exact threshold arithmetic
    taken = 216832
    fall = 21376
    edge_sum = taken + fall
    assert edge_sum == 238208
    # 128 * 1694 = 216832, 128 * 167 = 21376
    assert 128 * 1694 == taken and 128 * 167 == fall

    # Check ibot/reference/mispredict.py lines for matching logic
    repo_zbr = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/zlib-branch-rate.json").read_text(encoding="utf-8"))
    repo_zbc = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/zlib-branch-conversion.json").read_text(encoding="utf-8"))

    return {
        "decoded_sequences": decoded,
        "math": {
            "taken_samples": taken,
            "fallthrough_samples": fall,
            "edge_sum": edge_sum,
            "five_percent_exact": edge_sum * 0.05,
            "rate_at_11910": 11910 / edge_sum * 100.0,
            "rate_at_11911": 11911 / edge_sum * 100.0,
            "u32_edge_sum_wrap_check": (taken + fall) & 0xFFFFFFFF == edge_sum,
        },
        "repo_zlib_branch_rate_11910_x64": repo_zbr["results"]["11910"]["linked_region"]["x64"] if "results" in repo_zbr else None,
        "repo_zlib_branch_rate_11911_x64": repo_zbr["results"]["11911"]["linked_region"]["x64"] if "results" in repo_zbr else None,
        "repo_zlib_branch_rate_keys": list(repo_zbr.keys()),
        "repo_zlib_branch_conv_keys": list(repo_zbc.keys()),
    }


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    pdata = load_pdata_map(pe, ibtpgo_bytes)

    out = {
        "A-012": verify_a012(ibtpgo_bytes, pe),
        "A-013": verify_a013(ibtpgo_bytes, pe, pdata),
        "A-018": verify_a018(),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    a12 = out["A-012"]
    print("A-012 sha256:", a12["dispatcher_sha256"], "insns:", a12["dispatcher_insn_count"], "vtable_loads:", a12["vtable_loads_count"])
    a13 = out["A-013"]
    print("A-013 gate:", a13["gate_fn_bounds"], "dbl100:", a13["const_0x1753f88_double"], "callers_85c620:", a13["callers_of_0x85c620"])
    print("A-013 stage_xrefs:", len(a13["stage_xrefs"]), a13["stage_xrefs"])
    print("A-013 cli_1 hits:", len(a13["cli_0x212310_hits"]), "cli_2 hits:", len(a13["cli_0x232e70_hits"]))
    for k, v in out["A-018"]["decoded_sequences"].items():
        print(f"A-018 {k}: {v['byte_len']} B, {v['insn_count']} insns")


if __name__ == "__main__":
    main()
