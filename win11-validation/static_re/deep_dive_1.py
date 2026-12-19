"""Deep-dive verification for A-001, A-003, A-005, A-006, A-007, A-008, A-009, A-014, A-015, A-016."""
import datetime
import hashlib
import json
import lzma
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
OUT = ROOT / "work" / "static_re" / "deep_dive_1.json"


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


def read_cstr_rva(pe, data, rva, max_len=256):
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def check_a001_kpe_cab():
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    return {
        "acq_keys": list(acq.keys()),
        "acq_full": acq,
    }


def check_a003_debug_dirs(ibtpgo_bytes, pe):
    dbg = []
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for d in pe.DIRECTORY_ENTRY_DEBUG:
            ts = d.struct.TimeDateStamp
            dbg.append({
                "type": d.struct.Type,
                "ts_hex": hex(ts),
                "ts_utc": datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat() if ts else None,
            })
    # Also check .rsrc / overlay / export directory timestamp
    exp_ts = pe.DIRECTORY_ENTRY_EXPORT.struct.TimeDateStamp if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else None
    return {
        "pe_ts_hex": hex(pe.FILE_HEADER.TimeDateStamp),
        "pe_ts_utc": datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.timezone.utc).isoformat(),
        "export_ts_hex": hex(exp_ts) if exp_ts else None,
        "debug_dirs": dbg,
    }


def check_a005_rtti_full(ibtpgo_bytes, pe):
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    rdata_sec = next(s for s in pe.sections if s.Name.startswith(b".rdata"))
    data_sec = next(s for s in pe.sections if s.Name.startswith(b".data"))
    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    rdata_lo, rdata_hi = rdata_sec.VirtualAddress, rdata_sec.VirtualAddress + rdata_sec.Misc_VirtualSize
    text_lo, text_hi = text_sec.VirtualAddress, text_sec.VirtualAddress + text_sec.Misc_VirtualSize

    # Unlimited length TypeDescriptor names in .data (and check .rdata too!)
    tds = {}
    for sec in (data_sec, rdata_sec):
        pos = sec.PointerToRawData
        end = pos + sec.SizeOfRawData
        for m in re.finditer(rb"\.\?A[UV][^\x00]{1,4096}\x00", ibtpgo_bytes[pos:end]):
            name_off = pos + m.start()
            td_off = name_off - 16
            if td_off < pos:
                continue
            td_rva = pe.get_rva_from_offset(td_off)
            pvft = struct.unpack_from("<Q", ibtpgo_bytes, td_off)[0]
            if rdata_lo <= (pvft - imgbase) < rdata_hi:
                tds[td_rva] = m.group(0)[:-1].decode("ascii", "replace")

    rdata_raw_off = rdata_sec.PointerToRawData
    rdata_slice = ibtpgo_bytes[rdata_raw_off:rdata_raw_off + rdata_sec.Misc_VirtualSize]
    cols = {}
    for off in range(0, len(rdata_slice) - 24, 4):
        if struct.unpack_from("<I", rdata_slice, off)[0] != 1:
            continue
        rva = rdata_lo + off
        _, offset, cd_off, td_rva, chd_rva, self_rva = struct.unpack_from("<6I", rdata_slice, off)
        if self_rva == rva and td_rva in tds and rdata_lo <= chd_rva < rdata_hi:
            cols[rva] = {"offset": offset, "td_rva": td_rva, "name": tds[td_rva]}

    vtables = []
    total_slots = 0
    for off in range(0, len(rdata_slice) - 16, 8):
        col_rva = struct.unpack_from("<Q", rdata_slice, off)[0] - imgbase
        if col_rva in cols:
            vt_rva = rdata_lo + off + 8
            slots = []
            soff = off + 8
            while soff + 8 <= len(rdata_slice):
                fn_rva = struct.unpack_from("<Q", rdata_slice, soff)[0] - imgbase
                if text_lo <= fn_rva < text_hi:
                    slots.append(fn_rva)
                    soff += 8
                else:
                    break
            vtables.append({"vt_rva": vt_rva, "col_rva": col_rva, "name": cols[col_rva]["name"], "slots": slots})
            total_slots += len(slots)

    # Check how binary_anatomy.py hashes RTTI and vtables (read binary_anatomy.py constants if needed)
    long_names = [v for v in tds.values() if len(v) > 256]
    return {
        "tds_count": len(tds),
        "long_names_gt_256": len(long_names),
        "cols_count": len(cols),
        "vtables_count": len(vtables),
        "total_slots": total_slots,
        "sample_long_names": [n[:80] + f"... (len={len(n)})" for n in long_names[:5]],
    }


def check_a006_apo_details(ibtpgo_bytes, pe):
    apo_bytes = (DTT_DIR / "configuration" / "apo.config").read_bytes()
    segs = []
    pos = 0
    while pos + 13 < len(apo_bytes):
        if apo_bytes[pos] == 0x5D and apo_bytes[pos + 1:pos + 5] in (
            b"\x00\x00\x80\x00", b"\x00\x00\x00\x01", b"\x00\x00\x40\x00",
            b"\x00\x00\x20\x00", b"\x00\x00\x10\x00", b"\x00\x00\x08\x00",
            b"\x00\x00\x01\x00", b"\x00\x00\x02\x00", b"\x00\x00\x04\x00",
        ):
            uncomp_len = struct.unpack_from("<Q", apo_bytes, pos + 5)[0]
            if 10 < uncomp_len < 10_000_000:
                try:
                    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
                    out_b = dec.decompress(apo_bytes[pos:], max_length=uncomp_len + 1)
                    if dec.eof and len(out_b) == uncomp_len:
                        consumed = len(apo_bytes[pos:]) - len(dec.unused_data)
                        txt = out_b.decode("utf-8", "replace")
                        j = json.loads(txt)
                        # Count IBTSupported==true entries & extract platform/CPU info
                        def find_ibt_true(obj, path=""):
                            hits = []
                            if isinstance(obj, dict):
                                if obj.get("IBTSupported") is True:
                                    hits.append(obj.get("Name") or obj.get("AppName") or obj.get("ProcessName") or obj.get("ExecutableName") or path)
                                for k, v in obj.items():
                                    hits.extend(find_ibt_true(v, f"{path}.{k}"))
                            elif isinstance(obj, list):
                                for i, v in enumerate(obj):
                                    hits.extend(find_ibt_true(v, f"{path}[{i}]"))
                            return hits
                        ibt_true = find_ibt_true(j)
                        # Extract top-level platform metadata (exclude Apps/Games arrays)
                        meta = {}
                        for k, v in (j.items() if isinstance(j, dict) else []):
                            if not isinstance(v, list) or len(v) <= 3:
                                meta[k] = v
                            else:
                                meta[k] = f"<list len={len(v)}>"
                        # Search for 290, 270, 250, 386, 356, Plus, CPUID strings
                        sku_info = re.findall(r'"[^"]*(?:290|270|250|285|386|356|C06C|C06D|C066|C06A|AD03|B01D|Plus)[^"]*"', txt, re.I)
                        segs.append({
                            "idx": len(segs),
                            "off": hex(pos),
                            "comp": consumed,
                            "uncomp": uncomp_len,
                            "ibt_true_count": len(ibt_true),
                            "ibt_true_names": ibt_true[:25],
                            "has_ibt_default_true": '"IBTDefaultEnabled": true' in txt or '"IBTDefaultEnabled":true' in txt,
                            "meta_keys": list(j.keys()) if isinstance(j, dict) else type(j).__name__,
                            "head_200": txt[:200],
                            "sku_hits": sorted(set(sku_info))[:15],
                            "has_290k": "290" in txt,
                        })
                        pos += consumed
                        continue
                except Exception:
                    pass
        pos += 1

    # Check CPUID(0)==GenuineIntel at 0x1fd8ae..0x1fd8dd
    cpuid_dis = disasm_range(pe, ibtpgo_bytes, 0x1fd8a8, 0x1fd8f0)
    return {
        "segments_count": len(segs),
        "segments": segs,
        "cpuid_disasm": cpuid_dis,
    }


def check_a007_a008(ibtpgo_bytes, pe):
    # Check geekbench_avx2.exe (0x1ed4feb) xrefs across .text (in case it's referenced 4 times!)
    gb_rva = 0x1ed4feb
    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    t_raw = ibtpgo_bytes[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.Misc_VirtualSize]
    t_base = text_sec.VirtualAddress
    gb_xrefs = []
    for i in range(len(t_raw) - 7):
        if t_raw[i] in (0x48, 0x4c) and t_raw[i + 1] == 0x8D and (t_raw[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", t_raw, i + 3)[0]
            if t_base + i + 7 + disp == gb_rva:
                gb_xrefs.append(hex(t_base + i))

    # Dump full disassembly around each geekbench xref strings + also check UTF-16LE geekbench
    gb_utf16 = ibtpgo_bytes.lower().find("geekbench".encode("utf-16le"))

    # Disassemble Cyberpunk2077 (0x8c7e0) and FarCry6 (0x89be0) — check .pdata entry for 0x89be0!
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pdata_raw = ibtpgo_bytes[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    pdata_fns = [struct.unpack_from("<III", pdata_raw, i * 12) for i in range(len(pdata_raw) // 12)]

    # Extract ALL 57 preset entries by walking 0x1fc4f0..0x1fcf55 AND comparing with repo application-presets.json
    repo_presets = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/application-presets.json").read_text(encoding="utf-8"))
    init_insns = disasm_range(pe, ibtpgo_bytes, 0x1fc4f0, 0x1fcf55)
    # Find ALL LEA rip targets in 0x80000..0x95000 (callbacks!)
    all_cb_leas = []
    for d in init_insns:
        if d["mnemonic"] == "lea" and "rip" in d["op_str"]:
            t = rip_target(d)
            if t and 0x80000 <= t < 0xa0000:
                all_cb_leas.append({"at": d["rva"], "cb_rva": hex(t), "cb_dec": t})

    # Inspect repo application-presets.json structure and check every preset's string & callback in binary
    rows = repo_presets.get("presets") or repo_presets.get("rows") or repo_presets.get("entries") or []
    verified_rows = 0
    bad_rows = []
    distinct_cbs_in_repo = set()
    for row in rows:
        name = row.get("name")
        cb = row.get("callback_rva") or 0
        str_rva = row.get("text_rva")
        if cb:
            distinct_cbs_in_repo.add(cb)
        if name and str_rva is not None:
            actual_str = read_cstr_rva(pe, ibtpgo_bytes, str_rva, 80)
            if actual_str == name:
                verified_rows += 1
            else:
                bad_rows.append({"name": name, "str_rva": hex(str_rva), "actual": actual_str})

    # Disassemble Cyberpunk2077 (0x8c7e0) and FarCry6 (0x89be0)
    def fn_dis(addr):
        for b, e, u in pdata_fns:
            if b <= addr < e:
                return {"bounds": [hex(b), hex(e)], "insns": disasm_range(pe, ibtpgo_bytes, b, e)}
        return {"bounds": None, "insns": disasm_range(pe, ibtpgo_bytes, addr, addr + 0x80)}

    # Check ALL 15 distinct callbacks' exact writes / instructions
    cb_summaries = {}
    for cb in sorted(distinct_cbs_in_repo):
        info = fn_dis(cb)
        strs = []
        for d in info["insns"]:
            t = rip_target(d)
            if t and 0x1753000 <= t < 0x215b000:
                s = read_cstr_rva(pe, ibtpgo_bytes, t, 80)
                if s and all(32 <= ord(c) < 127 for c in s):
                    strs.append(s)
        cb_summaries[hex(cb)] = {
            "bounds": info["bounds"],
            "insn_count": len(info["insns"]),
            "strings": strs,
            "writes_sample": [f"{d['rva']}: {d['mnemonic']} {d['op_str']}" for d in info["insns"] if d["mnemonic"] == "mov" and "[" in d["op_str"].split(",")[0] and "rsp" not in d["op_str"].split(",")[0] and "rbp" not in d["op_str"].split(",")[0]][:20],
        }

    return {
        "gb_rva": hex(gb_rva),
        "gb_xrefs": gb_xrefs,
        "gb_utf16_found": gb_utf16 != -1,
        "init_all_cb_leas_count": len(all_cb_leas),
        "init_distinct_cbs": sorted(set(x["cb_rva"] for x in all_cb_leas)),
        "repo_presets_keys": list(repo_presets.keys()),
        "repo_presets_count": len(rows),
        "verified_rows": verified_rows,
        "bad_rows": bad_rows,
        "distinct_cbs_in_repo_count": len(distinct_cbs_in_repo),
        "distinct_cbs_in_repo": [hex(x) for x in sorted(distinct_cbs_in_repo)],
        "cb_summaries": cb_summaries,
        "cb_diff_vs_init": sorted(set(hex(x) for x in distinct_cbs_in_repo) ^ set(x["cb_rva"] for x in all_cb_leas)),
        "cyberpunk_0x8c7e0": fn_dis(0x8c7e0)["insns"],
        "farcry6_0x89be0": fn_dis(0x89be0)["insns"][:40],
        "set_ibt_case_0x0d_dis": disasm_range(pe, ibtpgo_bytes, 0x2033b6, 0x2033e0),
        "set_ibt_case_0x21_dis": disasm_range(pe, ibtpgo_bytes, 0x2030ca, 0x2030f4),
        "set_ibt_case_0x5b_dis": disasm_range(pe, ibtpgo_bytes, 0x202e78, 0x202ea2),
    }


def check_a009_all_32_btf0():
    # Inspect actual JSON schema of SOTTR first + parse all 32 .bin files directly
    sottr_json = json.loads((SKR_DIR / "rsds_efa210c4-5b63-4543-920a-de1d24548b52_10.json").read_text(encoding="utf-8"))
    # Locate repo trace catalog and response schema
    repo_resp = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-response.json").read_text(encoding="utf-8"))
    repo_cat = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-catalog.json").read_text(encoding="utf-8"))

    # Inspect BTF0 parser directly from the binary format!
    # Check FlatBuffers BTF0: bytes 0..4 = root_offset (u32), bytes 4..8 = "BTF0"! Or is bytes 0..4 == "BTF0"?
    # Let's check actual first 64 bytes of 5a32250a-a46c-48d4-b885-19402d92d119.bin (SOTTR)
    sottr_bin = (SKR_DIR / "5a32250a-a46c-48d4-b885-19402d92d119.bin").read_bytes()
    hdr_hex = sottr_bin[:96].hex()
    # FlatBuffers root table inspection if bytes[4:8] == b'BTF0'
    def parse_btf0_fb(b: bytes):
        if len(b) >= 8 and b[4:8] == b"BTF0":
            root_off = struct.unpack_from("<I", b, 0)[0]
            vtable_rel = struct.unpack_from("<i", b, root_off)[0]
            vtable_off = root_off - vtable_rel
            vt_len, obj_len = struct.unpack_from("<HH", b, vtable_off)
            fields = []
            for fo in range(4, vt_len, 2):
                fpos = struct.unpack_from("<H", b, vtable_off + fo)[0]
                if fpos:
                    u32 = struct.unpack_from("<I", b, root_off + fpos)[0]
                    # Check if vector
                    vec_off = root_off + fpos + u32
                    vec_len = struct.unpack_from("<I", b, vec_off)[0] if vec_off + 4 <= len(b) else None
                    fields.append({"slot": (fo - 4) // 2, "fpos": fpos, "u32": u32, "target_off": vec_off, "vec_len_if_vec": vec_len})
            return {"format": "flatbuffers_BTF0", "root_off": root_off, "vt_len": vt_len, "obj_len": obj_len, "fields": fields}
        return {"format": "other", "magic_0_8": b[:8].hex()}

    sottr_parsed = parse_btf0_fb(sottr_bin)

    # Parse ALL 32 .json + .bin files!
    profiles = []
    tot_br = 0
    tot_rg = 0
    tot_bin_b = 0
    tot_reply_b = 0
    unique_mods = set()
    overhead_set = set()
    for jp in sorted(SKR_DIR.glob("*.json")):
        m = json.loads(jp.read_text(encoding="utf-8"))
        # Find matching bin via manifest or nested keys
        bin_name = None
        for k in ("trace_file", "traceFile", "trace_id", "traceId", "file", "file_name", "filename"):
            v = m.get(k)
            if isinstance(v, str) and (SKR_DIR / (v if v.endswith(".bin") else f"{v}.bin")).exists():
                bin_name = v if v.endswith(".bin") else f"{v}.bin"
                break
        if not bin_name:
            # recursive search for existing uuid.bin
            txt_m = json.dumps(m)
            for cand in re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", txt_m):
                if (SKR_DIR / f"{cand}.bin").exists():
                    bin_name = f"{cand}.bin"
                    break
        b = (SKR_DIR / bin_name).read_bytes()
        fb = parse_btf0_fb(b)
        # Extract module name
        mod = m.get("module_name") or m.get("image_name") or m.get("main_image") or m.get("name")
        if isinstance(mod, dict):
            mod = mod.get("name") or mod.get("file_name")
        if not mod:
            # check nested Trace/Images
            for k in ("image", "module", "binary", "exe"):
                if isinstance(m.get(k), str):
                    mod = m[k]
                    break
        # Find branch/range vectors directly from FlatBuffers BTF0 fields (or check record sizes 40/32)
        br_cnt = rg_cnt = None
        if fb["format"] == "flatbuffers_BTF0":
            # Identify which slots hold branch (40B) and range (32B) by checking total == 40*n + 32*m + overhead
            # Usually slot 0/1/2/3 — check exact pairs!
            for f1 in fb["fields"]:
                for f2 in fb["fields"]:
                    if f1["slot"] == f2["slot"]:
                        continue
                    n1, n2 = f1["vec_len_if_vec"], f2["vec_len_if_vec"]
                    if n1 is not None and n2 is not None and 0 < n1 < 10_000_000 and 0 < n2 < 10_000_000:
                        rem = len(b) - (40 * n1 + 32 * n2)
                        if 0 <= rem < 2048:
                            br_cnt, rg_cnt = n1, n2
                            overhead_set.add(rem)
                            break
                if br_cnt is not None:
                    break
        tot_bin_b += len(b)
        if br_cnt is not None:
            tot_br += br_cnt
            tot_rg += rg_cnt
        unique_mods.add(mod)
        profiles.append({
            "json": jp.name,
            "bin": bin_name,
            "mod": mod,
            "bin_size": len(b),
            "branches": br_cnt,
            "ranges": rg_cnt,
            "bin_overhead": len(b) - (40 * br_cnt + 32 * rg_cnt) if br_cnt is not None else None,
        })

    # Verify against repo package-trace-response.json
    return {
        "sottr_json": sottr_json,
        "sottr_hdr_hex": hdr_hex,
        "sottr_parsed": sottr_parsed,
        "profile_count": len(profiles),
        "unique_modules_count": len(unique_mods),
        "unique_modules": sorted(str(x) for x in unique_mods),
        "total_branches": tot_br,
        "total_ranges": tot_rg,
        "total_bin_bytes": tot_bin_b,
        "expected_reply_bytes_if_plus_72_each": tot_bin_b + 72 * len(profiles),
        "overhead_values_in_bin": sorted(overhead_set),
        "repo_resp_keys": list(repo_resp.keys()),
        "repo_cat_keys": list(repo_cat.keys()),
        "repo_resp_sample": {k: (v if not isinstance(v, list) else f"<list len={len(v)}>") for k, v in repo_resp.items()},
        "profiles": profiles,
    }


def check_a014_extra(ibtpgo_bytes, pe):
    # Check PerformanceController constants inside 0x10b823 function + mt19937 seed 5489 anywhere in .text
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pdata_raw = ibtpgo_bytes[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    pc_fn = None
    for i in range(len(pdata_raw) // 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, i * 12)
        if b <= 0x10b823 < e:
            pc_fn = (b, e)
            break
    # Search 0x1571 (5489) in .text 0x50000..0x200000
    t_off = pe.get_offset_from_rva(0x1000)
    t_size = 0x208000
    mt_hits = [hex(0x1000 + m.start()) for m in re.finditer(b"\x71\x15\x00\x00", ibtpgo_bytes[t_off:t_off + t_size])]
    # Check DptfPolicyApplicationOptimizer.dll for MSR constants (0x1a4, 0xc8f, 0xc90, 0x1320, etc.) & Prefetch names
    dptf_bytes = (DTT_DIR / "DptfPolicyApplicationOptimizer.dll").read_bytes()
    dptf_strs = sorted(set(m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[A-Za-z0-9_]{3,}(?:Prefetch|L3|Cat|Rdt|Clos)[A-Za-z0-9_]{0,40}", dptf_bytes)))[:35]
    # Check APO_PROCS64.dll for "HookMask" or Detour strings/imports
    apo_bytes = (KPE_DIR / "APO_PROCS64.dll").read_bytes()
    apo_all_strs = sorted(set(m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[ -~]{6,80}", apo_bytes)))
    apo_interesting = [s for s in apo_all_strs if any(k in s.lower() for k in ("hook", "mask", "ibt", "apo", "detour", "reg", "kernel", "proc", "param"))]
    # Check kpe_apo.sys registry/parameter strings
    sys_bytes = (KPE_DIR / "kpe_apo.sys").read_bytes()
    sys_w = [m.group(0).decode("utf-16le", "replace") for m in re.finditer(rb"(?:[ -~]\x00){5,80}", sys_bytes)]
    sys_interesting = sorted(set(s for s in sys_w if any(k in s.lower() for k in ("hook", "mask", "apo", "ibt", "param", "base"))))
    return {
        "pc_fn_bounds": [hex(pc_fn[0]), hex(pc_fn[1])] if pc_fn else None,
        "mt19937_5489_in_clang_text": mt_hits[:10],
        "dptf_sample_strs": dptf_strs,
        "apo_procs64_interesting_strs": apo_interesting[:30],
        "kpe_apo_sys_interesting_wstrs": sys_interesting[:30],
    }


def check_a016_ref_counts():
    all_files = [p for p in (REPO / "ibot/reference").rglob("*") if p.is_file()]
    by_ext = {}
    for p in all_files:
        by_ext[p.suffix or "<none>"] = by_ext.get(p.suffix or "<none>", 0) + 1
    top_dirs = {}
    for p in all_files:
        rel = p.relative_to(REPO / "ibot/reference")
        key = rel.parts[0] if len(rel.parts) > 1 else "<root>"
        top_dirs[key] = top_dirs.get(key, 0) + 1
    rc = json.loads((REPO / "ibot/evidence/retained-checkpoints.json").read_text(encoding="utf-8"))
    return {"total_files": len(all_files), "by_ext": by_ext, "top_dirs": top_dirs, "retained_provenance": rc.get("provenance"), "retained_inputs": rc.get("inputs")}


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    out = {
        "A-001_acq": check_a001_kpe_cab(),
        "A-003_debug": check_a003_debug_dirs(ibtpgo_bytes, pe),
        "A-005_rtti": check_a005_rtti_full(ibtpgo_bytes, pe),
        "A-006_apo": check_a006_apo_details(ibtpgo_bytes, pe),
        "A-007_a008": check_a007_a008(ibtpgo_bytes, pe),
        "A-009_btf0": check_a009_all_32_btf0(),
        "A-014_extra": check_a014_extra(ibtpgo_bytes, pe),
        "A-016_ref": check_a016_ref_counts(),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("A-003 debug:", out["A-003_debug"])
    print("A-005 rtti:", out["A-005_rtti"])
    print("A-006 segs_cnt:", out["A-006_apo"]["segments_count"])
    for s in out["A-006_apo"]["segments"]:
        if s["ibt_true_count"] > 0 or s["has_290k"] or s["idx"] in (0, 3, 4, 5, 9):
            print(f"  seg {s['idx']:02d}: uncomp={s['uncomp']} ibt_true={s['ibt_true_count']} def_true={s['has_ibt_default_true']} has290={s['has_290k']} skus={s['sku_hits'][:8]}")
    a78 = out["A-007_a008"]
    print("A-007 gb_xrefs:", a78["gb_xrefs"], "utf16:", a78["gb_utf16_found"])
    print("A-008 verified:", a78["verified_rows"], "/", a78["repo_presets_count"], "bad:", a78["bad_rows"], "distinct_cbs_repo:", a78["distinct_cbs_in_repo_count"], "diff_vs_init:", a78["cb_diff_vs_init"])
    a9 = out["A-009_btf0"]
    print("A-009 profiles:", a9["profile_count"], "unique_mods:", a9["unique_modules_count"], "br:", a9["total_branches"], "rg:", a9["total_ranges"], "bin_B:", a9["total_bin_bytes"], "reply_if_+72:", a9["expected_reply_bytes_if_plus_72_each"], "overhead:", a9["overhead_values_in_bin"])
    print("A-009 sottr_parsed:", a9["sottr_parsed"])
    print("A-014_extra mt5489:", out["A-014_extra"]["mt19937_5489_in_clang_text"], "apo_strs:", out["A-014_extra"]["apo_procs64_interesting_strs"][:10], "sys_wstrs:", out["A-014_extra"]["kpe_apo_sys_interesting_wstrs"][:10])
    print("A-016_ref:", out["A-016_ref"]["total_files"], out["A-016_ref"]["by_ext"])


if __name__ == "__main__":
    main()
