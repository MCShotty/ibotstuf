"""Static RE verification for Lane A items A-006 through A-008.

Directly inspects kpe_apo_ext.inf, apo.config (LZMA_ALONE), and ibtpgo64.dll.
"""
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
DTT_DIR = EXTRACTED / r"packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "a006_a008.json"


def disasm(pe: pefile.PE, data: bytes, start_rva: int, end_rva: int) -> list[dict]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    res = []
    for ins in md.disasm(data[off:off + (end_rva - start_rva)], imgbase + start_rva):
        res.append({
            "rva": hex(ins.address - imgbase),
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
        })
    return res


def read_cstr_rva(pe: pefile.PE, data: bytes, rva: int, max_len: int = 256) -> str:
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return ""
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def verify_a006(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # 1. kpe_apo_ext.inf PCI IDs
    inf_text = (KPE_DIR / "kpe_apo_ext.inf").read_text(encoding="utf-8", errors="replace")
    pci_ids = sorted(set(re.findall(r"PCI\\VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4}", inf_text)))

    # 2. apo.config LZMA_ALONE segments (scan for 0x5d 0x00 0x00 0x80 0x00 or use header)
    apo_bytes = (DTT_DIR / "configuration" / "apo.config").read_bytes()
    # Try header scanning matching standard LZMA_ALONE props=0x5d dict=8MB/16MB/etc
    segments = []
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
                        parsed_summary = {}
                        txt = out_b.decode("utf-8", "replace")
                        if txt.lstrip().startswith("{") or txt.lstrip().startswith("["):
                            try:
                                j = json.loads(txt)
                                parsed_summary["is_json"] = True
                                parsed_summary["text_preview"] = txt[:240]
                                if isinstance(j, dict):
                                    parsed_summary["top_keys"] = list(j.keys())[:20]
                                # Extract IBTSupported, IBTDefaultEnabled, CPUID, 290K, game counts
                                parsed_summary["has_290k"] = "290k" in txt.lower()
                                parsed_summary["has_ibt"] = "ibt" in txt.lower()
                                parsed_summary["ibt_supported_hits"] = re.findall(r'"IBTSupported"\s*:\s*\w+', txt)
                                parsed_summary["ibt_default_hits"] = re.findall(r'"IBTDefaultEnabled"\s*:\s*\w+', txt)
                                parsed_summary["cpuid_hits"] = sorted(set(re.findall(r'0x[0-9A-Fa-f]{4,6}', txt)))
                                parsed_summary["sku_hits"] = sorted(set(re.findall(r'2\d0K\s*Plus|3\d\dH|285K|265K|245K', txt, re.I)))
                            except Exception as e:
                                parsed_summary["json_err"] = str(e)
                        else:
                            parsed_summary["is_json"] = False
                            parsed_summary["text_preview"] = txt[:200]
                        segments.append({
                            "index": len(segments),
                            "offset_hex": hex(pos),
                            "comp_size": consumed,
                            "uncomp_size": uncomp_len,
                            "sha256": hashlib.sha256(out_b).hexdigest(),
                            "summary": parsed_summary,
                        })
                        pos += consumed
                        continue
                except Exception:
                    pass
        pos += 1

    # Also test repo's decode_apo_config.py if helpful? No, stay direct on raw bytes!
    # Check CPUID(0) == GenuineIntel at 0x1fd8ae..0x1fd8dd and jump to 0x1fd9c5
    cpuid_dis = disasm(pe, ibtpgo_bytes, 0x1fd8a0, 0x1fd900)
    # Check for 290K / SKU strings inside ibtpgo64.dll
    sku_needles = [b"290K", b"270K", b"250K", b"285K", b"386H", b"356H", b"Arrow Lake", b"Panther Lake", b"GenuineIntel"]
    ibtpgo_sku_hits = {n.decode(): ibtpgo_bytes.find(n) != -1 for n in sku_needles}

    return {
        "kpe_apo_ext_pci_ids": pci_ids,
        "apo_config_size": len(apo_bytes),
        "apo_config_sha256": hashlib.sha256(apo_bytes).hexdigest(),
        "apo_config_header_hex": apo_bytes[:64].hex(),
        "lzma_segments_count": len(segments),
        "lzma_segments": segments,
        "ibtpgo_cpuid_0x1fd8a0_0x1fd900": cpuid_dis,
        "ibtpgo_sku_string_hits": ibtpgo_sku_hits,
    }


def verify_a007(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # 1. Inspect SetIbtConfig (0x202ac0) jump table at 0x1ecea2c
    jt_rva = 0x1ecea2c
    jt_off = pe.get_offset_from_rva(jt_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    jt_entries = []
    for i in range(120):
        disp = struct.unpack_from("<i", ibtpgo_bytes, jt_off + i * 4)[0]
        target_rva = (imgbase + jt_rva + disp) - imgbase
        # Jump table entries in x64 MSVC/clang-cl are either RVA-relative to ImageBase or table base
        t_img = disp
        t_tbl = jt_rva + disp
        if 0x202ac0 <= t_img < 0x204000:
            jt_entries.append({"case": i, "target_rva": hex(t_img), "mode": "imagebase_rel"})
        elif 0x202ac0 <= t_tbl < 0x204000:
            jt_entries.append({"case": i, "target_rva": hex(t_tbl), "mode": "table_rel"})
        else:
            break
    set_ibt_dis_head = disasm(pe, ibtpgo_bytes, 0x202ac0, 0x202b30)

    # 2. Check register_compiled_numeric_ids 0x69426..0x69987
    reg_dis = disasm(pe, ibtpgo_bytes, 0x69420, 0x69990)
    numeric_id_refs = [d for d in reg_dis if "fd89" in d["op_str"] or "fd8a" in d["op_str"] or "fffffd" in d["op_str"]]
    calls_in_reg = [d for d in reg_dis if d["mnemonic"] == "call"]
    # Also find all rip-relative strings inside 0x69420..0x69990
    reg_strs = []
    for d in reg_dis:
        m = re.search(r"rip \+ (0x[0-9a-f]+)", d["op_str"])
        if m and d["mnemonic"] == "lea":
            ins_rva = int(d["rva"], 16)
            ins_len = len(bytes.fromhex(d["bytes"]))
            target_rva = ins_rva + ins_len + int(m.group(1), 16)
            s = read_cstr_rva(pe, ibtpgo_bytes, target_rva, 120)
            if s and all(32 <= ord(ch) < 127 for ch in s[:min(len(s), 10)]):
                reg_strs.append({"at": d["rva"], "str_rva": hex(target_rva), "str": s})

    # 3. Search Geekbench across ibtpgo64.dll
    gb_hits = []
    pos = 0
    low = ibtpgo_bytes.lower()
    while True:
        idx = low.find(b"geekbench", pos)
        if idx == -1:
            break
        lo = max(0, idx - 32)
        hi = min(len(ibtpgo_bytes), idx + 80)
        # extract enclosing cstring
        s_start = ibtpgo_bytes.rfind(b"\x00", max(0, idx - 256), idx) + 1
        s_end = ibtpgo_bytes.find(b"\x00", idx, min(len(ibtpgo_bytes), idx + 256))
        if s_end == -1:
            s_end = hi
        rva = None
        try:
            rva = hex(pe.get_rva_from_offset(s_start))
        except Exception:
            pass
        gb_hits.append({"file_off": hex(s_start), "rva": rva, "text": ibtpgo_bytes[s_start:s_end].decode("ascii", "replace")})
        pos = idx + 9

    return {
        "set_ibt_config_head": set_ibt_dis_head,
        "jump_table_rva": hex(jt_rva),
        "jump_table_case_count": len(jt_entries),
        "jump_table_sample_cases": {
            "case_0x0d": next((e for e in jt_entries if e["case"] == 0x0d), None),
            "case_0x21": next((e for e in jt_entries if e["case"] == 0x21), None),
            "case_0x5b": next((e for e in jt_entries if e["case"] == 0x5b), None),
        },
        "register_numeric_ids_hits": numeric_id_refs,
        "register_numeric_ids_strings": reg_strs,
        "register_numeric_ids_call_count": len(calls_in_reg),
        "geekbench_hits_count": len(gb_hits),
        "geekbench_hits": gb_hits,
    }


def verify_a008(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Disassemble preset table initializer 0x1fc4f0..0x1fcf52
    insns = disasm(pe, ibtpgo_bytes, 0x1fc4f0, 0x1fcf55)
    # Extract string LEAs and callback LEAs and stores with [reg + disp]
    # Also cross-check with repo's application-presets.json to verify every single one of 57 entries directly
    repo_presets = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/application-presets.json").read_text(encoding="utf-8"))
    preset_items = []
    # Find all distinct callbacks referenced in 0x1fc4f0..0x1fcf55
    cbs = set()
    str_refs = []
    for d in insns:
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", d["op_str"])
        if m and d["mnemonic"] == "lea":
            ins_rva = int(d["rva"], 16)
            ins_len = len(bytes.fromhex(d["bytes"]))
            delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            tgt = ins_rva + ins_len + delta
            if 0x87000 <= tgt < 0x8f000:
                cbs.add(tgt)
            elif 0x1753000 <= tgt < 0x215b000:
                s = read_cstr_rva(pe, ibtpgo_bytes, tgt, 80)
                if s and all(32 <= ord(c) < 127 for c in s):
                    str_refs.append({"at": d["rva"], "tgt": hex(tgt), "str": s})

    # Inspect the 15 distinct callbacks + Cyberpunk2077 (0x8c7e0) + FarCry6 (0x89be0)
    cb_details = {}
    # Find end of each callback from .pdata
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pdata_raw = ibtpgo_bytes[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    fn_bounds = {}
    for i in range(len(pdata_raw) // 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, i * 12)
        if b in cbs:
            fn_bounds[b] = (b, e)

    for cb in sorted(cbs):
        b, e = fn_bounds.get(cb, (cb, cb + 0x100))
        c_insns = disasm(pe, ibtpgo_bytes, b, e)
        # Collect string references and immediate writes
        c_strs = []
        for d in c_insns:
            m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", d["op_str"])
            if m and d["mnemonic"] == "lea":
                ins_rva = int(d["rva"], 16)
                ins_len = len(bytes.fromhex(d["bytes"]))
                delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                tgt = ins_rva + ins_len + delta
                if 0x1753000 <= tgt < 0x215b000:
                    s = read_cstr_rva(pe, ibtpgo_bytes, tgt, 80)
                    if s and all(32 <= ord(c) < 127 for c in s):
                        c_strs.append(s)
        cb_details[hex(cb)] = {
            "bounds": [hex(b), hex(e)],
            "insn_count": len(c_insns),
            "strings": c_strs,
            "disasm": c_insns if cb in (0x8c7e0, 0x89be0) else c_insns[:25],
        }

    # Check if ANY string in 0x1fc4f0..0x1fcf55 or callbacks mentions DoVect/DeVector/ReVect/Geekbench
    vect_hits_in_cbs = {k: [s for s in v["strings"] if "vect" in s.lower()] for k, v in cb_details.items() if any("vect" in s.lower() for s in v["strings"])}

    # Check for "nvwgf2umx.dll" default target image list reference
    nv_off = ibtpgo_bytes.find(b"nvwgf2umx.dll")
    nv_rva = hex(pe.get_rva_from_offset(nv_off)) if nv_off != -1 else None

    return {
        "init_insn_count": len(insns),
        "distinct_callbacks_found_in_init": [hex(x) for x in sorted(cbs)],
        "distinct_callbacks_count": len(cbs),
        "string_refs_count": len(str_refs),
        "sample_string_refs": str_refs[:30],
        "callbacks": cb_details,
        "vect_hits_in_callbacks": vect_hits_in_cbs,
        "nvwgf2umx_dll_rva": nv_rva,
        "geekbench_in_init_strings": [r for r in str_refs if "geek" in r["str"].lower()],
        "repo_presets_keys": list(repo_presets.keys()),
    }


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    out = {
        "A-006": verify_a006(ibtpgo_bytes, pe),
        "A-007": verify_a007(ibtpgo_bytes, pe),
        "A-008": verify_a008(ibtpgo_bytes, pe),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("A-006 PCI:", out["A-006"]["kpe_apo_ext_pci_ids"], "LZMA segs:", out["A-006"]["lzma_segments_count"], "SKU hits in ibtpgo:", out["A-006"]["ibtpgo_sku_string_hits"])
    for s in out["A-006"]["lzma_segments"]:
        print(f"  seg {s['index']:02d} off={s['offset_hex']} comp={s['comp_size']} uncomp={s['uncomp_size']} ibt={s['summary'].get('ibt_supported_hits')} def={s['summary'].get('ibt_default_hits')} skus={s['summary'].get('sku_hits')} cpuids={s['summary'].get('cpuid_hits')[:4]}")
    print("A-007 jt_cases:", out["A-007"]["jump_table_case_count"], "sample:", out["A-007"]["jump_table_sample_cases"], "num_ids:", out["A-007"]["register_numeric_ids_hits"], "gb_hits:", out["A-007"]["geekbench_hits_count"])
    for h in out["A-007"]["geekbench_hits"]:
        print("  GB:", h["rva"], h["text"][:100])
    print("A-008 cbs:", out["A-008"]["distinct_callbacks_count"], out["A-008"]["distinct_callbacks_found_in_init"], "vect_hits:", out["A-008"]["vect_hits_in_callbacks"], "nv_rva:", out["A-008"]["nvwgf2umx_dll_rva"])


if __name__ == "__main__":
    main()
