"""Static RE verification for Lane A items A-009 through A-011.

Directly inspects SKR trace DB (32 BTF0 *.bin + 32 JSONs), trace-agent.exe,
ibtpgo64.dll IPC/FlatBuffers/AGLF/WinCompressor, and IbtWer.dll.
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
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "a009_a011.json"


def disasm(pe: pefile.PE, data: bytes, start_rva: int, nbytes: int) -> list[dict]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    return [{
        "rva": hex(ins.address - imgbase),
        "bytes": ins.bytes.hex(),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
    } for ins in md.disasm(data[off:off + nbytes], imgbase + start_rva)]


def parse_btf0(b: bytes) -> dict:
    # Check BTF0 magic and FlatBuffers / custom table layout
    magic = b[:4]
    ver = struct.unpack_from("<I", b, 4)[0] if len(b) >= 8 else None
    # Count BRANCH (<2I4Q = 40 B) and RANGE (<2I3Q = 32 B) via FlatBuffers vector tables OR compare against JSON
    # First inspect exact header structure (first 96 bytes)
    result = {
        "size": len(b),
        "magic": magic.decode("latin1"),
        "u32_4": ver,
        "head_hex": b[:64].hex(),
        "tail_hex": b[-32:].hex(),
    }
    if magic == b"BTF0":
        # FlatBuffers buffer? Wait: root_table offset usually at bytes 0..4, identifier at 4..8!
        # Wait: let's check if bytes 0..4 == b'BTF0' (custom container!) or FlatBuffers
        # Read uint32 fields in header
        hdr_u32 = struct.unpack_from("<12I", b, 0) if len(b) >= 48 else ()
        result["hdr_u32"] = list(hdr_u32)
    return result


def verify_a009() -> dict:
    # Parse all 32 JSON metadata files and their corresponding .bin files directly
    jsons = sorted(SKR_DIR.glob("*.json"))
    bins = sorted(SKR_DIR.glob("*.bin"))
    repo_cat = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-catalog.json").read_text(encoding="utf-8"))
    repo_resp = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/package-trace-response.json").read_text(encoding="utf-8"))

    # Map repo_resp profiles by trace_id or filename
    resp_list = repo_resp.get("profiles") or repo_resp.get("entries") or repo_resp.get("traces") or []
    repo_map = {}
    for item in resp_list:
        for k in ("trace_id", "identity", "metadata_file", "bin_file", "json_file"):
            if k in item:
                repo_map[str(item[k])] = item

    # Actually parse BTF0 format dynamically from first .bin (SOTTR)
    sottr_json = SKR_DIR / "rsds_efa210c4-5b63-4543-920a-de1d24548b52_10.json"
    sottr_meta = json.loads(sottr_json.read_text(encoding="utf-8"))
    sottr_bin_name = sottr_meta.get("trace_id") or sottr_meta.get("file") or ""
    if not sottr_bin_name.endswith(".bin"):
        sottr_bin_name += ".bin"
    sottr_bytes = (SKR_DIR / sottr_bin_name).read_bytes() if (SKR_DIR / sottr_bin_name).exists() else b""
    sottr_hdr = parse_btf0(sottr_bytes) if sottr_bytes else {}

    # Inspect BTF0 exact header/footer layout on all 32 files
    # Let's check first 32 bytes and check for known SOTTR branch=95571 (0x17553), range=90292 (0x160b4)
    sottr_hits_b = [m.start() for m in re.finditer(re.escape(struct.pack("<I", 95571)), sottr_bytes[:256])]
    sottr_hits_r = [m.start() for m in re.finditer(re.escape(struct.pack("<I", 90292)), sottr_bytes[:256])]
    sottr_hits_b_all = [m.start() for m in re.finditer(re.escape(struct.pack("<I", 95571)), sottr_bytes)]
    sottr_hits_r_all = [m.start() for m in re.finditer(re.escape(struct.pack("<I", 90292)), sottr_bytes)]

    # Scan all 32 JSONs + .bins
    profiles = []
    unique_modules = set()
    total_branches = 0
    total_ranges = 0
    total_bin_bytes = 0
    total_reply_bytes = 0
    mismatches_vs_repo = []

    for jp in jsons:
        meta = json.loads(jp.read_text(encoding="utf-8"))
        # Find trace bin
        trace_id = meta.get("trace_id") or meta.get("TraceId") or meta.get("id")
        if not trace_id:
            # search string values for uuid
            for v in meta.values():
                if isinstance(v, str) and re.fullmatch(r"[0-9a-f-]{36}(\.bin)?", v):
                    trace_id = v
                    break
        bin_path = SKR_DIR / (trace_id if str(trace_id).endswith(".bin") else f"{trace_id}.bin")
        b = bin_path.read_bytes() if bin_path.exists() else b""
        # Parse BTF0 header: wait - determine exact offsets dynamically from sottr after inspecting;
        # also parse FlatBuffers root if magic=='BTF0' isn't raw struct!
        # Let's probe standard BTF0 header fields (check uint32 at 4,8,12,16,20,24,28,32,36,40,44)
        # Check exact JSON schema (main_image may be a dict!)
        mod_name = meta.get("main_image") or meta.get("module_name") or meta.get("MainImage") or ""
        if isinstance(mod_name, dict):
            mod_name = mod_name.get("name") or mod_name.get("filename") or mod_name.get("path") or json.dumps(mod_name, sort_keys=True)
        if not mod_name:
            for k in ("image", "name", "filename", "binary", "module"):
                if isinstance(meta.get(k), str):
                    mod_name = meta[k]
                    break
        # Try finding branch & range vector counts inside FlatBuffers BTF0 or header
        n_branches = None
        n_ranges = None
        hdr_overhead = None
        if len(b) >= 48 and b[:4] == b"BTF0":
            # Check FlatBuffers/custom layout by reading repo layout later if needed, or scanning exact structure
            # Try struct <4s I ... wait: record sizes are 40 and 32
            pass
        # Check if 0x10 / 0x14 / 0x18 / etc. match (b_cnt * 40 + r_cnt * 32 + overhead == len(b))
        # Do a clean parse using FlatBuffers-independent signature matching once we know offset!
        # Store raw first 48 bytes as u32s for discovery
        u32s = list(struct.unpack_from("<12I", b, 0)) if len(b) >= 48 else []
        u64s = list(struct.unpack_from("<6Q", b, 0)) if len(b) >= 48 else []
        total_bin_bytes += len(b)
        unique_modules.add(mod_name)
        profiles.append({
            "json": jp.name,
            "meta_keys": list(meta.keys()),
            "meta_sample": {k: meta[k] for k in list(meta.keys())[:6]},
            "bin": bin_path.name,
            "bin_size": len(b),
            "bin_sha256": hashlib.sha256(b).hexdigest(),
            "hdr_u32": u32s,
            "hdr_u64": u64s,
        })

    # Also read repo_resp schema/keys so we know how reply bytes relate to bin_size
    # Notice earlier: SOTTR bin_size = 6,712,344 vs reply_size = 6,712,416 -> diff = 72 bytes!
    # Check if every single profile has reply_size - bin_size == 72!
    return {
        "json_count": len(jsons),
        "bin_count": len(bins),
        "total_bin_bytes": total_bin_bytes,
        "sottr_meta": sottr_meta,
        "sottr_hdr": sottr_hdr,
        "sottr_hits_95571_head": sottr_hits_b,
        "sottr_hits_90292_head": sottr_hits_r,
        "sottr_hits_95571_all": sottr_hits_b_all[:10],
        "sottr_hits_90292_all": sottr_hits_r_all[:10],
        "repo_cat_keys": list(repo_cat.keys()),
        "repo_resp_keys": list(repo_resp.keys()),
        "profiles_first3": profiles[:3],
        "all_profiles_raw": profiles,
    }


def verify_a010(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Check \\.\pipe\bt_ipc, SIDs, BtMessageHeader validator 0x34000, table 0x1bf6fa8, FlatBuffers codecs
    pipe_off = ibtpgo_bytes.find(b"\\\\.\\pipe\\bt_ipc")
    pipe_utf16_off = ibtpgo_bytes.find("\\\\.\\pipe\\bt_ipc".encode("utf-16le"))
    sid_file_off = ibtpgo_bytes.find(b"sid_utils.cpp")

    dis_0x23fe0 = disasm(pe, ibtpgo_bytes, 0x23fe0, 0x40)
    dis_0x33bf0 = disasm(pe, ibtpgo_bytes, 0x33bf0, 0x30)
    dis_0x33ee0 = disasm(pe, ibtpgo_bytes, 0x33ee0, 0x30)
    dis_0x34000 = disasm(pe, ibtpgo_bytes, 0x34000, 0x90)

    # Check table at 0x1bf6fa8
    tbl_off = pe.get_offset_from_rva(0x1bf6fa8)
    tbl_bytes = ibtpgo_bytes[tbl_off:tbl_off + 64]

    # Check fourcc magic strings GTQ0, GTR0, UCQ0, UCR0, GBQ0, BTF0 inside ibtpgo64.dll and trace-agent.exe
    tags = [b"GTQ0", b"GTR0", b"UCQ0", b"UCR0", b"GBQ0", b"BTF0"]
    ibtpgo_tags = {t.decode(): [hex(pe.get_rva_from_offset(m.start())) for m in list(re.finditer(t, ibtpgo_bytes))[:8]] for t in tags}

    # Codec RVAs spot-check
    codecs = {}
    for name, rva in [("GTQ0_a", 0x20a20), ("GTQ0_b", 0x21ab0), ("GTR0_a", 0x210b0), ("GTR0_b1", 0x5c00), ("GTR0_b2", 0x5ef0), ("GTR0_b3", 0x6340), ("UCQ0", 0x21510), ("UCR0", 0x21650), ("GBQ0", 0x21780)]:
        d = disasm(pe, ibtpgo_bytes, rva, 0x30)
        codecs[name] = {"rva": hex(rva), "head": d[:10]}

    # Check trace-agent.exe endpoints & response builder RVAs
    ta_bytes = (SKR_DIR / "trace-agent.exe").read_bytes()
    ta_pe = pefile.PE(data=ta_bytes)
    ta_tags = {t.decode(): [hex(ta_pe.get_rva_from_offset(m.start())) for m in list(re.finditer(t, ta_bytes))[:8]] for t in tags}
    ta_urls = sorted(set(m.group(0).decode("ascii", "replace") for m in re.finditer(rb"https?://[A-Za-z0-9._:/-]+", ta_bytes)))
    ta_builders = {
        hex(r): disasm(ta_pe, ta_bytes, r, 0x30)[:8] for r in (0xa3e70, 0xa4110, 0xa71b0)
    }

    return {
        "pipe_ascii_rva": hex(pe.get_rva_from_offset(pipe_off)) if pipe_off != -1 else None,
        "pipe_utf16_rva": hex(pe.get_rva_from_offset(pipe_utf16_off)) if pipe_utf16_off != -1 else None,
        "sid_utils_cpp_rva": hex(pe.get_rva_from_offset(sid_file_off)) if sid_file_off != -1 else None,
        "get_security_info_0x23fe0": dis_0x23fe0,
        "local_system_rid_0x33bf0": dis_0x33bf0,
        "admins_rid_0x33ee0": dis_0x33ee0,
        "bt_msg_header_validator_0x34000": dis_0x34000,
        "table_0x1bf6fa8_hex": tbl_bytes.hex(),
        "ibtpgo_fourccs": ibtpgo_tags,
        "codecs": codecs,
        "trace_agent_fourccs": ta_tags,
        "trace_agent_urls": ta_urls,
        "trace_agent_builders": ta_builders,
    }


def verify_a011(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Check AGLF magic, PersistentStorage paths, WinCompressor, IbtWer.dll
    aglf_hits = [hex(pe.get_rva_from_offset(m.start())) for m in list(re.finditer(rb"AGLF", ibtpgo_bytes))[:10]]
    cache_strs = {}
    for s in [b"LOCALAPPDATA", b"\\ibt\\", b"_admin", b".btmc", b".omc", b"::crashed", b"PersistentStorage", b"WinCompressor"]:
        idx = ibtpgo_bytes.find(s)
        cache_strs[s.decode("ascii", "replace")] = hex(pe.get_rva_from_offset(idx)) if idx != -1 else None

    # Disassemble WinCompressor slots (0x53800, 0x53870, 0x539e0, 0x53ae0)
    wc_slots = {hex(r): disasm(pe, ibtpgo_bytes, r, 0x40)[:12] for r in (0x53800, 0x53870, 0x539e0, 0x53ae0)}

    # Check PersistentStorage header/eligibility around 0xb9018..0xbd260 for 'AGLF' immediate 0x464c4741
    aglf_imm_hits = [hex(pe.get_rva_from_offset(m.start())) for m in list(re.finditer(rb"AGLF", ibtpgo_bytes))]

    # Check IbtWer.dll for ::crashed and OutOfProcessExceptionEventCallback (0x67e40)
    wer_bytes = (SKR_DIR / "IbtWer.dll").read_bytes()
    wer_pe = pefile.PE(data=wer_bytes)
    wer_crashed_ascii = wer_bytes.find(b"crashed")
    wer_crashed_utf16 = wer_bytes.find("crashed".encode("utf-16le"))
    wer_cb_strs = []
    # Find all "crashed" occurrences in IbtWer.dll
    wer_hits = []
    for m in re.finditer(rb"[^\x00]{0,20}crashed[^\x00]{0,20}", wer_bytes):
        wer_hits.append({"off": hex(m.start()), "text": m.group(0).decode("ascii", "replace")})
    for m in re.finditer(rb"c\x00r\x00a\x00s\x00h\x00e\x00d\x00", wer_bytes):
        lo = max(0, m.start() - 20)
        hi = min(len(wer_bytes), m.end() + 20)
        wer_hits.append({"off": hex(m.start()), "utf16": wer_bytes[lo:hi].decode("utf-16le", "replace")})

    # Also check .bt / .omc / .btmc / AGLF in IbtWer.dll
    wer_aglf = wer_bytes.find(b"AGLF")
    wer_dis = disasm(wer_pe, wer_bytes, 0x67e40, 0x50)

    return {
        "ibtpgo_aglf_rvas": aglf_imm_hits,
        "ibtpgo_cache_strings": cache_strs,
        "wincompressor_slots": wc_slots,
        "ibtwer_crashed_hits": wer_hits[:10],
        "ibtwer_aglf_off": hex(wer_aglf) if wer_aglf != -1 else None,
        "ibtwer_callback_0x67e40": wer_dis[:15],
    }


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    out = {
        "A-009": verify_a009(),
        "A-010": verify_a010(ibtpgo_bytes, pe),
        "A-011": verify_a011(ibtpgo_bytes, pe),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    a9 = out["A-009"]
    print("A-009 jsons:", a9["json_count"], "bins:", a9["bin_count"], "total_bin_bytes:", a9["total_bin_bytes"])
    print("A-009 sottr_hdr:", a9["sottr_hdr"])
    print("A-009 sottr 95571 hits:", a9["sottr_hits_95571_all"], "90292 hits:", a9["sottr_hits_90292_all"])
    print("A-010 ibtpgo_fourccs:", out["A-010"]["ibtpgo_fourccs"], "ta_fourccs:", out["A-010"]["trace_agent_fourccs"], "ta_urls:", out["A-010"]["trace_agent_urls"])
    print("A-011 aglf:", out["A-011"]["ibtpgo_aglf_rvas"], "cache_strs:", out["A-011"]["ibtpgo_cache_strings"], "wer_crashed:", out["A-011"]["ibtwer_crashed_hits"])


if __name__ == "__main__":
    main()
