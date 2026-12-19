"""Static RE verification for Lane A items A-001 through A-005.

Directly inspects PlatformPerformancePackageInstaller (1).exe and work/extracted/.
"""
import datetime
import hashlib
import json
import pathlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
INSTALLER = ROOT / "PlatformPerformancePackageInstaller (1).exe"
EXTRACTED = ROOT / "work" / "extracted"
KPE_DIR = EXTRACTED / r"packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
DTT_DIR = EXTRACTED / r"packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "a001_a005.json"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha512_bytes(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def get_version_info(pe: pefile.PE) -> dict:
    fixed = None
    strings = {}
    if hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO:
        ffi = pe.VS_FIXEDFILEINFO[0]
        fixed = f"{ffi.FileVersionMS >> 16}.{ffi.FileVersionMS & 0xffff}.{ffi.FileVersionLS >> 16}.{ffi.FileVersionLS & 0xffff}"
        prod_fixed = f"{ffi.ProductVersionMS >> 16}.{ffi.ProductVersionMS & 0xffff}.{ffi.ProductVersionLS >> 16}.{ffi.ProductVersionLS & 0xffff}"
    else:
        prod_fixed = None
    if hasattr(pe, "FileInfo"):
        for fi in pe.FileInfo:
            for entry in fi:
                if entry.Key == b"StringFileInfo":
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            strings[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    return {"fixed_file_version": fixed, "fixed_product_version": prod_fixed, "strings": strings}


def rva_to_off(pe: pefile.PE, rva: int) -> int:
    return pe.get_offset_from_rva(rva)


def read_cstr(data: bytes, off: int, max_len: int = 512) -> str:
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = off + max_len
    return data[off:end].decode("ascii", "replace")


def disasm(pe: pefile.PE, data: bytes, rva: int, nbytes: int) -> list[str]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = rva_to_off(pe, rva)
    base = pe.OPTIONAL_HEADER.ImageBase + rva
    return [f"0x{ins.address - pe.OPTIONAL_HEADER.ImageBase:x}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}"
            for ins in md.disasm(data[off:off + nbytes], base)]


def verify_a001() -> dict:
    raw = INSTALLER.read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)
    # Locate MSCF headers in installer
    mscf_offsets = []
    pos = 0
    while True:
        idx = raw.find(b"MSCF", pos)
        if idx == -1:
            break
        if idx + 12 <= len(raw):
            cb_cab = struct.unpack_from("<I", raw, idx + 8)[0]
            if 1000 < cb_cab <= len(raw) - idx:
                mscf_offsets.append({
                    "offset_hex": hex(idx),
                    "size": cb_cab,
                    "sha256": sha256_bytes(raw[idx:idx + cb_cab]),
                    "sha512": sha512_bytes(raw[idx:idx + cb_cab]),
                })
        pos = idx + 4

    # Check KPEInstallerPackage.msi in extracted
    msi_path = EXTRACTED / "msi" / "KPEInstallerPackage.msi"
    msi_bytes = msi_path.read_bytes()
    # Find MSCF cabinet inside MSI
    msi_cabs = []
    pos = 0
    while True:
        idx = msi_bytes.find(b"MSCF", pos)
        if idx == -1:
            break
        if idx + 12 <= len(msi_bytes):
            cb_cab = struct.unpack_from("<I", msi_bytes, idx + 8)[0]
            if 100000 < cb_cab <= len(msi_bytes) - idx:
                msi_cabs.append({
                    "offset_hex": hex(idx),
                    "size": cb_cab,
                    "sha256": sha256_bytes(msi_bytes[idx:idx + cb_cab]),
                })
        pos = idx + 4

    # Also compare acquisition.json expected values
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    ux_cab = mscf_offsets[0] if len(mscf_offsets) > 0 else None
    att_cab = mscf_offsets[1] if len(mscf_offsets) > 1 else None
    # Search for any KPE cab in work/extracted
    extracted_kpe_cabs = []
    for p in (EXTRACTED / "packages" / "KPEInstallerPackage").rglob("*.cab"):
        b = p.read_bytes()
        extracted_kpe_cabs.append({"path": str(p.relative_to(EXTRACTED)), "size": len(b), "sha256": sha256_bytes(b)})
    for p in (EXTRACTED / "msi").glob("*"):
        if "kpe" in p.name.lower() and p.name.lower().endswith(".cab"):
            b = p.read_bytes()
            extracted_kpe_cabs.append({"path": str(p.relative_to(EXTRACTED)), "size": len(b), "sha256": sha256_bytes(b)})

    return {
        "installer_size": len(raw),
        "installer_sha256": sha256_bytes(raw),
        "installer_sha512": sha512_bytes(raw),
        "installer_version": get_version_info(pefile.PE(data=raw)),
        "mscf_containers": mscf_offsets,
        "kpe_msi_size": len(msi_bytes),
        "kpe_msi_sha256": sha256_bytes(msi_bytes),
        "kpe_msi_sha512": sha512_bytes(msi_bytes),
        "kpe_msi_embedded_cabs": msi_cabs,
        "extracted_kpe_cabs": extracted_kpe_cabs,
        "repo_acquisition_summary": acq,
    }


def verify_a002() -> dict:
    components = {
        "ibtpgo64.dll": KPE_DIR / "ibtpgo64.dll",
        "kpe_apo.sys": KPE_DIR / "kpe_apo.sys",
        "APO_PROCS64.dll": KPE_DIR / "APO_PROCS64.dll",
        "apo.config": DTT_DIR / "configuration" / "apo.config",
        "DptfPolicyApplicationOptimizer.dll": DTT_DIR / "DptfPolicyApplicationOptimizer.dll",
        "trace-agent.exe": KPE_DIR / "SKR" / "trace-agent.exe",
        "IbtWer.dll": KPE_DIR / "SKR" / "IbtWer.dll",
    }
    manifest = json.loads((EXTRACTED / "manifest.json").read_text(encoding="utf-8"))
    sig_map = {}
    for item in manifest.get("all_extracted_files", []):
        p = item.get("relative_path", "").replace("/", "\\").lower()
        sig_map[p] = item.get("signature") or item.get("authenticode") or item.get("authenticode_status")
    res = {}
    for name, path in components.items():
        raw = path.read_bytes()
        entry = {
            "path": str(path.relative_to(EXTRACTED)),
            "size": len(raw),
            "sha256": sha256_bytes(raw),
        }
        if path.suffix.lower() in (".dll", ".exe", ".sys"):
            pe = pefile.PE(data=raw)
            ts = pe.FILE_HEADER.TimeDateStamp
            entry["pe_timestamp_hex"] = hex(ts)
            entry["pe_timestamp_utc"] = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()
            entry["version_info"] = get_version_info(pe)
            # Check security dir for signing cert presence
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            entry["has_authenticode_dir"] = sec.Size > 0
            entry["authenticode_dir_offset"] = hex(sec.VirtualAddress)
            entry["authenticode_dir_size"] = sec.Size
            # Check PKCS#7 signing timestamp bytes via rough search or defer to PowerShell Get-AuthenticodeSignature
            entry["manifest_sig"] = sig_map.get(str(path.relative_to(EXTRACTED)).replace("/", "\\").lower())
        res[name] = entry
    return res


def verify_a003(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    ts = pe.FILE_HEADER.TimeDateStamp
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("latin1"),
            "rva": hex(s.VirtualAddress),
            "vsize": s.Misc_VirtualSize,
            "vsize_hex": hex(s.Misc_VirtualSize),
            "raw_offset": hex(s.PointerToRawData),
            "raw_size": s.SizeOfRawData,
            "chars": hex(s.Characteristics),
        })
    imports = {}
    total_imports = 0
    cabinet_ordinals = []
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("ascii", "replace")
        cnt = len(entry.imports)
        imports[dll] = cnt
        total_imports += cnt
        if dll.lower() == "cabinet.dll":
            cabinet_ordinals = [imp.ordinal for imp in entry.imports]
    return {
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "timestamp_hex": hex(ts),
        "timestamp_utc": datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(),
        "timestamp_ist_utc_plus_530": datetime.datetime.fromtimestamp(ts, datetime.timezone(datetime.timedelta(hours=5, minutes=30))).isoformat(),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "section_count": len(sections),
        "sections": sections,
        "total_imports": total_imports,
        "imports_by_dll": imports,
        "cabinet_ordinals": sorted(cabinet_ordinals),
        "dllmain_0x569d0": disasm(pe, ibtpgo_bytes, 0x569d0, 16),
    }


def verify_a004(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Parse .pdata RUNTIME_FUNCTION array
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pdata_raw = ibtpgo_bytes[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    count = len(pdata_raw) // 12
    assert len(pdata_raw) % 12 == 0, f"pdata size not multiple of 12: {len(pdata_raw)}"

    zones = [
        ("skr_ipc_and_bt_messages", 0x0001000, 0x00537F0),
        ("ibtpgo_core_config_and_cache", 0x00537F0, 0x009FD40),
        ("ibtpgo_translator_sdk_staticbt", 0x009FD40, 0x00E8230),
        ("ibtpgo_eh_engine_and_writers", 0x00E8230, 0x01730C0),
        ("ibtpgo_dispatch_fd_xed_exports", 0x01730C0, 0x02089F0),
        ("crt_xcu_static_initializers", 0x02089F0, 0x026A130),
        ("apc_detours_and_dbghelp", 0x026A130, 0x0275000),
        ("llvm_bolt_and_angelfire_passes", 0x0275000, 0x03B4000),
        ("msvc_cxx_eh_and_rtti_runtime", 0x03B4000, 0x03BE000),
        ("llvm19_mc_and_target_core", 0x03BE000, 0x0820000),
        ("angelfire_ir_vect_misp_helpers", 0x0820000, 0x0879000),
        ("llvm19_codegen_and_analysis", 0x0879000, 0x16ECC00),
        ("ucrt_vcruntime_and_iat_thunks", 0x16ECC00, 0x1753000),
    ]
    zone_counts = {z[0]: {"start": hex(z[1]), "end": hex(z[2]), "roots": 0, "chained": 0} for z in zones}
    roots = 0
    chained = 0
    first_chained_rva = None
    last_nonchained_before = None
    unmapped = 0
    for i in range(count):
        begin, end, unwind_rva = struct.unpack_from("<III", pdata_raw, i * 12)
        if unwind_rva & 1:
            # Indirection pointer in some PE files, skip/note
            uoff = rva_to_off(pe, unwind_rva & ~1)
        else:
            uoff = rva_to_off(pe, unwind_rva)
        flags = (ibtpgo_bytes[uoff] >> 3) & 0x1f
        is_chained = bool(flags & 4)  # UNW_FLAG_CHAININFO = 0x4
        if is_chained:
            chained += 1
            if first_chained_rva is None:
                first_chained_rva = begin
        else:
            roots += 1
        placed = False
        for name, lo, hi in zones:
            if lo <= begin < hi:
                if is_chained:
                    zone_counts[name]["chained"] += 1
                else:
                    zone_counts[name]["roots"] += 1
                placed = True
                break
        if not placed:
            unmapped += 1

    # Check key embedded strings
    needles = [
        b"C:\\skr\\build\\ninja-clang-release",
        b"19.1.7",
        b"AngelFire",
        b"x86_64-pc-linux-gnu",
        b"XED",
        b"2025.06.08",
        b"v2025.06.08",
        b"v202",
        b"clang-cl",
    ]
    string_hits = {}
    for nd in needles:
        idx = ibtpgo_bytes.find(nd)
        samples = []
        pos = 0
        while len(samples) < 5:
            j = ibtpgo_bytes.find(nd, pos)
            if j == -1:
                break
            lo = max(0, j - 16)
            hi = min(len(ibtpgo_bytes), j + len(nd) + 48)
            txt = ibtpgo_bytes[lo:hi].split(b"\x00")
            # Find segment containing j
            s_off = j - lo
            s_pos = 0
            for seg in txt:
                if s_pos <= s_off < s_pos + len(seg) + 1:
                    samples.append({"file_off": hex(j), "text": seg.decode("ascii", "replace")[:100]})
                    break
                s_pos += len(seg) + 1
            pos = j + len(nd) + 1
        string_hits[nd.decode("ascii", "replace")] = {"found": idx != -1, "samples": samples}

    # Check exact XED version strings
    xed_ver = sorted(set(m.group(0).decode("ascii", "replace") for m in re.finditer(rb"v?20\d{2}\.\d{2}\.\d{2}", ibtpgo_bytes)))
    # Check clang-cl / MSVC zone 1-5 vs 6-13 totals
    z15_roots = sum(zone_counts[z[0]]["roots"] for z in zones[:5])
    z15_chained = sum(zone_counts[z[0]]["chained"] for z in zones[:5])
    z613_roots = sum(zone_counts[z[0]]["roots"] for z in zones[5:])
    z613_chained = sum(zone_counts[z[0]]["chained"] for z in zones[5:])

    return {
        "pdata_records": count,
        "roots": roots,
        "chained": chained,
        "unmapped": unmapped,
        "first_chained_rva": hex(first_chained_rva) if first_chained_rva is not None else None,
        "zones_1_5_totals": {"roots": z15_roots, "chained": z15_chained},
        "zones_6_13_totals": {"roots": z613_roots, "chained": z613_chained},
        "zones": zone_counts,
        "string_hits": string_hits,
        "date_version_strings": xed_ver[:30],
    }


def verify_a005(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Check exports
    exports = []
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        exports.append({
            "ordinal": sym.ordinal,
            "name": sym.name.decode("ascii", "replace") if sym.name else None,
            "rva": hex(sym.address),
            "rva_dec": sym.address,
        })
    # Check ?findme@@YAXPEBX@Z tag bytes
    findme_rva = 0x202aa0
    findme_off = rva_to_off(pe, findme_rva)
    findme_dis = disasm(pe, ibtpgo_bytes, findme_rva, 32)
    # Search for tag hex bytes
    tag_bytes = bytes.fromhex("4776c1f7003cf64f94aa606ed010ded2")
    tag_str_off = ibtpgo_bytes.find(b"4776c1f7003cf64f94aa606ed010ded2")
    tag_raw_off = ibtpgo_bytes.find(tag_bytes)
    tag_rdata_rva = None
    if tag_raw_off != -1:
        tag_rdata_rva = hex(pe.get_rva_from_offset(tag_raw_off))
    elif tag_str_off != -1:
        tag_rdata_rva = hex(pe.get_rva_from_offset(tag_str_off))

    # Find IbtInit .pdata bounds
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pdata_raw = ibtpgo_bytes[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    ibt_init_bounds = None
    for i in range(len(pdata_raw) // 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, i * 12)
        if b == 0x1f6610:
            ibt_init_bounds = (hex(b), hex(e))
            break

    # Scan MSVC RTTI TypeDescriptors & COLs & Vtables
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    rdata_sec = next(s for s in pe.sections if s.Name.startswith(b".rdata"))
    data_sec = next(s for s in pe.sections if s.Name.startswith(b".data"))
    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    rdata_lo, rdata_hi = rdata_sec.VirtualAddress, rdata_sec.VirtualAddress + rdata_sec.Misc_VirtualSize
    text_lo, text_hi = text_sec.VirtualAddress, text_sec.VirtualAddress + text_sec.Misc_VirtualSize
    data_lo, data_hi = data_sec.VirtualAddress, data_sec.VirtualAddress + data_sec.Misc_VirtualSize

    # TypeDescriptors live in .data: [pVFTable (8B), spare (8B), name (".?AV..." or ".?AU...")]
    tds = {}
    pos = data_sec.PointerToRawData
    data_end = pos + data_sec.SizeOfRawData
    for m in re.finditer(rb"\.\?A[UV][^\x00]{1,256}\x00", ibtpgo_bytes[pos:data_end]):
        name_off = pos + m.start()
        td_off = name_off - 16
        if td_off < pos:
            continue
        td_rva = pe.get_rva_from_offset(td_off)
        pvft = struct.unpack_from("<Q", ibtpgo_bytes, td_off)[0]
        # Verify pvft points into .rdata (type_info::vftable)
        if rdata_lo <= (pvft - imgbase) < rdata_hi:
            tds[td_rva] = m.group(0)[:-1].decode("ascii", "replace")

    # CompleteObjectLocators live in .rdata: <6I (sig==1, offset, cdOffset, pTD_rva, pCHD_rva, pSelf_rva)
    rdata_raw_off = rdata_sec.PointerToRawData
    rdata_slice = ibtpgo_bytes[rdata_raw_off:rdata_raw_off + rdata_sec.Misc_VirtualSize]
    cols = {}
    for off in range(0, len(rdata_slice) - 24, 4):
        sig = struct.unpack_from("<I", rdata_slice, off)[0]
        if sig != 1:
            continue
        rva = rdata_lo + off
        _, offset, cd_off, td_rva, chd_rva, self_rva = struct.unpack_from("<6I", rdata_slice, off)
        if self_rva == rva and td_rva in tds and rdata_lo <= chd_rva < rdata_hi:
            cols[rva] = {"offset": offset, "td_rva": td_rva, "name": tds[td_rva]}

    # Find vtables: in .rdata, ptr to COL (imgbase + col_rva), followed by function ptrs into .text
    vtables = []
    total_slots = 0
    named_vtables = {}
    for off in range(0, len(rdata_slice) - 16, 8):
        q = struct.unpack_from("<Q", rdata_slice, off)[0]
        col_rva = q - imgbase
        if col_rva in cols:
            vt_rva = rdata_lo + off + 8
            slots = []
            soff = off + 8
            while soff + 8 <= len(rdata_slice):
                fn = struct.unpack_from("<Q", rdata_slice, soff)[0]
                fn_rva = fn - imgbase
                if text_lo <= fn_rva < text_hi:
                    slots.append(hex(fn_rva))
                    soff += 8
                else:
                    break
            entry = {
                "vt_rva": hex(vt_rva),
                "col_rva": hex(col_rva),
                "name": cols[col_rva]["name"],
                "offset": cols[col_rva]["offset"],
                "slots": slots,
            }
            vtables.append(entry)
            total_slots += len(slots)
            for key in ("WinCompressor", "IpcClientChannel", "PerformanceController", "IBTMispredictOpt", "AngelFireVect"):
                if key in entry["name"]:
                    named_vtables.setdefault(key, []).append(entry)

    # Compute exact SHA-256 of TypeDescriptor names sorted? Also check ibot/reference/binary_anatomy.py expectations
    return {
        "exports": exports,
        "ibt_init_pdata_bounds": ibt_init_bounds,
        "findme_disasm": findme_dis,
        "findme_tag_raw_off": hex(tag_raw_off) if tag_raw_off != -1 else None,
        "findme_tag_str_off": hex(tag_str_off) if tag_str_off != -1 else None,
        "findme_tag_rva": tag_rdata_rva,
        "rtti_type_descriptors_count": len(tds),
        "rtti_cols_count": len(cols),
        "rtti_vtables_count": len(vtables),
        "rtti_total_slots": total_slots,
        "named_vtables": named_vtables,
    }


def main():
    ibtpgo_path = KPE_DIR / "ibtpgo64.dll"
    ibtpgo_bytes = ibtpgo_path.read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)

    out = {
        "A-001": verify_a001(),
        "A-002": verify_a002(),
        "A-003": verify_a003(ibtpgo_bytes, pe),
        "A-004": verify_a004(ibtpgo_bytes, pe),
        "A-005": verify_a005(ibtpgo_bytes, pe),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    # Print concise summary
    print("A-001 installer:", out["A-001"]["installer_size"], out["A-001"]["installer_sha256"][:16], "cabs:", [(c["offset_hex"], c["size"], c["sha256"][:12]) for c in out["A-001"]["mscf_containers"]])
    print("A-001 kpe_msi:", out["A-001"]["kpe_msi_size"], out["A-001"]["kpe_msi_sha256"][:16], "embedded cabs:", out["A-001"]["kpe_msi_embedded_cabs"])
    print("A-002 components:")
    for k, v in out["A-002"].items():
        vi = v.get("version_info", {})
        print(f"  {k}: size={v['size']} sha={v['sha256'][:12]} fixed={vi.get('fixed_file_version')} str={vi.get('strings', {}).get('FileVersion')} ts={v.get('pe_timestamp_utc')}")
    print("A-003:", out["A-003"]["image_base"], out["A-003"]["timestamp_utc"], "ep=", out["A-003"]["entry_point_rva"], "secs=", out["A-003"]["section_count"], "imports=", out["A-003"]["total_imports"], out["A-003"]["imports_by_dll"], "cab_ords=", out["A-003"]["cabinet_ordinals"])
    print("A-003 dllmain:", out["A-003"]["dllmain_0x569d0"][:4])
    print("A-004:", "pdata=", out["A-004"]["pdata_records"], "roots=", out["A-004"]["roots"], "chained=", out["A-004"]["chained"], "first_chained=", out["A-004"]["first_chained_rva"], "z1-5=", out["A-004"]["zones_1_5_totals"], "z6-13=", out["A-004"]["zones_6_13_totals"], "unmapped=", out["A-004"]["unmapped"])
    print("A-005:", "exports=", len(out["A-005"]["exports"]), "ibt_init=", out["A-005"]["ibt_init_pdata_bounds"], "tag_rva=", out["A-005"]["findme_tag_rva"], "tds=", out["A-005"]["rtti_type_descriptors_count"], "cols=", out["A-005"]["rtti_cols_count"], "vts=", out["A-005"]["rtti_vtables_count"], "slots=", out["A-005"]["rtti_total_slots"])
    for k, vts in out["A-005"]["named_vtables"].items():
        print(f"  vt {k}:", [(x["vt_rva"], x["name"], len(x["slots"]), x["slots"][:5]) for x in vts])


if __name__ == "__main__":
    main()
