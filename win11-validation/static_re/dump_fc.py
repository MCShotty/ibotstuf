"""Dump readable details from pdf_fact_check.json + verify exact 10/13/9/1 pass counts and URLs."""
import json
import pathlib
import re
import pefile

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
fc = json.loads((ROOT / "work/static_re/pdf_fact_check.json").read_text(encoding="utf-8"))

print("=== apo.config ALL 21 segments ===")
for s in fc["apo_config"]["segments"]:
    print(f"seg {s['seg']:02d}: apps={s['apps_count']:2d} ibt={s['ibt_supported_true']:2d} def={s['ibt_default_true']} cpuids={s['cpuids_in_top'][:5]} meta={s['top_meta_preview'][:180]}")

print("\n=== runtime_hooks_and_misc ===")
rh = fc["runtime_hooks_and_misc"]
print("TargetExeFuncFreq_rva:", rh["TargetExeFuncFreq_rva"])
print("TargetExeFuncFreq_in_config_exports:", rh["TargetExeFuncFreq_in_config_exports"])
for x in rh["TargetExeFuncFreq_xrefs"][:3]:
    print(f"  xref {x['at']}: {x['disasm'][:6]}")
print("import_or_string_present:", rh["import_or_string_present"])
for k in ("DllMain_0x569d0", "IbtInit_IbtWer_0x1f67a9", "IbtInit_SUEF_0x1f69b6",
          "LdrLoadDll_hook_0xe3240", "LdrUnloadDll_hook_0xe3f1c", "Detours_0x26f210",
          "PCI_VEN_10DE_0x10a3ce", "PerfCtrl_0x10b823", "admin_suffix_0xbce1e",
          "eh_personality_0xe74a0", "pdf_0x855806", "pdf_0x820095",
          "pdf_0xc394e", "pdf_0xc370a", "pdf_0x2ae5", "pdf_0x181689",
          "pdf_0x1a1689", "pdf_0x1818bd", "pdf_0xdc456"):
    print(f"  {k}: {rh['snippets'][k][:4]}")

print("\n=== passes_and_evidence ===")
pe_c = fc["passes_and_evidence"]["checks"]
for k in ("ibt_vec_save_restore_align_stack_str", "de_vector_bb_ec_threshold_str",
          "ntstore_ec_threshold_str", "remove_prefetch_bbs_str", "skip_lea_str",
          "DATAat_str", "MemoryAccessProfile_rtti", "EH_writers_strings",
          "TPause_str", "TargetExeFuncFreq_str"):
    print(f"  {k}: {pe_c[k]}")
print("  pass_receipts:", {k: v["count"] for k, v in fc["passes_and_evidence"]["pass_receipts"].items()})
print("  op_parity:")
for k, v in pe_c["op_parity_reconstructions"].items():
    print(f"    Rec {k}: {v[:180]}")

print("\n=== All Verified URLs (58) ===")
for u, srcs in fc["verified_urls"]["all_unique_urls"].items():
    if "google.com" not in u and "github.com/MCShotty" not in u:
        print(f"  {u}  [{', '.join(pathlib.Path(s).name for s in srcs[:3])}]")
    elif u == "https://github.com/MCShotty/ibotstuf" or "3325857" in u:
        print(f"  {u}  [repo]")
print("\n=== Check 1348 in REVERSE-ENGINEERING.md ===")
print(" ", rh["re_md_1348_check"])

# Also verify `AngelFireInliner`, `AngelFireVect`, `AngelFireReVectorizer`, `AngelFireTPause`, `AngelFireDeVector` exact details in repo evidence JSONs!
ev = ROOT / "work/repo/ibot/evidence/intel-1.0.10072.1125"
for fn in ["tpause.json", "revector-lanes.json", "devector-branch-gate.json"]:
    p = ev / fn
    if p.exists():
        print(f"\n=== {fn} top keys ===")
        j = json.loads(p.read_text(encoding="utf-8"))
        print(" ", list(j.keys())[:10])
        if fn == "tpause.json":
            print("  comp:", j.get("comparison"))
        elif fn == "revector-lanes.json":
            print("  tables:", {k: len(v) if isinstance(v, (list, dict)) else v for k, v in j.items() if "table" in k.lower() or "map" in k.lower() or "op" in k.lower() or "count" in k.lower() or k == "comparison"})
# Also check exact CRT$XCU section pointers inside ibtpgo64.dll!
data = (ROOT / r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll").read_bytes()
pe = pefile.PE(data=data)
print("\n=== Check if '0x02089f0' / 1,348 .CRT$XCU constructors ===")
print("  TargetExeFuncFreq=20 check in raw data? Let's inspect 0x1fc4f0 / 0x55000 if needed.")
# Check `Seg 00..02` exact `Processors` / `BrandString` / `CPUID` fields in `apo.config`!
import lzma, struct
apo = (ROOT / r"work\extracted\packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64\configuration\apo.config").read_bytes()
pos = 0; idx = 0
while pos + 13 < len(apo):
    if apo[pos] == 0x5D and apo[pos+1:pos+5] in (b"\x00\x00\x80\x00", b"\x00\x00\x00\x01", b"\x00\x00\x40\x00", b"\x00\x00\x20\x00", b"\x00\x00\x10\x00"):
        ul = struct.unpack_from("<Q", apo, pos+5)[0]
        if 10 < ul < 10_000_000:
            try:
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
                ob = dec.decompress(apo[pos:], max_length=ul+1)
                if dec.eof and len(ob) == ul:
                    j = json.loads(ob.decode("utf-8"))
                    if idx in (0, 1, 2, 3, 4, 5, 9):
                        apps = j.get("Applications", [])
                        ibt_games = [a.get("FileName") for a in apps if a.get("IBTSupported") is True]
                        print(f"\nAPO seg {idx:02d} top={ {k:v for k,v in j.items() if k!='Applications'} }")
                        if ibt_games:
                            print(f"  IBTSupported=true ({len(ibt_games)}): {ibt_games}")
                    pos += len(apo[pos:]) - len(dec.unused_data)
                    idx += 1
                    continue
            except Exception:
                pass
    pos += 1
