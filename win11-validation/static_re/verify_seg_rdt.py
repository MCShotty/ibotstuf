import json, lzma, struct, pathlib, re

apo = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64\configuration\apo.config").read_bytes()
pos = 0
idx = 0
while pos + 13 < len(apo):
    if apo[pos] == 0x5D and apo[pos+1:pos+5] in (b"\x00\x00\x80\x00", b"\x00\x00\x00\x01", b"\x00\x00\x40\x00", b"\x00\x00\x20\x00", b"\x00\x00\x10\x00"):
        ul = struct.unpack_from("<Q", apo, pos+5)[0]
        if 10 < ul < 10_000_000:
            try:
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
                ob = dec.decompress(apo[pos:], max_length=ul+1)
                if dec.eof and len(ob) == ul:
                    j = json.loads(ob.decode("utf-8"))
                    if idx in range(0, 10):
                        env = j.get("ApplicableEnvironment", {})
                        apps = j.get("Configuration", {}).get("Applications", [])
                        ibt = [a["FileName"] for a in apps if a.get("IBTSupported")]
                        rdt = [(a["FileName"], a["RdtCatTuningParameters"]) for a in apps if a.get("RdtCatTuningParameters")]
                        print(f"seg {idx:02d} {env.get('PlatformName')} {env.get('PlatformSKU')} Refresh={env.get('RefreshSKU')} cpuids={env.get('PlatformCpuIds')} brands={env.get('PlatformBrandStrings')} apps={len(apps)} ibt={len(ibt)}")
                        if rdt:
                            print(f"   RDT ({len(rdt)}): {rdt}")
                        if idx == 9:
                            print(f"   seg09 IBT-enabled ({len(ibt)}): {ibt}")
                    pos += len(apo[pos:]) - len(dec.unused_data)
                    idx += 1
                    continue
            except Exception:
                pass
    pos += 1

ev = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo\ibot\evidence\intel-1.0.10072.1125")
print("\n=== ReVectorizer 377 / 324 check ===")
for fn in sorted(ev.glob("*revector*.json")):
    j = json.loads(fn.read_text(encoding="utf-8"))
    print(fn.name, "keys=", list(j.keys()), "totals=", j.get("totals"))
# Also search OPTIMIZATION-PARITY.md for 377 and 324 and TargetExeFuncFreq
op = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo\ibot\docs\OPTIMIZATION-PARITY.md").read_text(encoding="utf-8")
for pat in [r"377[^.\n]{0,80}324[^.\n]{0,80}", r"TargetExeFuncFreq[^.\n]{0,80}", r"20 samples[^.\n]{0,80}", r"9 opcode[^.\n]{0,80}", r"16 constant[^.\n]{0,80}"]:
    hits = re.findall(pat, op, re.I)
    if hits:
        print(f"OP-PARITY {pat}: {hits[:3]}")

# Check ibot/reference/vectorizer* or revector* for 377/324 opcode maps
ref = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo\ibot\reference")
for p in sorted(ref.glob("*vector*.py")):
    t = p.read_text(encoding="utf-8")
    if "377" in t or "324" in t or "revector" in p.name.lower():
        print("ref:", p.name, "has_377=", "377" in t, "has_324=", "324" in t, "len_lines=", len(t.splitlines()))

# Check TargetExeFuncFreq default 20 in config-exports.json / ibtpgo64.dll!
cfg = json.loads((ev / "config-exports.json").read_text(encoding="utf-8"))
for k in ("options", "defaults", "registered"):
    if k in cfg:
        print("cfg", k, type(cfg[k]).__name__)
for line in json.dumps(cfg, indent=2).splitlines():
    if "TargetExeFuncFreq" in line or '"2110698"' in line or "0x14" in line:
        pass
# Search ibtpgo64.dll 0x628c0..0x62960 & 0x659c0..0x65a30 for mov ..., 0x14 (20)
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
data = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver\ibtpgo64.dll").read_bytes()
pe = pefile.PE(data=data)
md = Cs(CS_ARCH_X86, CS_MODE_64)
print("\n=== TargetExeFuncFreq xref 0x659c0..0x65a30 ===")
off = pe.get_offset_from_rva(0x659c0)
for ins in md.disasm(data[off:off+0x70], pe.OPTIONAL_HEADER.ImageBase + 0x659c0):
    print(f"  0x{ins.address - pe.OPTIONAL_HEADER.ImageBase:x}: {ins.mnemonic} {ins.op_str}")
print("\n=== IbtInit hooks (0x1f6790..0x1f69d0 scan for calls/leas) ===")
off = pe.get_offset_from_rva(0x1f6790)
for ins in md.disasm(data[off:off+0x260], pe.OPTIONAL_HEADER.ImageBase + 0x1f6790):
    if ins.mnemonic == "lea" and "rip" in ins.op_str:
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        if m:
            t = (ins.address - pe.OPTIONAL_HEADER.ImageBase) + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            if 0x1753000 <= t < 0x215b000:
                to = pe.get_offset_from_rva(t)
                s = data[to:data.find(b"\x00", to, to+60)].decode("ascii", "replace")
                if len(s) >= 3 and all(32 <= ord(c) < 127 for c in s[:min(6, len(s))]):
                    print(f"  0x{ins.address - pe.OPTIONAL_HEADER.ImageBase:x}: lea -> {s!r}")
                else:
                    # try utf16
                    sw = data[to:to+40].decode("utf-16le", "replace").split("\x00")[0]
                    if len(sw) >= 3 and all(32 <= ord(c) < 127 for c in sw[:min(6, len(sw))]):
                        print(f"  0x{ins.address - pe.OPTIONAL_HEADER.ImageBase:x}: lea(u16) -> {sw!r}")
    elif ins.mnemonic == "call" and ins.op_str.startswith("0x"):
        tgt = int(ins.op_str, 16) - pe.OPTIONAL_HEADER.ImageBase
        if tgt in (0xe3240, 0xe3f1c, 0x26f210) or abs(tgt - 0xe3240) < 0x1000:
            print(f"  0x{ins.address - pe.OPTIONAL_HEADER.ImageBase:x}: call 0x{tgt:x}")
# Check TargetExeFuncFreq default 20 in `config-exports.json` OR `application-presets.json` OR `0x1ed3594`
print("\n=== TargetExeFuncFreq in ibot/evidence ===")
for fn in sorted(ev.glob("*.json")):
    t = fn.read_text(encoding="utf-8")
    if "TargetExeFuncFreq" in t:
        print(f"  {fn.name}")
