import hashlib
import json
import os
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = r"C:\Users\23j20\Downloads\iBOT Article"
KPE = os.path.join(ROOT, r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver")
DLL_PATH = os.path.join(KPE, "ibtpgo64.dll")
SKR_DIR = os.path.join(KPE, "SKR")
REPO = os.path.join(ROOT, r"work\repo")

with open(DLL_PATH, "rb") as f:
    raw = f.read()

sha256 = hashlib.sha256(raw).hexdigest()
print(f"[1] ibtpgo64.dll size={len(raw)} sha256={sha256}")
pe = pefile.PE(data=raw, fast_load=False)
ib = pe.OPTIONAL_HEADER.ImageBase
ts = pe.FILE_HEADER.TimeDateStamp
import datetime
print(f"    ImageBase=0x{ib:x} TimeDateStamp=0x{ts:x} ({datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()})")
print(f"    EP=0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x} sections={len(pe.sections)}")
for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
    dts = dbg.struct.TimeDateStamp
    print(f"    DebugDir type={dbg.struct.Type} ts=0x{dts:x} ({datetime.datetime.fromtimestamp(dts, datetime.timezone.utc).isoformat()})")
for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    print(f"    Export ord={exp.ordinal} name={exp.name} rva=0x{exp.address:x}")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def rva_bytes(rva, size):
    return pe.get_data(rva, size)

def disasm_range(rva, size, label):
    print(f"\n--- {label} (0x{rva:x}..0x{rva+size:x}) ---")
    code = rva_bytes(rva, size)
    for ins in md.disasm(code, rva):
        print(f"  0x{ins.address:07x}: {ins.bytes.hex():<22s} {ins.mnemonic} {ins.op_str}")

# DllMain check
disasm_range(0x569d0, 8, "DllMain")

# Pass dispatcher SHA-256 and instruction count
# End RVA is exclusive: let's check both 0x1773ea and 0x1773eb etc.
disp_bytes = rva_bytes(0x175ef0, 0x1773ea - 0x175ef0)
disp_sha = hashlib.sha256(disp_bytes).hexdigest()
disp_insns = list(md.disasm(disp_bytes, 0x175ef0))
print(f"\n[2] Pass dispatcher 0x175ef0..0x1773ea len={len(disp_bytes)} sha256={disp_sha} insns={len(disp_insns)}")
if disp_insns:
    print(f"    first: 0x{disp_insns[0].address:x} {disp_insns[0].mnemonic} {disp_insns[0].op_str}")
    print(f"    last : 0x{disp_insns[-1].address:x} {disp_insns[-1].mnemonic} {disp_insns[-1].op_str}")

# Check IBTMispredictOpt gate
disasm_range(0x85c620, 0xb0, "IBTMispredictOpt gate")
dbl100 = struct.unpack("<d", rva_bytes(0x1753f88, 8))[0]
print(f"    [0x1753f88] double = {dbl100}")
# Verify CLI option init functions write defaults to BSS globals 0x222a208, 0x2229f68, 0x222a128
print("    Checking CLI init 0x212310..0x212759 & 0x232e70..0x233640 for 0x222a208/0x2229f68/0x222a128:")
for label, start, end in [("init1", 0x212310, 0x212759), ("init2", 0x232e70, 0x233640)]:
    insns = list(md.disasm(rva_bytes(start, end - start), start))
    for i, ins in enumerate(insns):
        for target in (0x222a208, 0x2229f68, 0x222a128):
            if f"0x{target - (ins.address + ins.size):x}" in ins.op_str:
                ctx = insns[max(0, i-2):min(len(insns), i+3)]
                print(f"    [{label}] hit 0x{target:x} at 0x{ins.address:x}:")
                for c in ctx:
                    print(f"      0x{c.address:07x}: {c.mnemonic} {c.op_str}")
# Check 43B lowering at 0x1161890
disasm_range(0x11618b0, 0x95, "lower_predicate_formula part 1")
disasm_range(0x1161960, 0x35, "lower_predicate_formula ADD8mi call")
disasm_range(0x11619f5, 0x40, "lower_predicate_formula SETCCm call")
# Check X86MCPlusBuilder vtable 0x1ba4d90 slots
for off in (0x538, 0x898, 0x938, 0x8c0):
    fn_va = struct.unpack("<Q", rva_bytes(0x1ba4d90 + off, 8))[0]
    fn_rva = fn_va - ib
    print(f"    vt[0x1ba4d90+0x{off:x}] -> VA 0x{fn_va:x} (RVA 0x{fn_rva:x})")
    disasm_range(fn_rva, 0x25, f"vt+0x{off:x} target")

# Check FarCry6 0x89be0 vs 0x89c00
disasm_range(0x89be0, 0x35, "FarCry6 0x89be0 vs 0x89c00")
disasm_range(0x8a280, 0x18, "FarCry6 HotThreadThreshold=12")
disasm_range(0x8c97c, 0x1c, "Cyberpunk2077 PinHotThreads=0")

# Check numeric IDs at 0x69426..0x69460
disasm_range(0x69426, 0x3a, "register_compiled_numeric_ids")

# Check geekbench_avx2.exe string at 0x1ed4feb
gb = rva_bytes(0x1ed4feb, 32).split(b"\x00")[0]
print(f"\n[3] [0x1ed4feb] = {gb!r}")

# Check GenuineIntel check at 0x1fd8ae
disasm_range(0x1fd8ae, 0x38, "CPUID GenuineIntel check")

# Check all 32 BTF0 traces directly using minimal FlatBuffers parser
def parse_btf0(buf):
    # root table offset at 0
    if buf[4:8] != b"BTF0":
        raise ValueError(f"bad magic {buf[4:8]!r}")
    root = struct.unpack_from("<I", buf, 0)[0]
    vtab = root - struct.unpack_from("<i", buf, root)[0]
    vsize = struct.unpack_from("<H", buf, vtab)[0]
    nfields = (vsize - 4) // 2
    def vec_len(field_idx):
        if field_idx >= nfields:
            return None
        foff = struct.unpack_from("<H", buf, vtab + 4 + 2 * field_idx)[0]
        if foff == 0:
            return None
        uoff = struct.unpack_from("<I", buf, root + foff)[0]
        vpos = root + foff + uoff
        return struct.unpack_from("<I", buf, vpos)[0]
    return [vec_len(i) for i in range(nfields)]

resp_json = json.load(open(os.path.join(REPO, r"ibot\evidence\intel-1.0.10072.1125\package-trace-response.json"), encoding="utf-8"))
print(f"\n[4] package-trace-response.json keys: {list(resp_json.keys())}")
# Locate entries list
entries = None
for k in ("profiles", "entries", "responses", "files"):
    if k in resp_json and isinstance(resp_json[k], list):
        entries = resp_json[k]
        break
print(f"    entries count: {len(entries) if entries else None}")
if entries:
    print(f"    sample entry keys: {list(entries[0].keys())}")

# Inspect all 32 .json + .bin pairs in SKR
tot_br = 0
tot_rg = 0
tot_bin = 0
mods = {}
bin_info = {}
for fn in sorted(os.listdir(SKR_DIR)):
    if fn.endswith(".json"):
        meta = json.load(open(os.path.join(SKR_DIR, fn), encoding="utf-8"))
        # find bin id
        tid = meta.get("trace_id") or meta.get("traceId") or meta.get("id")
        if tid is None:
            for k, v in meta.items():
                if isinstance(v, str) and os.path.exists(os.path.join(SKR_DIR, v + ".bin")):
                    tid = v
                    break
        bpath = os.path.join(SKR_DIR, tid + ".bin") if tid else None
        if not bpath or not os.path.exists(bpath):
            print("    MISSING BIN FOR:", fn, meta)
            continue
        bdata = open(bpath, "rb").read()
        fields = parse_btf0(bdata)
        # inspect vector element counts: in BTF0 table check which fields are branches (40B) and ranges (32B)
        # Wait: let's print first one's fields to be certain
        if len(bin_info) == 0:
            print(f"    sample BTF0 {fn} ({len(bdata)} B) fields={fields}")
        # Find exact pair (br, rg) whose 40*br + 32*rg is just under len(bdata)
        # In BTF0 usually field 1 = ranges, field 2 = branches or vice versa - inspect directly
        mod = meta.get("name") or meta.get("module_name") or meta.get("module") or meta.get("image") or meta.get("binary_name")
        if mod is None:
            # print keys once
            if len(bin_info) == 0:
                print(f"    sample meta json: {meta}")
        bin_info[fn] = (len(bdata), fields, meta)
        tot_bin += len(bdata)

# Compare with SOTTR and determine exact field indices
for fn, (sz, fields, meta) in bin_info.items():
    if "efa210c4" in fn:
        print(f"    SOTTR {fn}: size={sz} fields={fields} meta={meta}")
        for i, v in enumerate(fields):
            if v is not None:
                print(f"      field {i}: {v} (x40={v*40}, x32={v*32})")

# Verify 40*br + 32*rg matches response JSON for every profile
if entries:
    # map by trace json or bin sha or filename
    mismatches = 0
    matched = 0
    resp_tot_br = 0
    resp_tot_rg = 0
    resp_tot_bytes = 0
    seen_mods = set()
    # inspect first entry fully
    print(f"    sample entry[0]: {entries[0]}")
    for e in entries:
        tid = e.get("trace_id") or e.get("payload_id") or e.get("trace_file", "").replace(".bin", "")
        bpath = os.path.join(SKR_DIR, tid + ".bin") if tid and os.path.exists(os.path.join(SKR_DIR, tid + ".bin")) else None
        if not bpath:
            # match by sha256 or bin_bytes
            for k, v in e.items():
                if isinstance(v, str) and v.endswith(".bin") and os.path.exists(os.path.join(SKR_DIR, os.path.basename(v))):
                    bpath = os.path.join(SKR_DIR, os.path.basename(v))
                    break
        br = e.get("branches") or e.get("branch_count") or e.get("num_branches") or e.get("branch_records")
        rg = e.get("ranges") or e.get("range_count") or e.get("num_ranges") or e.get("range_records")
        rb = e.get("reply_bytes") or e.get("response_bytes") or e.get("gtr0_size") or e.get("response_size")
        if br is not None: resp_tot_br += br
        if rg is not None: resp_tot_rg += rg
        if rb is not None: resp_tot_bytes += rb
        if bpath:
            bdata = open(bpath, "rb").read()
            flds = parse_btf0(bdata)
            # check if br and rg appear in flds
            if br in flds and rg in flds and (rb is None or rb == len(bdata) + 72):
                matched += 1
            else:
                mismatches += 1
                print(f"    MISMATCH {os.path.basename(bpath)}: flds={flds} br={br} rg={rg} len={len(bdata)} rb={rb}")
    print(f"    Response check: matched={matched} mismatches={mismatches} tot_bin={tot_bin} tot_br={resp_tot_br} tot_rg={resp_tot_rg} tot_reply={resp_tot_bytes}")

# Verify 43B, 46B, 6B sequences with Capstone
zbr = json.load(open(os.path.join(REPO, r"ibot\evidence\intel-1.0.10072.1125\zlib-branch-rate.json"), encoding="utf-8"))
zbc = json.load(open(os.path.join(REPO, r"ibot\evidence\intel-1.0.10072.1125\zlib-branch-conversion.json"), encoding="utf-8"))
seq6 = bytes.fromhex("0f831d000000")
seq43 = bytes.fromhex("488d6424f00f9244240980442409000f944424084c89042441c1e802807c2408014c0f450424488d642410")
print(f"\n[5] 6B jae len={len(seq6)}:")
for ins in md.disasm(seq6, 0x2a0d):
    print(f"  0x{ins.address:x}: {ins.bytes.hex():<18s} {ins.mnemonic} {ins.op_str}")
print(f"[5] 43B Intel sequence len={len(seq43)}:")
ins43 = list(md.disasm(seq43, 0x2a0d))
for ins in ins43:
    print(f"  0x{ins.address:x}: {ins.bytes.hex():<18s} {ins.mnemonic} {ins.op_str}")
print(f"  count={len(ins43)}")
# Check 46B from zbc JSON
def find_hex(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from find_hex(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from find_hex(v, f"{path}[{i}]")
    elif isinstance(obj, str) and len(obj) == 92 and all(c in "0123456789abcdefABCDEF" for c in obj):
        yield path, obj
hits = list(find_hex(zbc))
print(f"[5] 46B hex hits in zlib-branch-conversion.json: {len(hits)}")
if hits:
    p46, h46 = hits[0]
    b46 = bytes.fromhex(h46)
    print(f"  {p46}: len={len(b46)}")
    for ins in md.disasm(b46, 0x121ad):
        print(f"  0x{ins.address:x}: {ins.bytes.hex():<18s} {ins.mnemonic} {ins.op_str}")
