import csv
import hashlib
import json
import lzma
import os
import statistics
import struct
from collections import defaultdict

ROOT = r"C:\Users\23j20\Downloads\iBOT Article"
RB = os.path.join(ROOT, r"work\runtime_bench")
REPO_EV = os.path.join(ROOT, r"work\repo\ibot\evidence\intel-1.0.10072.1125")
REGEN = os.path.join(RB, "regenerated_evidence")
APOCFG = os.path.join(ROOT, r"work\extracted\packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64\configuration\apo.config")

# 1. Independently inspect apo.config LZMA_ALONE segments (check 19 vs 40 games in Seg 05!)
print("=== [1] apo.config independent parse ===")
raw_apo = open(APOCFG, "rb").read()
print(f"apo.config size={len(raw_apo)} sha256={hashlib.sha256(raw_apo).hexdigest()}")
# Find all LZMA_ALONE segments using decode_apo_config summary or raw scan
apo_sum = json.load(open(os.path.join(REGEN, "apo-config-policy-summary.json"), encoding="utf-8"))
print("apo-config-policy-summary keys:", list(apo_sum.keys()))
segs = apo_sum.get("segments", [])
print(f"segments count={len(segs)}")
for s in segs:
    idx = s.get("index", s.get("segment_index"))
    if s.get("ibt_supported") or idx in (3,4,5,6,9,10):
        print(f"  seg={idx} keys={list(s.keys())}")
        print(f"    cpu_names={s.get('cpu_names') or s.get('processor_names') or s.get('skus') or s.get('target_cpus')}")
        print(f"    ibt_supported={s.get('ibt_supported')} app_count={s.get('application_count') or s.get('game_count') or s.get('ibt_app_count')} summary={ {k:v for k,v in s.items() if k in ('segment_index_0based','segment_index_1based','offset','ibt_supported','ibt_default_enabled','game_count','app_count','application_count','applications_count','ibt_game_count','enabled_apps','total_apps','prefetch_reg_count','rdt_supported','cpu_models','cpuid_list','model_names')} }")
        # Also check raw JSON if dumped
        dump_dir = os.path.join(REGEN, "apo_segments")
        if os.path.isdir(dump_dir):
            pass

# Search for raw dumped seg JSONs or decompress directly from apo.config offsets
for s in segs:
    off = s.get("offset") or s.get("file_offset")
    comp_sz = s.get("compressed_size") or s.get("lzma_size")
    if off is not None and comp_sz is not None:
        chunk = raw_apo[off:off+comp_sz]
        try:
            dec = lzma.decompress(chunk, format=lzma.FORMAT_ALONE)
            obj = json.loads(dec.decode("utf-8"))
            txt = json.dumps(obj)
            if "290K" in txt or "386H" in txt or "IBTSupported" in txt:
                # Inspect structure
                apps = []
                def walk(x, path=""):
                    if isinstance(x, dict):
                        if "IBTSupported" in x or "Name" in x and ("exe" in str(x).lower() or "game" in path.lower()):
                            pass
                        for k, v in x.items():
                            walk(v, f"{path}.{k}")
                    elif isinstance(x, list):
                        if path.endswith(".Applications") or "app" in path.lower() or "game" in path.lower():
                            apps.append((path, len(x)))
                        for i, v in enumerate(x):
                            walk(v, f"{path}[{i}]")
                walk(obj)
                if "290K" in txt or "250K" in txt or "270HX" in txt or "386H" in txt:
                    # count exe / unique app entries
                    print(f"    RAW SEG @0x{off:x}: top_keys={list(obj.keys()) if isinstance(obj,dict) else type(obj)}, list_hits={apps[:5]}")
        except Exception as e:
            print(f"    RAW SEG @0x{off:x} err: {e}")

# 2. Verify 7/7 regenerated evidence JSON LF SHA-256 against repo
print("\n=== [2] 7/7 Regenerated Evidence LF SHA-256 ===")
names = [
    "pass-sequence.json",
    "config-exports.json",
    "application-presets.json",
    "mispredict-admission.json",
    "mispredict-stages.json",
    "package-trace-catalog.json",
    "package-trace-response.json",
]
for fn in names:
    p_repo = os.path.join(REPO_EV, fn)
    p_reg = os.path.join(REGEN, fn)
    b_repo = open(p_repo, "rb").read().replace(b"\r\n", b"\n")
    b_reg = open(p_reg, "rb").read().replace(b"\r\n", b"\n")
    h1 = hashlib.sha256(b_repo).hexdigest()
    h2 = hashlib.sha256(b_reg).hexdigest()
    print(f"  {fn:<32s} match={h1==h2} lf_sha256={h2[:16]} repo={h1[:16]}")

# 3. Verify linked intel zlib binaries
print("\n=== [3] Real ibtpgo64.dll-translated zlib linked bins ===")
for fn in ("zlib_intel_11910_linked.bin", "zlib_intel_11911_linked.bin"):
    p = os.path.join(REGEN, fn)
    b = open(p, "rb").read()
    print(f"  {fn}: size={len(b)} sha256={hashlib.sha256(b).hexdigest()}")
# Also check exact 43B sequence inside 11911 and 6B jae inside 11910!
b10 = open(os.path.join(REGEN, "zlib_intel_11910_linked.bin"), "rb").read()
b11 = open(os.path.join(REGEN, "zlib_intel_11911_linked.bin"), "rb").read()
seq43 = bytes.fromhex("488d6424f00f9244240980442409000f944424084c89042441c1e802807c2408014c0f450424488d642410")
seq6 = bytes.fromhex("0f831d000000")
print(f"  seq6 count in 11910={b10.count(seq6)} in 11911={b11.count(seq6)}")
print(f"  seq43 count in 11910={b10.count(seq43)} in 11911={b11.count(seq43)}")

# 4. Verify real_ibtpgo_zlib_branch_rate.json & extra_zlib.json provenance
for fn in ("real_ibtpgo_zlib_branch_rate.json", "real_ibtpgo_extra_zlib.json"):
    d = json.load(open(os.path.join(REGEN, fn), encoding="utf-8"))
    s = json.dumps(d)
    print(f"  {fn}: has_a76bf4c8={'a76bf4c8' in s.lower()} has_c17c73cb={'c17c73cb' in s.lower()} has_9e1d7f20={'9e1d7f20' in s.lower()}")

# 5. Independent CSV statistics audit
def iqr(vals):
    sv = sorted(vals)
    n = len(sv)
    q1 = statistics.quantiles(sv, n=4)[0] if n >= 4 else sv[0]
    q3 = statistics.quantiles(sv, n=4)[2] if n >= 4 else sv[-1]
    return statistics.median(sv), q1, q3, min(sv), max(sv)

print("\n=== [4] core0_benchmarks.csv audit ===")
with open(os.path.join(RB, "core0_benchmarks.csv"), newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
print(f"  rows={len(rows)} cols={list(rows[0].keys())}")
bad_cpu = sum(1 for r in rows if r["cpu_before"] != "0" or r["cpu_after"] != "0")
nonzero_csum = sum(1 for r in rows if r["checksum_hex"] not in ("0x0", "0x0000000000000000", "0"))
print(f"  bad_cpu={bad_cpu} nonzero_csum={nonzero_csum} unique_csum={set(r['checksum_hex'] for r in rows)}")
# Group by (suite, order, rate, variant)
groups = defaultdict(list)
rounds = defaultdict(dict)
for r in rows:
    key = (r["suite"], r["order"], r.get("rate_pct", r.get("rate", "")), r["variant"])
    val = float(r["ns_per_decision"])
    groups[key].append(val)
    rkey = (r["suite"], r["order"], r.get("rate_pct", r.get("rate", "")), r["session"], r["round"])
    rounds[rkey][r["variant"]] = val

# Show indep + dep tables
for suite in sorted(set(k[0] for k in groups)):
    orders = sorted(set(k[1] for k in groups if k[0] == suite))
    for order in orders:
        rates = sorted(set(k[2] for k in groups if k[0] == suite and k[1] == order), key=lambda x: float(x) if x else -1)
        for rate in rates:
            line = f"  {suite} | {order} | rate={rate}:"
            for var in ("branch", "intel43", "setae33", "bmi2_15"):
                # match actual variant names
                matches = [k for k in groups if k[0]==suite and k[1]==order and k[2]==rate and var in k[3].lower()]
                if not matches:
                    alt = {"branch":"branch","intel43":"intel","setae33":"setae","bmi2_15":"bmi2"}[var]
                    matches = [k for k in groups if k[0]==suite and k[1]==order and k[2]==rate and alt in k[3].lower()]
                if matches:
                    med, q1, q3, mn, mx = iqr(groups[matches[0]])
                    n = len(groups[matches[0]])
                    line += f"  {matches[0][3]}={med:.3f}[{q1:.3f}-{q3:.3f}](n={n},max={mx:.2f})"
            # win count branch < intel
            wins = 0; tot = 0
            for rk, d in rounds.items():
                if rk[0]==suite and rk[1]==order and rk[2]==rate:
                    bk = [k for k in d if "branch" in k.lower()]
                    ik = [k for k in d if "intel" in k.lower()]
                    if bk and ik:
                        tot += 1
                        if d[bk[0]] < d[ik[0]]: wins += 1
            line += f" | Br<Intel={wins}/{tot}"
            print(line)

print("\n=== [5] core0_zlib_benchmarks.csv audit ===")
with open(os.path.join(RB, "core0_zlib_benchmarks.csv"), newline="", encoding="utf-8") as f:
    zrows = list(csv.DictReader(f))
print(f"  rows={len(zrows)} cols={list(zrows[0].keys())}")
print(f"  bad_cpu={sum(1 for r in zrows if r['cpu_before']!='0' or r['cpu_after']!='0')}")
zgrp = defaultdict(list)
zrnd = defaultdict(dict)
zsess = defaultdict(list)
for r in zrows:
    v = float(r.get("us_per_call") or r.get("median_us") or r.get("ns_per_call"))
    zgrp[(r["level"], r["variant"])].append(v)
    zrnd[(r["level"], r["session"], r["round"])][r["variant"]] = v
    zsess[(r["level"], r["variant"], r["session"])].append(v)
for lvl in sorted(set(k[0] for k in zgrp)):
    print(f"  Level {lvl}:")
    for var in sorted(set(k[1] for k in zgrp if k[0]==lvl)):
        vals = zgrp[(lvl, var)]
        med, q1, q3, mn, mx = iqr(vals)
        # per-session medians
        sm = {s: round(statistics.median(zsess[(lvl, var, s)]), 3) for s in sorted(set(k[2] for k in zsess if k[0]==lvl and k[1]==var))}
        # count bimodal (<44 vs >=44 for L6, <47 vs >=47 for L9)
        thr = 44.0 if str(lvl)=="6" else 47.0
        lo = sum(1 for x in vals if x < thr)
        print(f"    {var:<10s}: med={med:.3f} [{q1:.3f}-{q3:.3f}] min={mn:.3f} max={mx:.3f} (<{thr}={lo}/{len(vals)}) sessions={sm}")
    wins = sum(1 for rk, d in zrnd.items() if rk[0]==lvl and d["branch"] < d["intel"]) if all("branch" in d and "intel" in d for rk, d in zrnd.items() if rk[0]==lvl) else -1
    if wins == -1:
        # match dynamically
        wins = 0; tot = 0
        for rk, d in zrnd.items():
            if rk[0]==lvl:
                bk = [k for k in d if "branch" in k.lower()][0]
                ik = [k for k in d if "intel" in k.lower()][0]
                tot += 1
                if d[bk] < d[ik]: wins += 1
        print(f"    Br < Intel: {wins}/{tot}")

print("\n=== [6] core0_real_intel_zlib.csv audit ===")
with open(os.path.join(RB, "core0_real_intel_zlib.csv"), newline="", encoding="utf-8") as f:
    rrows = list(csv.DictReader(f))
print(f"  rows={len(rrows)} cols={list(rrows[0].keys())}")
print(f"  bad_cpu={sum(1 for r in rrows if r['cpu_before']!='0' or r['cpu_after']!='0')}")
rgrp = defaultdict(list)
rrnd = defaultdict(dict)
for r in rrows:
    v = float(r.get("us_per_call") or r.get("median_us") or r.get("ns_per_call"))
    rgrp[(r["level"], r["variant"])].append(v)
    rrnd[(r["level"], r["session"], r["round"])][r["variant"]] = v
for lvl in sorted(set(k[0] for k in rgrp)):
    print(f"  Level {lvl}:")
    for var in sorted(set(k[1] for k in rgrp if k[0]==lvl)):
        med, q1, q3, mn, mx = iqr(rgrp[(lvl, var)])
        print(f"    {var:<16s}: med={med:.3f} [{q1:.3f}-{q3:.3f}] min={mn:.3f} max={mx:.3f} n={len(rgrp[(lvl,var)])}")
    vnames = sorted(set(k[1] for k in rgrp if k[0]==lvl))
    for i in range(len(vnames)):
        for j in range(i+1, len(vnames)):
            a, b = vnames[i], vnames[j]
            w = sum(1 for rk, d in rrnd.items() if rk[0]==lvl and d[a] < d[b])
            t = sum(1 for rk, d in rrnd.items() if rk[0]==lvl)
            print(f"    {a} < {b}: {w}/{t}")
