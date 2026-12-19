import csv
import difflib
import hashlib
import json
import lzma
import os
import statistics
from collections import defaultdict

ROOT = r"C:\Users\23j20\Downloads\iBOT Article"
RB = os.path.join(ROOT, r"work\runtime_bench")
REPO_EV = os.path.join(ROOT, r"work\repo\ibot\evidence\intel-1.0.10072.1125")
REGEN = os.path.join(RB, "regenerated_evidence")
APOCFG = os.path.join(ROOT, r"work\extracted\packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64\configuration\apo.config")

# 1. pass-sequence.json diff
print("=== [1] pass-sequence.json diff ===")
rb_raw = open(os.path.join(REPO_EV, "pass-sequence.json"), "rb").read()
rg_raw = open(os.path.join(REGEN, "pass-sequence.json"), "rb").read()
print(f"repo bytes={len(rb_raw)} lf_sha={hashlib.sha256(rb_raw.replace(b'\\r\\n', b'\\n')).hexdigest()[:16]}")
print(f"reg  bytes={len(rg_raw)} lf_sha={hashlib.sha256(rg_raw.replace(b'\\r\\n', b'\\n')).hexdigest()[:16]}")
# wait fix actual CRLF check:
rb_lf = rb_raw.replace(b"\r\n", b"\n")
rg_lf = rg_raw.replace(b"\r\n", b"\n")
print(f"ACTUAL lf repo len={len(rb_lf)} sha={hashlib.sha256(rb_lf).hexdigest()[:16]} tail={rb_lf[-12:]!r}")
print(f"ACTUAL lf reg  len={len(rg_lf)} sha={hashlib.sha256(rg_lf).hexdigest()[:16]} tail={rg_lf[-12:]!r}")
a = rb_lf.decode("utf-8").splitlines()
b = rg_lf.decode("utf-8").splitlines()
print(f"json_equal={json.loads(rb_lf) == json.loads(rg_lf)}")
diff_lines = list(difflib.unified_diff(a, b, "repo", "regen", n=2))
print(f"diff lines={len(diff_lines)}")
for ln in diff_lines[:30]:
    print(" ", ln)

# 2. Check all 7 regenerated evidence JSONs (plus check CRLF vs LF)
print("\n=== [2] All 7 regenerated evidence JSONs ===")
for fn in [
    "pass-sequence.json", "config-exports.json", "application-presets.json",
    "mispredict-admission.json", "mispredict-stages.json",
    "package-trace-catalog.json", "package-trace-response.json"
]:
    r1 = open(os.path.join(REPO_EV, fn), "rb").read().replace(b"\r\n", b"\n")
    r2 = open(os.path.join(REGEN, fn), "rb").read().replace(b"\r\n", b"\n")
    print(f"  {fn:<32s} lf_eq={r1==r2} rstrip_eq={r1.rstrip()==r2.rstrip()} json_eq={json.loads(r1)==json.loads(r2)}")

# 3. apo.config raw game counts for IBT-supported segments (19 vs 40!)
print("\n=== [3] apo.config raw game counts ===")
raw = open(APOCFG, "rb").read()
apo_sum = json.load(open(os.path.join(REGEN, "apo-config-policy-summary.json"), encoding="utf-8"))
for s in apo_sum["segments"]:
    if s["ibt_supported"]:
        chunk = raw[s["offset"]:s["offset"] + s["compressed_size"]]
        obj = json.loads(lzma.decompress(chunk, format=lzma.FORMAT_ALONE).decode("utf-8"))
        brands = obj.get("ApplicableEnvironment", {}).get("PlatformBrandStrings", [])
        cfg = obj.get("Configuration", {})
        print(f"  seg(1b)={s['segment_index']} (0b={s['segment_index']-1:02d}) brands={brands} summary_game_count={s['game_count']}")
        for k, v in cfg.items():
            if isinstance(v, list):
                print(f"    cfg[{k}]: list len={len(v)}")
                if k.lower().startswith("app") or k.lower().startswith("game") or (v and isinstance(v[0], dict) and ("Name" in v[0] or "Executable" in v[0] or "ProcessName" in v[0])):
                    print(f"      sample keys: {list(v[0].keys()) if isinstance(v[0], dict) else type(v[0])}")
            elif isinstance(v, dict):
                print(f"    cfg[{k}]: dict keys={list(v.keys())[:10]}")
                for k2, v2 in v.items():
                    if isinstance(v2, list):
                        print(f"      cfg[{k}][{k2}]: list len={len(v2)}")
        # Check if games have a flag like IbtEnabled/Supported or if total unique games in Seg 05 is 40
        raw_txt = json.dumps(obj)
        import re
        exes = sorted(set(re.findall(r'[\w\-\.]+\.exe', raw_txt, re.I)))
        print(f"    regex unique .exe count={len(exes)}")
        # Count IBT-specific flag occurrences
        for pat in ("IBT", "Bot", "BinaryOpt", "Optimize"):
            hits = re.findall(r'"([^"]*' + pat + r'[^"]*)"\s*:\s*(true|false|\d+)', raw_txt, re.I)
            if hits:
                from collections import Counter
                print(f"    flag hits ({pat}): {Counter(hits)}")

# 4. real_ibtpgo_extra_zlib.json preview
print("\n=== [4] real_ibtpgo_extra_zlib.json ===")
ex = json.load(open(os.path.join(REGEN, "real_ibtpgo_extra_zlib.json"), encoding="utf-8"))
print(json.dumps(ex, indent=2)[:1200])

# 5. Full CSV audit
def stats(vals):
    sv = sorted(vals)
    q = statistics.quantiles(sv, n=4, method="inclusive") if len(sv) >= 4 else [sv[0], sv[0], sv[-1]]
    return statistics.median(sv), q[0], q[2], sv[0], sv[-1]

print("\n=== [5] core0_benchmarks.csv (11,520 rows) ===")
with open(os.path.join(RB, "core0_benchmarks.csv"), newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
print(f"  rows={len(rows)} bad_cpu={sum(1 for r in rows if r['cpu_before']!='0' or r['cpu_after']!='0')}")
groups = defaultdict(list)
rounds = defaultdict(dict)
for r in rows:
    k = (r["experiment"], r["order_name"], r["shift_pct_target"], r["variant"])
    v = float(r["ns_per_decision"])
    groups[k].append(v)
    rk = (r["experiment"], r["order_name"], r["shift_pct_target"], r["session"], r["batch"])
    rounds[rk][r["variant"]] = v

for exp in sorted(set(k[0] for k in groups)):
    print(f"  --- experiment={exp} ---")
    for ord_name, pct in sorted(set((k[1], k[2]) for k in groups if k[0]==exp), key=lambda x: (x[0], float(x[1]) if x[1] else -1)):
        vars_in = sorted(set(k[3] for k in groups if k[0]==exp and k[1]==ord_name and k[2]==pct))
        parts = []
        for vn in vars_in:
            med, q1, q3, mn, mx = stats(groups[(exp, ord_name, pct, vn)])
            parts.append(f"{vn}={med:.3f}[{q1:.3f}-{q3:.3f}](n={len(groups[(exp,ord_name,pct,vn)])},mx={mx:.2f})")
        # win count branch < intel
        w, t = 0, 0
        for rk, d in rounds.items():
            if rk[0]==exp and rk[1]==ord_name and rk[2]==pct:
                bk = [x for x in d if "branch" in x.lower()]
                ik = [x for x in d if "intel" in x.lower()]
                if bk and ik:
                    t += 1
                    if d[bk[0]] < d[ik[0]]: w += 1
        print(f"    {ord_name:<12s} pct={pct:<4s}: " + "  ".join(parts) + f" | Br<In={w}/{t}")

print("\n=== [6] core0_zlib_benchmarks.csv (1,152 rows) ===")
with open(os.path.join(RB, "core0_zlib_benchmarks.csv"), newline="", encoding="utf-8") as f:
    zrows = list(csv.DictReader(f))
print(f"  rows={len(zrows)} cols={list(zrows[0].keys())} bad_cpu={sum(1 for r in zrows if r['cpu_before']!='0' or r['cpu_after']!='0')}")
zgrp = defaultdict(list)
zrnd = defaultdict(dict)
zsess = defaultdict(list)
for r in zrows:
    v = float(r.get("us_per_call") or r.get("median_us") or r.get("ns_per_call"))
    if "ns_per_call" in r and not r.get("us_per_call") and not r.get("median_us"):
        v /= 1000.0
    zgrp[(r["level"], r["variant"])].append(v)
    zrnd[(r["level"], r["session"], r.get("batch") or r.get("round"))][r["variant"]] = v
    zsess[(r["level"], r["variant"], r["session"])].append(v)
for lvl in sorted(set(k[0] for k in zgrp)):
    print(f"  Level {lvl}:")
    for vn in sorted(set(k[1] for k in zgrp if k[0]==lvl)):
        med, q1, q3, mn, mx = stats(zgrp[(lvl, vn)])
        sm = {s: round(statistics.median(zsess[(lvl, vn, s)]), 3) for s in sorted(set(k[2] for k in zsess if k[0]==lvl and k[1]==vn))}
        thr = 44.0 if str(lvl)=="6" else 47.0
        lo = sum(1 for x in zgrp[(lvl, vn)] if x < thr)
        print(f"    {vn:<10s}: med={med:.3f} [{q1:.3f}-{q3:.3f}] min={mn:.3f} max={mx:.3f} (<{thr}={lo}/{len(zgrp[(lvl,vn)])}) sess={sm}")
    w, t = 0, 0
    for rk, d in zrnd.items():
        if rk[0]==lvl:
            bk = [x for x in d if "branch" in x.lower()][0]
            ik = [x for x in d if "intel" in x.lower()][0]
            t += 1
            if d[bk] < d[ik]: w += 1
    print(f"    Br < Intel: {w}/{t}")

print("\n=== [7] core0_real_intel_zlib.csv (864 rows) ===")
with open(os.path.join(RB, "core0_real_intel_zlib.csv"), newline="", encoding="utf-8") as f:
    rrows = list(csv.DictReader(f))
print(f"  rows={len(rrows)} cols={list(rrows[0].keys())} bad_cpu={sum(1 for r in rrows if r['cpu_before']!='0' or r['cpu_after']!='0')}")
rgrp = defaultdict(list)
rrnd = defaultdict(dict)
for r in rrows:
    v = float(r.get("us_per_call") or r.get("median_us") or r.get("ns_per_call"))
    if "ns_per_call" in r and not r.get("us_per_call") and not r.get("median_us"):
        v /= 1000.0
    rgrp[(r["level"], r["variant"])].append(v)
    rrnd[(r["level"], r["session"], r.get("batch") or r.get("round"))][r["variant"]] = v
for lvl in sorted(set(k[0] for k in rgrp)):
    print(f"  Level {lvl}:")
    vnames = sorted(set(k[1] for k in rgrp if k[0]==lvl))
    for vn in vnames:
        med, q1, q3, mn, mx = stats(rgrp[(lvl, vn)])
        print(f"    {vn:<18s}: med={med:.3f} [{q1:.3f}-{q3:.3f}] min={mn:.3f} max={mx:.3f} n={len(rgrp[(lvl,vn)])}")
    for i in range(len(vnames)):
        for j in range(i+1, len(vnames)):
            a, b = vnames[i], vnames[j]
            w = sum(1 for rk, d in rrnd.items() if rk[0]==lvl and d[a] < d[b])
            t = sum(1 for rk, d in rrnd.items() if rk[0]==lvl)
            print(f"    {a} < {b}: {w}/{t}")
