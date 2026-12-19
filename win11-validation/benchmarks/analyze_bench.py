import csv
from collections import defaultdict
from pathlib import Path
import numpy as np

rows = list(csv.DictReader(Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\core0_benchmarks.csv").open()))
print(f"Total CSV rows: {len(rows)}")
bad_cpu = sum(1 for r in rows if r["cpu_before"] != "0" or r["cpu_after"] != "0")
print(f"Rows NOT on LP 0: {bad_cpu}")

by_key = defaultdict(list)
by_round = defaultdict(dict)
tsc_key = defaultdict(list)
for r in rows:
    k = (r["experiment"], r["workload"], r["order_name"], r["variant"])
    by_key[k].append(float(r["ns_per_decision"]))
    tsc_key[k].append(float(r["tsc_per_decision"]))
    by_round[(r["experiment"], r["workload"], r["order_name"], int(r["batch"]))][r["variant"]] = float(r["ns_per_decision"])

vars4 = ["Branch", "Intel", "SETAE", "BMI2"]

print("\n=== 1. INDEPENDENT THROUGHPUT (median ns/decision [IQR], Core 0 Lion Cove P-Core) ===")
for ord_n in ["zlib", "shuffled", "random_bit"]:
    parts = [f"{ord_n:11s}"]
    for v in vars4:
        a = np.array(by_key[("indep_order", "indep", ord_n, v)])
        q25, med, q75 = np.percentile(a, [25, 50, 75])
        parts.append(f"{v}:{med:.3f} [{q25:.3f}-{q75:.3f}]")
    wins = sum(1 for b in range(144) if by_round[("indep_order", "indep", ord_n, b)]["Branch"] < by_round[("indep_order", "indep", ord_n, b)]["Intel"])
    print(" | ".join(parts) + f" | Br<Intel: {wins}/144")

print("\n=== 1b. INDEPENDENT THROUGHPUT (nominal TSC cycles @ 3.3024 GHz) ===")
for ord_n in ["zlib", "shuffled", "random_bit"]:
    parts = [f"{ord_n:11s}"]
    for v in vars4:
        med = float(np.median(tsc_key[("indep_order", "indep", ord_n, v)]))
        parts.append(f"{v}:{med:.2f}")
    print(" | ".join(parts))

print("\n=== 2. SHIFT-FREQUENCY SWEEP (median ns/decision) ===")
pcts = [0, 2, 4, 5, 6, 7, 8, 10, 12, 15, 20]
print(f"{'Variant':8s} " + " ".join(f"{p:>5d}%" for p in pcts))
for v in vars4:
    vals = [float(np.median(by_key[("indep_sweep", "sweep", f"rate_{p}pct", v)])) for p in pcts]
    print(f"{v:8s} " + " ".join(f"{x:6.3f}" for x in vals))

print("\n=== 3. DEPENDENT POINTER-CHASE (median ns/decision [IQR]) ===")
for mode in ["dep_alone", "dep_r8"]:
    for ord_n in ["zlib", "shuffled", "random_bit"]:
        parts = [f"{mode:9s} {ord_n:10s}"]
        for v in vars4:
            a = np.array(by_key[("dep_chase", mode, ord_n, v)])
            q25, med, q75 = np.percentile(a, [25, 50, 75])
            parts.append(f"{v}:{med:.3f} [{q25:.3f}-{q75:.3f}]")
        wins = sum(1 for b in range(144) if by_round[("dep_chase", mode, ord_n, b)]["Branch"] < by_round[("dep_chase", mode, ord_n, b)]["Intel"])
        print(" | ".join(parts) + f" | Br<Intel: {wins}/144")

print("\n=== 4. DEPENDENT POINTER-CHASE DELTA (dep_r8 - dep_alone, median ns) ===")
for ord_n in ["zlib", "shuffled", "random_bit"]:
    parts = [f"{ord_n:10s}"]
    for v in vars4:
        m_alone = float(np.median(by_key[("dep_chase", "dep_alone", ord_n, v)]))
        m_r8 = float(np.median(by_key[("dep_chase", "dep_r8", ord_n, v)]))
        parts.append(f"{v}:+{m_r8 - m_alone:.3f} ({m_alone:.3f}->{m_r8:.3f})")
    print(" | ".join(parts))

zpath = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\core0_zlib_benchmarks.csv")
if zpath.exists():
    zrows = list(csv.DictReader(zpath.open()))
    zb = defaultdict(list)
    zr = defaultdict(dict)
    for r in zrows:
        zb[(r["level"], r["variant"])].append(float(r["us_per_call"]))
        zr[(r["level"], int(r["batch"]))][r["variant"]] = float(r["us_per_call"])
    print("\n=== 5. FULL ZLIB 1.3.1 compress2 (GCC 14.2.0, 6120B mixed, median us/call [IQR]) ===")
    for lvl in ["6", "9"]:
        parts = [f"L{lvl}"]
        for v in vars4:
            a = np.array(zb[(lvl, v)])
            q25, med, q75 = np.percentile(a, [25, 50, 75])
            parts.append(f"{v}:{med:.3f} [{q25:.3f}-{q75:.3f}]")
        wins = sum(1 for b in range(144) if zr[(lvl, b)]["Branch"] < zr[(lvl, b)]["Intel"])
        print(" | ".join(parts) + f" | Br<Intel: {wins}/144")
