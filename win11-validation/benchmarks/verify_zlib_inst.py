import csv
import hashlib
import json
from pathlib import Path

z = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\zlib_inst")
ref = json.loads(
    Path(r"C:\Users\23j20\Downloads\iBOT Article\work\repo\ibot\evidence\intel-1.0.10072.1125\zlib-branch-rate.json").read_bytes()
)
r10 = ref["results"]["11910"]
r11 = ref["results"]["11911"]
print("11910 keys:", list(r10.keys()))
print("11911 linked_behavior:", r11.get("linked_behavior", {}).keys() if "linked_behavior" in r11 else None)
print("11910 sub keys:", {k: (list(v.keys()) if isinstance(v, dict) else type(v).__name__) for k, v in r10.items()})

beh = r10["compression"]
ref_streams = {(r[0], r[1]): r[2] for r in beh["streams"]}
ref_seq_sha = beh["outcome_sequence_sha256"]

print("\n=== 12 STREAM SHA-256s & STATS (normal) ===")
all_match = True
for line in (z / "out_normal/streams.txt").read_text().splitlines():
    parts = line.split()
    name, lvl = parts[0], int(parts[1])
    if name.startswith("cand33"):
        print("NORMAL 33RD:", line)
        continue
    h = hashlib.sha256((z / "out_normal" / f"{name}_L{lvl}.z").read_bytes()).hexdigest()
    match = (h == ref_streams[(name, lvl)])
    all_match = all_match and match
    print(f"{name:12s} L{lvl} len={parts[2]:>4s} visits={parts[3]:>3s} shifts={parts[4]:>2s} zero_dec={parts[5]:>3s} shift_zero_dec={parts[6]:>2s} shift_max_dec={parts[7]:>2s} sha_match={match}")

print("\n=== 33RD CANDIDATE (allow128) ===")
for line in (z / "out_allow128/streams.txt").read_text().splitlines():
    if line.startswith("cand33"):
        print("ALLOW128 33RD:", line)

rows = list(csv.DictReader((z / "out_normal/decisions.csv").open()))
shifts = sum(int(r["shifted"]) for r in rows)
skips = len(rows) - shifts
zero_decs = sum(int(r["decrements"]) == 0 for r in rows)
first1129_shifts = sum(int(r["shifted"]) for r in rows[:1129])
rem732_shifts = sum(int(r["shifted"]) for r in rows[1129:])
print(f"\nTotal decisions={len(rows)} skips={skips} shifts={shifts} never_ran_dec={zero_decs}")
print(f"first 1129 shifts={first1129_shifts}, remaining 732 shifts={rem732_shifts}")
print(f"All 12 streams match zlib-branch-rate.json: {all_match}")

s_skip1 = bytes(0 if int(r["shifted"]) else 1 for r in rows)
s_shift1 = bytes(1 if int(r["shifted"]) else 0 for r in rows)
print("ref outcome_sequence_sha256:", ref_seq_sha)
print("skip=1 raw bytes sha256:    ", hashlib.sha256(s_skip1).hexdigest())
print("shift=1 raw bytes sha256:   ", hashlib.sha256(s_shift1).hexdigest())
print("skip=1 ascii sha256:        ", hashlib.sha256("".join(str(x) for x in s_skip1).encode()).hexdigest())
print("shift=1 ascii sha256:       ", hashlib.sha256("".join(str(x) for x in s_shift1).encode()).hexdigest())

# Also check mixed order vs ref
for lvl in ("6", "9"):
    mr = [r for r in rows if r["input"] == "mixed" and r["level"] == lvl and int(r["shifted"]) == 1]
    z0 = sum(int(r["decrements"]) == 0 for r in mr)
    mx = max(int(r["decrements"]) for r in mr)
    print(f"mixed L{lvl}: shifted={len(mr)}, zero_dec={z0}, ran_dec={len(mr) - z0}, max_dec={mx}")
