"""Compare Intel's default call and jump-table frequency decisions on the shipped target count distributions."""

import argparse
from collections import Counter, defaultdict
from functools import cache
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as reg

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from ..reference.promotion import TargetProfile, frequency_prefix, trial_target_count
from .audit_intel_icp_targets import LOGIC, OPTIONS, RBP, RSP, VECTOR, TargetSelectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_x86_shortening import map_ranges
from .audit_package_btf0 import installed_files


ROWS = 0x2000000
CANDIDATE = struct.Struct("<40xQ24x")


class NativeSelector(TargetSelectorProbe):
    def __init__(self, image):
        super().__init__(image)
        self.capacity = 0
        stores = [(store, store + 6 + width) for _, _, store, _, _, width in OPTIONS]
        map_ranges(self.machine, image, (LOGIC["site_count_sum"], *stores), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for _, _, store, address, value, width in OPTIONS:
            fmt = "B" if width == 1 else "I"
            self.put(address, fmt, 0xa5)
            self.machine.emu_start(store, store + 6 + width, count=1)
            assert struct.unpack("<" + fmt, self.machine.mem_read(address, width)) == (value,)

    def sum_candidates(self, weights):
        data = b"".join(CANDIDATE.pack(weight) for weight in weights)
        size = (len(data) + 4095) & -4096
        if size > self.capacity:
            self.machine.mem_map(ROWS + self.capacity, size - self.capacity)
            self.capacity = size
        end = ROWS + len(data)
        self.machine.mem_write(ROWS, data)
        self.put(RBP - 0x38, "Q", ROWS)
        self.machine.reg_write(reg.UC_X86_REG_RBP, RBP)
        self.machine.reg_write(reg.UC_X86_REG_RDX, 0)
        self.machine.reg_write(reg.UC_X86_REG_RCX, end)
        start, stop = LOGIC["site_count_sum"]
        self.machine.emu_start(start, stop, count=4 * len(weights) + 10)
        assert self.machine.reg_read(reg.UC_X86_REG_RIP) == stop
        total = self.word(RBP + 0x28)
        assert total == (sum(weights) & U64_MAX) and total > 0
        self.put(VECTOR, "2Q", ROWS, end)
        self.put(RBP + 0xe0, "2Q", VECTOR, total)
        return total

    def prefixes(self, weights):
        total = self.sum_candidates(weights)
        profiles = tuple(TargetProfile(w, 0) for w in weights[:3])
        selections = []
        for table, percentages in enumerate(((30, 50), (5, 30))):
            self.run(0x35342a, (0x3534a7,), ((reg.UC_X86_REG_RAX, table),))
            trial = self.machine.reg_read(reg.UC_X86_REG_R13)
            assert trial == trial_target_count(len(weights)) == len(profiles)
            self.run(0x3534e7, (0x353949,))
            thresholds = struct.unpack("<2I", self.machine.mem_read(RBP - 0x60, 8))
            assert thresholds == percentages
            self.put(RBP - 0x58, "2Q", trial, 0)
            self.put(RSP + 0x50, "Q", 0)
            self.put(RSP + 0x34, "I", 1)  # One candidate per destination, independent of table indices.
            self.run(0x353a96, (0x353ea3,), ((reg.UC_X86_REG_R12, total), (reg.UC_X86_REG_RBX, 1), (reg.UC_X86_REG_R14, 0)))
            length = self.word(RBP - 0x50)
            assert self.machine.reg_read(reg.UC_X86_REG_RDI) == length
            assert self.machine.reg_read(reg.UC_X86_REG_R12) == total - sum(weights[:length])
            native = length, self.word(RSP + 0x50)
            expected = frequency_prefix(profiles, total, trial, *thresholds)
            assert native == (expected.length, expected.misses), (weights[:3], total, thresholds, native, expected)
            selections.append(length)
        return tuple(selections)


def summarize(data, native, witnesses, profile_name):
    root, = struct.unpack_from("<I", data)
    branches, _ = profile_vectors(data, root)
    sites = defaultdict(dict)
    for source_module, target_module, source, target, count, misses in BRANCH.iter_unpack(branches):
        assert source_module == target_module == 0 and 0 <= misses <= count and count > 0
        targets = sites[source]
        assert target not in targets
        targets[target] = count
    counts = Counter(branch_rows=len(branches) // BRANCH.size, sources=len(sites))
    joint = Counter()
    largest_total = largest_fanout = 0
    for source, targets in sorted(sites.items()):
        if len(targets) < 2:
            continue
        weights = tuple(sorted(targets.values(), reverse=True))
        total = sum(weights)
        assert 100 * total <= U64_MAX
        call, table = native(weights)
        # After the first target covers half, a second covering 30% also meets half the residual.
        closed_form = 0 if 2 * weights[0] < total else 1 + int(10 * weights[1] >= 3 * total)
        assert call == closed_form and call <= table <= 3
        counts.update(multiple_destination_sources=1, candidate_destinations=len(weights), candidate_weight=total,
                      selected_call_weight=sum(weights[:call]), selected_table_weight=sum(weights[:table]))
        joint[call, table] += 1
        largest_fanout = max(largest_fanout, len(weights))
        largest_total = max(largest_total, total)
        if len(weights) == 3 and len(set(weights)) == 3:
            previous = witnesses.get((call, table))
            if previous is None or total > previous["weight"]:
                witnesses[call, table] = dict(profile=profile_name, source_rva=source, weight=total,
                                              targets=sorted(targets.items(), key=lambda t: -t[1]),
                                              call_prefix=call, table_prefix=table)
    return counts, joint, dict(largest_fanout=largest_fanout, largest_total=largest_total)


def matrix(joint):
    return [[joint[call, table] for table in range(4)] for call in range(3)]


def audit(dll, tables, members):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError("Expected the pinned Intel compiler")
    manifest = json.loads((EVIDENCE / "package-btf0.json").read_bytes())
    files, table_hashes = installed_files(tables)
    files.pop("trace-agent.exe")
    assert table_hashes == manifest["msi_table_sha256"] and files.keys() == manifest["profiles"].keys()
    selector = NativeSelector(pefile.PE(str(dll), fast_load=True))
    native = cache(selector.prefixes)
    results, witnesses, totals, joint = {}, {}, Counter(), Counter()
    for name, file in sorted(files.items()):
        expected = manifest["profiles"][name]
        raw = (members / file["member"]).read_bytes()
        assert len(raw) == file["size_bytes"] and hashlib.sha256(raw).hexdigest() == expected["sha256"]
        counts, pairs, maxima = summarize(raw, native, witnesses, name)
        assert counts["branch_rows"] == expected["vectors"][0]["rows"] and sum(pairs.values()) == counts["multiple_destination_sources"]
        results[name] = dict(module=expected["modules"][0]["file_name"], sha256=expected["sha256"],
                             counts=dict(counts), prefix_matrix=matrix(pairs), **maxima)
        totals.update(counts)
        joint.update(pairs)
    replayed = native.cache_info().misses
    assert native.cache_info().hits + replayed == totals["multiple_destination_sources"]
    # Three equal weights straddle the first wrap of the 50%-of-remaining product.
    controls = []
    for weight in (U64_MAX // 150, U64_MAX // 150 + 1):
        call, table = selector.prefixes((weight,) * 3)
        controls.append(dict(equal_weight=weight, call_prefix=call, table_prefix=table))
    assert [c["call_prefix"] for c in controls] == [0, 3]
    return dict(dll_sha256=digest, msi_table_sha256=table_hashes, profiles=results, totals=dict(totals),
                prefix_matrix=matrix(joint), distinct_weight_vectors=replayed,
                three_target_examples=[witnesses[k] for k in sorted(witnesses)], unsigned_controls=controls,
                scope=["Rows of each matrix are call prefix lengths 0–2. Columns are by-target jump-table prefix lengths 0–3.",
                       "Each full target count distribution is supplied in descending count order with all destinations available.",
                       "The comparison starts after site admission and target resolution. Original game instructions and CFGs are unavailable."])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("tables", type=Path)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")
