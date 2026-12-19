"""Follow shared switch destinations through Intel's promotion, layout and both output paths."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import pefile

from ibot.reference.decoded_jump_promotion import rank_jump_table_targets
from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_compiled_pic_promotion import compare_builds
from .audit_intel_icp_jump_candidates import EDGE_PROFILES, SYMBOLS, TARGET_BLOCKS, TERMINATORS, JumpCandidateProbe


SHARED = {
    "shared_first": (30, 25, 7, 3, 2, 1, 2, 30, 9),
    "all_shared_hits_on_zero": (60, 25, 7, 3, 2, 1, 2, 0, 9),
    "all_shared_hits_on_seven": (0, 25, 7, 3, 2, 1, 2, 60, 9),
    "shared_second_below_cutoff": (7, 50, 9, 8, 7, 6, 6, 7, 0),
    "shared_second_at_cutoff": (8, 50, 8, 8, 7, 6, 6, 7, 0),
    "shared_second": (15, 50, 12, 2, 2, 2, 2, 15, 9),
    "shared_third": (6, 50, 30, 2, 2, 2, 2, 6, 9),
    "after_three_singletons": (1, 50, 30, 12, 2, 2, 2, 1, 9),
    "shared_beyond_trial_limit": (5, 40, 25, 15, 4, 3, 3, 5, 9),
    "tie_between_single_and_shared": (20, 40, 10, 3, 3, 2, 2, 20, 9),
    "even_groups": (7, 15, 14, 15, 14, 14, 14, 7, 9),
}
DEFAULT = {
    "cold_default": (1, 50, 31, 14, 1, 1, 1, 1, 0),
    "hot_from_range_check": (1, 50, 31, 14, 1, 1, 1, 1, 200),
    "hot_from_table": (2, 2, 2, 2, 2, 85, 3, 2, 20),
    "below_site_minimum": (2, 2, 2, 2, 2, 84, 3, 2, 200),
}


def check_rank_order(dll):
    probe = JumpCandidateProbe(pefile.PE(str(dll), fast_load=True))
    # Two different symbols in this native fixture name the same block. The first matching edge wins.
    block_profiles = {block: (count, misses) for block, count, misses in reversed(EDGE_PROFILES)}
    profiles = {label: block_profiles[block] for label, block in zip(SYMBOLS, TARGET_BLOCKS, strict=True)}
    a, b, c, d = SYMBOLS
    end, cold = TERMINATORS
    pattern = (d, a, b, end, c, d, a, c, cold, a, b)
    records = []
    for size in (8, 31, 32, 33, 34, 40, 41, 42, 43, 65, 96, 129, 210):
        slots = [pattern[i % len(pattern)] for i in range(size)]
        for labels in (slots, list(reversed(slots))):
            actual = probe.collect_table(labels, (0,), 0, True, True, False)
            ranked = rank_jump_table_targets(labels, profiles)
            assert [(t.label, t.count, t.misses, t.indices) for t in ranked] == list(actual)
            records.append(tuple((SYMBOLS.index(t.label), t.count, t.misses, t.indices) for t in ranked))
    return dict(comparisons=len(records), max_table_slots=size,
                ranked_cases_sha256=sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest())


def check_shared_cases(variant):
    cases = variant["workloads"]
    offsets = variant["source_case_offsets"]
    assert len(set(offsets)) == 7 and offsets[0] == offsets[7] and variant["source_default"] not in offsets
    mixed = cases["shared_first"]
    for name in ("all_shared_hits_on_zero", "all_shared_hits_on_seven"):
        assert mixed["source_edges"] == cases[name]["source_edges"]
        assert mixed["modes"] == cases[name]["modes"]
    for name, first, final in (("shared_first", 0, 3), ("shared_second", 1, 3),
                               ("shared_third", 2, 3), ("tie_between_single_and_shared", 1, 3)):
        for mode in cases[name]["modes"]:
            assert mode["prefix_lengths"] == [first, final] and mode["rejected_indices"] == [(0, 7)]
            assert mode["selected_cases"] == [] and mode["option_checks"] == ["target_option_off"]
    enabled, disabled = cases["after_three_singletons"]["modes"]
    assert enabled["selected_cases"] == disabled["selected_cases"] == [1, 2, 3]
    assert enabled["per_placement"]["table_reads"] == 8 and disabled["per_placement"]["table_reads"] == 100
    for mode in cases["shared_beyond_trial_limit"]["modes"]:
        assert mode["ranked_targets"][3] == dict(indices=(0, 7), count=10, misses=0)
        assert mode["prefix_lengths"] == [3] and mode["selected_cases"] == [1, 2, 3]
        assert mode["per_placement"]["indirect_jumps"] == 20 and not mode["rejected_indices"]
    before, after = (cases[name]["modes"] for name in ("shared_second_below_cutoff", "shared_second_at_cutoff"))
    for a, b in zip(before, after, strict=True):
        assert a["selected_cases"] == [1] and a["prefix_lengths"] == [1] and a["solver"] == "ExtTSP"
        assert b["selected_cases"] == [] and b["prefix_lengths"] == [1, 2] and b["solver"] == "precise"
        assert a["per_placement"]["indirect_jumps"] == 50 and b["per_placement"]["indirect_jumps"] == 100
        assert a["per_placement"]["table_reads"] == (50 if a["aggressive_index"] else 100)
        assert b["per_placement"]["table_reads"] == 100 and a["section_sha256"] != b["section_sha256"]
    for mode in cases["even_groups"]["modes"]:
        assert mode["prefix_lengths"] == [0] and not mode["option_checks"]


def check_default_case(variant):
    cases = variant["workloads"]
    offsets, default = variant["source_case_offsets"], variant["source_default"]
    assert len(set(offsets)) == len(offsets) and offsets[5] == default
    default_name = f"source+{default:#x}"
    cold, hot = (cases[name]["modes"] for name in ("cold_default", "hot_from_range_check"))
    for a, b in zip(cold, hot, strict=True):
        assert a["ranked_targets"] == b["ranked_targets"] and a["selected_cases"] == b["selected_cases"]
        assert a["block_order"][1] != default_name and b["block_order"][1] == default_name
    for name, visits, hits, selected in (("cold_default", 1, 1, [1, 2, 3]),
                                          ("hot_from_range_check", 201, 1, [1, 2, 3]),
                                          ("hot_from_table", 105, 85, [5]),
                                          ("below_site_minimum", 284, 84, [])):
        result = cases[name]
        assert result["source_default_visits"] == visits
        edges = {(a, b): n for a, b, n in result["source_edges"]}
        assert edges[variant["source_jump"], default] == hits
        assert edges.get((variant["source_guard"], default), 0) == visits - hits
        for mode in result["modes"]:
            assert mode["selected_cases"] == selected
            if mode["ranked_targets"]:
                slot, = (t for t in mode["ranked_targets"] if t["indices"] == (5,))
                assert slot["count"] == hits


def audit(dll):
    sources = (
        (SOURCE.replace("case 7: return ~value;", "case 7: return value + 11;"), (0, 1, 2, 3, 4, 5, 6, 0), SHARED),
        (SOURCE.replace("case 5: return value | 0x410;", "case 5: return 0;"), (0, 1, 2, 3, 4, None, 6, 7), DEFAULT),
    )
    result = compare_builds(dll, sources, record_profiles=True)
    for variant in result["variants"]:
        if variant["case_actions"][5] is None:
            check_default_case(variant)
        else:
            check_shared_cases(variant)
    result["candidate_order"] = check_rank_order(dll)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
