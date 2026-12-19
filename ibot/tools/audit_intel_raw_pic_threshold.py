"""Compare Intel's inclusive precise-TSP cutoff on compiled Windows x86-64 switches."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit_intel_compiled_absolute_switch import SOURCE
from .audit_intel_layout_modes import DEFAULT_SMALL_THRESHOLD
from .audit_intel_raw_pic_layout import PRIOR, SwitchBuild, audit as compare_sections, distributions


def switch_source(count):
    lines = SOURCE.splitlines(keepends=True)
    return "".join(line for line in lines if not line.strip().startswith("case ") or int(line.split()[1][:-1]) < count)


def traffic(count, blocks):
    alternate = {10: 9, 11: 11}.get(blocks)
    if count == 8:
        for name, weights, quality in distributions():
            yield name, weights, quality, DEFAULT_SMALL_THRESHOLD
            if quality == 1.0 and alternate is not None:
                yield name, weights, quality, alternate
        return
    cases = [("balanced", [8] * (count + 1))]
    for i in range(count + 1):
        weights = [1] * (count + 1)
        weights[i] = 65
        cases.append((f"case_{i}" if i < count else "default", weights))
    for extra in (None, 0, count - 1):
        weights = [1] * (count + 1)
        weights[0] = weights[count - 1] = 32
        if extra is not None:
            weights[extra] += 1
        cases.append((f"tie_extra_{extra}", weights))
    for name, weights in cases:
        yield name, weights, 1.0, DEFAULT_SMALL_THRESHOLD
        if alternate is not None:
            yield name, weights, 1.0, alternate
    for name, weights in (cases[1], cases[count + 1]):
        yield name + "_partial", weights, 0.75, DEFAULT_SMALL_THRESHOLD


def audit(dll, directory):
    compilers = ((32, True), (32, False), (64, True))
    builds = [SwitchBuild(bits, scheduled, switch_source(count), count, tuple(traffic(count, count + 3)))
              for count in (5, 6, 7, 8) for bits, scheduled in compilers]
    shared = [(SOURCE.replace("case 7: return ~value;", "case 7: return value + 11;"), (0, 1, 2, 3, 4, 5, 6, 0)),
              (SOURCE.replace("case 5: return value | 0x410;", "case 5: return 0;"), (0, 1, 2, 3, 4, None, 6, 7))]
    builds.extend(SwitchBuild(bits, scheduled, source, 8, tuple(traffic(8, 10)), case_actions=actions)
                  for source, actions in shared for bits, scheduled in compilers)
    result = compare_sections(dll, directory, builds)
    earlier = json.loads(PRIOR.with_name("raw-pic-layout.json").read_bytes())
    historical = {v["source_pe_sha256"]: {p["workload"]: p for p in v["profiles"]} for v in earlier["variants"]}
    selections, paired, changed, reviewed, revised = Counter(), 0, 0, 0, 0
    for variant in result["variants"]:
        defaults = {}
        previous = historical.get(variant["source_pe_sha256"], {})
        for p in variant["profiles"]:
            if p["tsp_threshold"] == DEFAULT_SMALL_THRESHOLD:
                selections[p["solver"] or "profile declined"] += 1
                defaults[p["workload"]] = p
                if previous:
                    old = previous[p["workload"]]
                    assert old["visits"] == [list(x) for x in p["visits"]] and old["edges"] == [list(x) for x in p["edges"]]
                    differs = list(p["order"]) != old["order"]
                    assert differs == (p["section"] != old["section"]) == p["table_order_changes_layout"]
                    reviewed += 1
                    revised += differs
            else:
                other = defaults[p["workload"]]
                assert p["visits"] == other["visits"] and p["edges"] == other["edges"] and p["solver"] != other["solver"]
                assert (p["order"] != other["order"]) == (p["section"] != other["section"])
                paired += 1
                changed += p["order"] != other["order"]
    assert changed and reviewed == 69 and set(selections) == {"Precise TSP", "ExtTSP", "profile declined"}
    result.update(default_selections=dict(selections), paired_thresholds=paired, changed_sections=changed,
                  previous_sections_checked=reviewed, previous_sections_changed=revised)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + "\n")
