"""Compare portable pass dispatch with Intel when settings change between calls."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.pass_dispatch import DEFAULT_SETTINGS, dispatch_passes
from .audit_intel_icp_builders import RELATIVIZER
from .audit_intel_pass_dispatch import observe as observe_dispatch
from .audit_intel_pass_gates import OPTIONS
from .audit_intel_pass_sequence import FAILURE_MESSAGES, FIXUP, ICP, MAP_ADDER, RANGES, SequenceProbe, observe


EARLY_CFG, LATE_CFG = 0x176611, 0x176E83


class MutableSequenceProbe(SequenceProbe):
    def run_pass(self, machine, address, size, data):
        super().run_pass(machine, address, size, data)
        action, site = self.timeline[-1]
        assert action == "run"
        self.seen.append((site, self.get(RELATIVIZER, "B")[0]))
        for name, value in self.changes.get(site, ()):
            option, = self.get(OPTIONS + self.slots[name], "Q")
            self.put(option + 0x30, "I", value & 0xFFFFFFFF)
            self.writes.append((site, name, value & 0xFFFFFFFF))


def configurations(names, sites):
    enabled, disabled = dict.fromkeys(names, 1), dict.fromkeys(names, 0)
    yield "constructor defaults", {}, {}, ()
    yield "all settings enabled", enabled, {}, ()
    yield "all settings disabled", disabled, {}, ()
    yield "enable late normalization at branch fixup", disabled, {FIXUP: (("DoNormalizeCFG", 1),)}, ()
    yield "disable late normalization at early normalization", {}, {EARLY_CFG: (("DoNormalizeCFG", 0),)}, ()
    yield "disable data ordering in a failing MAPAdder", enabled, {MAP_ADDER: (("DoReorderData", 0),)}, (MAP_ADDER,)
    for before, after in ((0, 0x102), (2, 0x100)):
        yield f"change StaticBT from {before} to {after} inside ICP", {"StaticBT": before}, {ICP: (("StaticBT", after),)}, ()
    for value, name in product((1, 0x100, 0x80000000, 0x100000000, 0xFFFFFFFF), names):
        yield "isolated setting", {**disabled, name: value}, {}, tuple(FAILURE_MESSAGES)
    for site, name, initial in product(sites, names, (0, 1)):
        yield "single setting write during a pass", {**enabled, name: initial}, {site: ((name, 1 - initial),)}, tuple(sites)


def compare(probe, sites, defaults):
    probe.slots = {row["name"].removeprefix("Settings::"): slot for slot, row in defaults.items()}
    assert DEFAULT_SETTINGS == {name: defaults[slot]["value"] for name, slot in probe.slots.items()}
    all_calls = dispatch_passes(lambda *_: None, dict.fromkeys(DEFAULT_SETTINGS, 1)).calls
    assert [(s.call_rva, s.name) for s in all_calls] == [(rva, row["name"]) for rva, row in sites.items()]
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for label, initial, changes, failures in configurations(probe.slots, sites):
        native_values = {slot: initial.get(name, DEFAULT_SETTINGS[name]) & 0xFFFFFFFF for name, slot in probe.slots.items()}
        probe.changes, probe.seen, probe.writes = changes, [], []
        timeline, pending, relative = probe.dispatch(native_values, failures, 0, False)
        model_values, seen, writes = dict(initial), [], []

        def run(site, relativizer):
            seen.append((site.call_rva, relativizer))
            for name, value in changes.get(site.call_rva, ()):
                model_values[name] = value
                writes.append((site.call_rva, name, value & 0xFFFFFFFF))
            return site if site.call_rva in failures else None

        result = dispatch_passes(run, model_values, initial_relativizer=0x99)
        assert seen == probe.seen and writes == probe.writes and result.relativizer == relative
        calls = [v for kind, v in timeline if kind == "run"]
        errors = [v for kind, v in timeline if kind == "consume_error"]
        messages = [v for kind, v in timeline if kind == "failure_message"]
        assert [s.call_rva for s in result.calls] == calls and [s.call_rva for s in result.errors] == errors
        assert list(result.messages) == messages and pending == set(failures) - set(calls)
        for name, slot in probe.slots.items():
            pointer, = probe.get(OPTIONS + slot, "Q")
            assert probe.get(pointer + 0x30, "I")[0] == model_values.get(name, DEFAULT_SETTINGS[name]) & 0xFFFFFFFF
        totals.update(configurations=1, calls=len(calls), observed_writes=len(writes), consumed_errors=len(errors),
                      failure_messages=len(messages))
        row = dict(label=label, calls=seen, writes=writes, errors=errors, messages=messages, final_relativizer=relative)
        digest.update(json.dumps(row, separators=(",", ":")).encode() + b"\n")
        if label not in ("isolated setting", "single setting write during a pass"):
            witnesses[label] = dict(passes=[s.name for s in result.calls], **row)
    return dict(totals=totals, timeline_sha256=digest.hexdigest(), witnesses=witnesses)


def audit(dll):
    dispatch = observe_dispatch(dll)
    image = pefile.PE(str(dll), fast_load=True)
    _, sites, defaults = observe(dll, image, dispatch)
    probe = MutableSequenceProbe(image, sites, RANGES.values())
    return dict(sha256=dispatch["sha256"], fixtures=["original dispatcher and pass constructors",
                "pass bodies return a supplied result and optionally write a setting at their own invocation",
                "original error consumption, failure messages, cleanup and relativizer callback"],
                **compare(probe, sites, defaults))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
