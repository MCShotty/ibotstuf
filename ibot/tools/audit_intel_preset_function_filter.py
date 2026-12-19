"""Follow shipped application settings and module names through Intel's consecutive function filters."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_function_boundary_reconciliation import BoundaryProbe, RECONCILED, observe as observe_boundaries
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profile_module_names import ModuleNameProbe, PCI_CASES, make_replay
from .audit_intel_speculative_filter_catalog import INVOKE, MODULES, RETURNED, STACK, SignatureCatalogProbe
from .audit_intel_speculative_filter_catalog import observe as observe_catalog
from .audit_intel_unsafe_function_filter import RANGES as REMOVAL_RANGES, observe as observe_removal
from .audit_intel_x86_shortening import map_ranges
from .audit_package_ranges_to_edges import BASE


DISCREPANCY = 0x140


class PresetFilterSettings(ModuleNameProbe):
    def seed_options(self, initial, reversed_index):
        options, pointers = super().seed_options(initial, reversed_index)
        slot = 0x80 + 8 * self.indices["Settings::DoFilterUnSafe"]
        assert slot == 0x238 and 0x80 + 8 * self.indices["Settings::DoSpecFilter"] == 0x240
        value, = self.get(options + slot, "Q")
        # The constructor immediate is checked by observe_boundaries before replay.
        self.unsafe_value = value + 0x30
        self.put(self.unsafe_value, "I", 1)
        return options, pointers


@dataclass(frozen=True)
class SourceFunction:
    start: int
    payload: bytes
    decoded_size: int
    catalog: str | None = None


class ConsecutiveFilterProbe(SignatureCatalogProbe, BoundaryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, REMOVAL_RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.stages = None
        for address in (RECONCILED, INVOKE):
            self.machine.hook_add(UC_HOOK_CODE, self.snapshot, begin=address, end=address)

    def snapshot(self, machine, address, size, data):
        if self.stages is not None:
            self.stages[address] = {
                start: (self.get(function + 8, "Q")[0], self.get(function + 0x9F, "B")[0])
                for start, (_, function) in self.read_index().items()
            }

    def fixtures(self):
        sources = [SourceFunction(DISCREPANCY, b"\x90" * 15 + b"\xc3", 14),
                   SourceFunction(0x180, b"\x90" * 7 + b"\xc3", 8)]
        start = 0x400
        for module in (MODULES[0], MODULES[2]):
            for _, length, segments in self.invoke(module, True):
                payload = b"".join(segments).ljust(length, b"\x90")
                assert len(payload) == length and start + length <= 0x4000
                sources.append(SourceFunction(start, payload, length, module))
                start = (start + length + 63) & -64
        assert len(sources) == 9
        return sources

    def filter(self, module, unsafe, speculative, sources):
        functions, extents = [], []
        for item in sources:
            end = item.start + item.decoded_size
            functions.append((item.start, end, ((item.start, end, item.start),), ((),)))
            extents.append((item.start, item.start + len(item.payload)))
        options = self.prepare(module, speculative, functions)
        for item in sources:
            self.machine.mem_write(BASE + item.start, item.payload)
        self.make_exception_extents(extents)
        flag, debug, head = (self.reserve(length) for length in (0x38, 0x38, 0x28))
        self.put(options + 0x238, "Q", flag)
        self.put(flag + 0x30, "I", unsafe)
        self.put(options + 0x1C8, "Q", debug)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(self.frame + 0x258, "Q", head)
        self.put(OPTIONS_GLOBAL, "Q", options)
        initial, allocations = self.read_index(), set(self.allocations)
        assert {s: self.get(f + 8, "Q")[0] for s, (_, f) in initial.items()} == {s.start: s.decoded_size for s in sources}
        self.rules, self.worker_calls, self.stages = [], 0, {}
        self.machine.reg_write(x86.UC_X86_REG_RSP, STACK + 0x7800)
        self.machine.reg_write(x86.UC_X86_REG_RBP, self.frame)
        self.machine.emu_start(FILTERED, RETURNED, count=1_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURNED and self.worker_calls == speculative
        assert tuple(self.stages) == (RECONCILED, INVOKE)
        repaired = {s.start: (len(s.payload), int(s.start == DISCREPANCY and speculative)) for s in sources}
        assert self.stages[RECONCILED] == repaired
        assert self.stages[INVOKE] == {s: pair for s, pair in repaired.items() if not (unsafe and pair[1])}
        boundary_removed = sorted(initial.keys() - self.stages[INVOKE].keys())
        catalog = MODULES[0] if module == MODULES[1] else module
        expected = {s.start for s in sources if s.catalog == catalog and speculative}
        final = self.read_index()
        assert final == {s: initial[s] for s in self.stages[INVOKE] if s not in expected}
        signature_removed = sorted(self.stages[INVOKE].keys() - final.keys())
        released = set()
        for start in boundary_removed + signature_removed:
            released.add(initial[start][0])
            released.update(self.owned[start])
        assert set(self.allocations) == allocations - released and len(self.rules) == len(expected)
        self.stages = None
        return dict(module=module, speculative_worker_calls=self.worker_calls, boundary_removed=boundary_removed,
                    signature_removed=signature_removed, surviving_functions=len(final))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.sha256(args.dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(args.dll), fast_load=True)
    ranges = {**observe_boundaries(args.dll, image), **observe_removal(args.dll, image), **observe_catalog(args.dll, image)}
    settings, applications, sequence, calls, _, _ = make_replay(args.dll, image, PresetFilterSettings)
    probe = ConsecutiveFilterProbe(image)
    sources = probe.fixtures()
    totals, cases = Counter(), []
    for row in [*applications, None]:
        key = row["name"] if row else "RenderLab"
        settings.evaluate(f"C:\\Programs\\{key}.exe", key, row, sequence, calls)
        unsafe, = settings.get(settings.unsafe_value, "I")
        speculative, = settings.get(settings.values["DoSpecFilter"], "I")
        assert unsafe == 1 and speculative == int(key in ("FarCry6", "NarakaBladepoint"))
        inventories = {}
        for inventory in ("empty key", "NVIDIA present"):
            names = settings.names(key, PCI_CASES[inventory])["names"]
            outcomes = [probe.filter(module, unsafe, speculative, sources) for module in names]
            inventories[inventory] = outcomes
            totals["application_inventories"] += 1
            for outcome in outcomes:
                totals["module_runs"] += 1
                totals["source_functions"] += len(sources)
                totals["boundary_removals"] += len(outcome["boundary_removed"])
                totals["signature_removals"] += len(outcome["signature_removed"])
                totals["signature_worker_calls"] += outcome["speculative_worker_calls"]
                totals["surviving_functions"] += outcome["surviving_functions"]
        cases.append(dict(application=key, unsafe=unsafe, speculative=speculative, inventories=inventories))
    controls = []
    for module in MODULES:
        control = probe.filter(module, 1, 1, sources)
        assert control["boundary_removed"] == [DISCREPANCY]
        assert len(control["signature_removed"]) == (1 if module == MODULES[2] else 6)
        controls.append(control)
    result = dict(sha256=digest, ranges=ranges, shipped_presets=len(applications), totals=dict(totals),
                  fixtures=["native published flags and candidate names transferred into the filter replay",
                            "one shared decoded-function index per module from extent reconciliation through signature removal",
                            "one short descriptor, one exact-length control and seven exact compiled signature inputs",
                            "synthetic exception extents and private source bytes, with debug reporting disabled"],
                  functions=[dict(start=s.start, decoded_size=s.decoded_size, exception_size=len(s.payload), catalog=s.catalog,
                                  payload_sha256=hashlib.sha256(s.payload).hexdigest()) for s in sources],
                  positive_catalog_controls=controls, cases=cases)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
