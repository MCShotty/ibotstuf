"""Replay Intel's function selection after the decoded graph Count updates."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP

from ..reference.profile_records import BRANCH, RANGE, U64_MAX
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_range_counts import RangeCountProbe
from .audit_package_ranges_to_edges import BASE, profile_rows


FILTER, TO_REMOVE = 0x18312C, 0x18340C
FIND_IN_LIST, MARK_REASON = 0x3B8340, 0x16D1B0
VECTOR_FEATURES = 0x215BE84
RANGES = {
    "compare_block_counts_and_queue_excluded_functions": (FILTER, TO_REMOVE),
    "search_function_address_list": (FIND_IN_LIST, 0x3B8439),
    "skip_reason_recording_with_empty_address_index": (MARK_REASON, 0x16D1EF),
}
SETTINGS = {
    "select_function_address_list_setting": (0x182CF9, 0x182D0B),
    "default_function_address_list": (0x6444A, 0x64523),
    "default_function_discovery_debug": (0x65949, 0x659A9),
    "default_executable_frequency": (0x659A9, 0x659E5),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {**RANGES, **SETTINGS})
    for site, operands in (
        (0x182D00, "rdx, qword ptr [rax + 0xf0]"),
        (0x1831A4, "rdx, qword ptr [rdx + 0x1d0]"),
        (0x1831AB, "rdx, dword ptr [rdx + 0x30]"),
        (0x1831EE, "ebx, r15d"),
        (0x18329E, "ebx, r15d"),
        (0x1832C3, hex(FIND_IN_LIST)),
        (0x1832EC, "rax, qword ptr [rax + 0x1c8]"),
        (0x18330C, "r9d, 0xb"),
        (0x183312, hex(MARK_REASON)),
        (0x659B0, "dword ptr [rbp + 0x134c], 0x14"),
    ):
        assert code[site].op_str == operands, hex(site)
    assert code[0x1831AB].mnemonic == "movsxd"
    assert code[0x1831EE].mnemonic == code[0x18329E].mnemonic == "cmova"
    assert rip_target(code[0x18319D], 1) == OPTIONS_GLOBAL
    for site, setting in ((0x644A8, b"FuncsToBeOptimized"), (0x65968, b"DebugFunctionDiscovery"),
                          (0x659C8, b"TargetExeFuncFreq")):
        assert image.get_string_at_rva(rip_target(code[site], 1)) == b"Settings::" + setting
    return ranges


class FrequencyProbe(RangeCountProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_EXEC | UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(VECTOR_FEATURES & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_reason, begin=MARK_REASON, end=MARK_REASON)

    def connect_module(self, module):
        return self.connect((module,), (self.frequency,), module, self.threshold, self.frequency)

    def record_reason(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.frame + 0x40
        assert vm.reg_read(UC_X86_REG_R9) == 11
        self.reasons.append((vm.reg_read(UC_X86_REG_RDX) - BASE, vm.reg_read(UC_X86_REG_R8) - BASE))

    def select(self, module, branches, ranges, functions, expects, threshold, selected, addresses=(), debug=False):
        self.threshold, self.frequency = threshold, selected
        self.observations = []
        self.check(module, branches, ranges, functions, expects)
        frame = self.frame
        options, = self.get(OPTIONS_GLOBAL, "Q")
        settings, head = self.reserve(0x40), self.reserve(0x28)
        self.put(options + 0x1C8, "Q", settings)
        self.put(settings + 0x30, "I", debug)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(frame + 0x258, "Q", head)
        self.put(frame + 0xC00, "3Q", 0, 0, 0)
        self.put(frame + 0xD40, "3Q", 0, 0, 0)
        self.put_pointer_vector(frame + 0xD40, [BASE + address for address in addresses])
        self.put(VECTOR_FEATURES, "I", 4 if len(addresses) > 2 else 0)
        assert self.get(frame + 0x2BC, "I") == (selected,)
        self.reasons = []
        self.machine.emu_start(FILTER, TO_REMOVE, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == TO_REMOVE
        assert self.get(frame + 0x2BC, "I") == (selected,)
        first, last, _ = self.get(frame + 0xC00, "3Q")
        excluded = tuple(value - BASE for value in self.get(first, f"{(last - first) // 8}Q")) if first != last else ()
        unsigned_threshold = threshold if threshold < 0x80000000 else threshold | 0xFFFFFFFF00000000
        want = []
        for spec, result in zip(functions, self.observations[-1], strict=True):
            start, end, _, _ = spec
            hot = max(result["block_counts"], default=0) > unsigned_threshold
            if not hot or (addresses and start not in addresses):
                want.append((start, end))
        assert self.reasons == (want if debug else [])
        assert excluded == tuple(start for start, _ in want)
        return excluded


def constructed(probe):
    functions, branches = [], []
    for start, count in ((0x80, 19), (0xC0, 20), (0x100, 21), (0x140, 0x80000000),
                         (0x180, 0xFFFFFFFF80000000), (0x1C0, 0xFFFFFFFF80000001), (0x200, U64_MAX)):
        layout = ((start, start + 8, start + 6), (start + 8, start + 16, start + 13))
        functions.append((start, start + 16, layout, ((1,), ())))
        branches.append(BRANCH.pack(0, 0, start + 6, start + 8, count, 1))
    layout = tuple((start, start + 8, start + 6) for start in range(0x280, 0x2C8, 8))
    functions.append((0x280, 0x2C8, layout, ((),) * 8 + ((8,),)))
    branches.append(BRANCH.pack(0, 0, 0x2C6, 0x2C0, 32, 1))
    functions.append((0x300, 0x310, (), ()))
    branches = b"".join(branches)
    observation = []
    values = (0, 19, 20, 21, 31, 32, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    selected = (0, 20, 4096, 0xFFFFFFFF)
    lists = ((), (0x100,), (0x101,), (0x300, 0x280, 0x81, 0x200, 0xC0, 0x61))
    for threshold, addresses in product(values, lists):
        outcomes = [probe.select("control.exe", branches, b"", functions, [], threshold, frequency, addresses, debug)
                    for frequency, debug in product(selected, (False, True))]
        assert all(result == outcomes[0] for result in outcomes)
        observation.append(dict(exe_frequency=threshold, addresses=addresses, excluded=outcomes[0]))
    assert next(row["excluded"] for row in observation if row["exe_frequency"] == 20 and not row["addresses"]) == (
        0x80, 0xC0, 0x300,
    )
    return dict(selected_values=selected, runs=len(observation) * len(selected) * 2, functions=len(functions),
                cases=observation)


def shipped(probe, module, row):
    _, _, start, end, count = row
    assert 32 < count < 0x7FFFFFFF
    blocks = ((start - 2, start + 2, start + 1), (start + 2, end - 1, end - 3), (end - 1, end + 2, end + 1))
    edges = [(start + 1, start + 2, count), (end - 3, end - 1, count)]
    branches = BRANCH.pack(0, 0, start + 1, start + 2, 0, 7)
    layout = ((start - 2, end + 2, blocks, ((1,), (2,), ())),)
    incomplete = ((start - 2, end + 2, blocks, ((1,), (), ())),)
    records = RANGE.pack(*row)
    below = probe.select(module, branches, records, layout, edges, count - 1, 0xFFFFFFFF)
    equal = probe.select(module, branches, records, layout, edges, count, 0)
    gap = probe.select(module, branches, records, incomplete, [], count - 1, 0xFFFFFFFF)
    assert below == () and equal == gap == (start - 2,)
    return dict(range=row, start=start - 2, below_count_excluded=bool(below), at_count_excluded=bool(equal),
                incomplete_path_excluded=bool(gap))


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = FrequencyProbe(image)
    controls = constructed(probe)
    profiles = {name: dict(sha256=sha256, module=module, **shipped(probe, module, row))
                for name, sha256, module, row in profile_rows(tables, members)}
    assert len(profiles) == 32
    return dict(dll_sha256=digest, ranges=ranges, constructed=controls, profiles=profiles,
                comparison=dict(runs=controls["runs"] + 3 * len(profiles),
                                decisions=controls["runs"] * controls["functions"] + 3 * len(profiles)),
                fixtures=["constructed decoded functions and successor vectors", "parsed function start address list",
                          "empty optional debug address index and runtime allocation services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("tables", type=Path)
    cli.add_argument("--members", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")


if __name__ == "__main__":
    main()
