"""Connect Intel's selected module frequency and range records to function admission."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, RANGE, U64_MAX, profile_vectors
from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_package_btf0 import installed_files, read_module
from .audit_package_profile_queries import ProfileQueryProbe
from .audit_package_translation_handoff import DEFAULT_FREQUENCY, TranslationHandoffProbe


BASE = 0x180000000
FREQUENCIES = (0, DEFAULT_FREQUENCY, 4096, 0xFFFFFFFF)


class AdmissionProbe(TranslationHandoffProbe, ProfileQueryProbe):
    def check(self, filename, frequency, branches, ranges, candidates):
        _, incoming, interval = self.attach(branches, ranges, (BASE,), 0, BASE, 0x100000000)
        assert interval
        self.frame = self.connect((filename.swapcase(),), (frequency,), filename, DEFAULT_FREQUENCY, frequency)
        self.stack = self.machine.reg_read(UC_X86_REG_RSP)
        self.reset_discovery()
        result = []
        for start, end in candidates:
            actual = self.discover(BASE + start, BASE + end)
            assert actual == any(BASE + start <= address <= BASE + end for address in incoming)
            assert self.get(self.frame + 0x2BC, "I") == (frequency,)
            assert self.discovered_addresses() == set(incoming)
            result.append(actual)
        assert self.insertions == len(incoming)
        return len(interval), result


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    probe = AdmissionProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    samples = {}
    totals = dict(handoffs=0, discovery_checks=0, range_only_rejections=0, zero_branch_count_admissions=0)
    for name, file in sorted(files.items()):
        data = (members / file["member"]).read_bytes()
        assert data[4:8] == b"BTF0" and len(data) == file["size_bytes"]
        root, = struct.unpack_from("<I", data)
        modules = _target(data, _fields(data, root, (4, 4))[1])
        module, = (read_module(data, _target(data, slot)) for slot in _vector(data, modules))
        filename = module["file_name"]
        _, range_bytes = profile_vectors(data, root)
        ranges = bytes(range_bytes[:8 * RANGE.size])
        first = next((row for row in RANGE.iter_unpack(ranges) if 4 <= row[2] < 0xFFFFF000), None)
        assert first is not None
        anchor = first[2]
        candidates = ((anchor - 4, anchor), (anchor, anchor + 4), (anchor + 1, anchor + 7), (anchor - 2, anchor - 1))
        observations = []
        for frequency, (kind, branch_count, displacement) in product(FREQUENCIES, (
            ("ranges_only", None, 0), ("zero_count", 0, 0), ("one_count", 1, 0),
            ("unknown_count", U64_MAX, 0), ("outside_candidate", 1000000, 16),
        )):
            branch = b"" if branch_count is None else BRANCH.pack(0, 0, anchor - 4, anchor + displacement, branch_count, 0)
            intervals, results = probe.check(filename, frequency, branch, ranges, candidates)
            expected = [True, True, False, False] if kind not in ("ranges_only", "outside_candidate") else [False] * 4
            assert results == expected
            totals["handoffs"] += 1
            totals["discovery_checks"] += len(results)
            totals["range_only_rejections"] += len(results) if kind == "ranges_only" else 0
            totals["zero_branch_count_admissions"] += sum(results) if kind == "zero_count" else 0
            observations.append(dict(frequency=frequency, input=kind, attached_range_rows=intervals, accepted=results))
        samples[name] = dict(sha256=hashlib.sha256(data).hexdigest(), module=filename,
                             candidates=candidates, observations=observations)
    assert len(samples) == 32
    return dict(dll_sha256=digest, profiles=samples, comparison=totals,
                native_receipts=["package-profile-records.json", "package-translation-handoff.json", "package-profile-queries.json"],
                fixtures=["module base and candidate function bounds", "incoming branch controls and shipped range rows",
                          "module frequency options and allocation services"])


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
