"""Pass native BTF0 branch trees through Intel's transfer annotations and call target collector."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ..reference.profile_records import BRANCH, U64_MAX, profile_vectors
from ..reference.promotion import call_promotion_candidates, hardware_call_profile
from .audit_intel_application_presets import HEAP as NATIVE_PROFILE_HEAP
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS, TRANSFERS, ProfileMatchProbe
from .audit_intel_icp_profile_attachment import CONTROLLER, FIRST, FIRST_SYMBOL, SECOND, SECOND_SYMBOL, UNKNOWN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_package_btf0 import installed_files
from .audit_package_profile_records import RecordAttachmentProbe


RANGES = {
    "call_hardware_profile_worker_after_edge_attachment": (0x1751E1, 0x1751EE),
    "call_hardware_worker_before_alternate_dispatch": (0x18DAF8, 0x18DB12),
    "read_outgoing_profile_tree_for_indirect_transfer": (0x170872, 0x170902),
    "read_outgoing_profile_for_other_transfers": (0x170983, 0x1709BA),
}


class NativeTransferProbe(ProfileMatchProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(NATIVE_PROFILE_HEAP, 0x20000, UC_PROT_READ | UC_PROT_WRITE)

    def load_profile(self, writer):
        # Preserve the original tree's pointers and ordered parallel vectors.
        memory = writer.machine.mem_read(NATIVE_PROFILE_HEAP, writer.heap - NATIVE_PROFILE_HEAP)
        self.machine.mem_write(NATIVE_PROFILE_HEAP, bytes(memory))
        self.put(CONTROLLER + 0x98, "Q", writer.output + 0x10)

    def compare(self, outgoing, offset, cases):
        pc = FUNCTION_ADDRESS + ((offset or 0) & 0xFFFFFFFF)
        edges = outgoing.get(pc, {})
        rows = hardware_call_profile(edges, {FIRST: FIRST_SYMBOL, SECOND: SECOND_SYMBOL})
        total = sum(count for count, _ in edges.values()) & U64_MAX
        witnesses = []
        for transfer in TRANSFERS:
            self.reset_attachment()
            route = transfer[3]
            actual = self.match(transfer, offset)
            expected = {}
            if edges and route != "ignored":
                expected = {"indirect": {CALL_PROFILE_TAG: rows}, "direct": {0x74: total},
                            "conditional": {0x75: total, 0x76: 0}}[route]
            assert actual == expected, (transfer, offset, actual, expected)
            cases["instructions"] += 1
            cases["profile_rows"] += len(actual.get(CALL_PROFILE_TAG, ()))
            if actual:
                cases[route] += 1
            if route == "indirect" and transfer[0] == 0x455 and rows:
                for enabled in (False, True):
                    targets = self.collect_attached(enabled)
                    assert targets == call_promotion_candidates(rows, original_calls=enabled)
                    cases["candidate_handoffs"] += 1
                    witnesses.append(dict(original_calls=enabled, candidates=[
                        (target.symbol, target.address, target.count, target.misses) for target in targets
                    ]))
        return dict(offset=offset, outgoing_edges=len(edges), count=total, target_selection=witnesses)


def constructed(writer, probe, cases):
    bases = (FUNCTION_ADDRESS, 0x280000000)
    rows = [
        (0, 0, 0, FIRST - bases[0], 0, 7),
        (0, 0, 0x10, FIRST - bases[0], 17, U64_MAX), (0, 0, 0x10, FIRST - bases[0], 11, 2),
        (0, 0, 0x10, SECOND - bases[0], U64_MAX, 11), (0, 0, 0x10, UNKNOWN - bases[0], 3, 8),
        (0, 1, 0x10, 0x1234, 43, 9), (0, 1, 0x10, 0x1254, 3, 9), (0, 1, 0x10, 0x1264, 5, 9),
        (0, 1, 0x11, 0x1234, 47, 7), (1, 0, 0x20, 0x10, 83, 3),
    ]
    branches = b"".join(BRANCH.pack(*row) for row in rows)
    outgoing, _, _ = writer.attach(branches, b"", bases, 0, bases[0], 0x10000)
    probe.load_profile(writer)
    return [probe.compare(outgoing, offset, cases) for offset in (None, 0, 0x0F, 0x10, 0x11, 0x12, 0x100000010)]


def audit(dll, tables, members):
    data = dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x1751E9, hex(0x1705E0)), (0x18DAFF, hex(0x1705E0)), (0x170880, "rax, qword ptr [rax + 0x10]"),
        (0x1708D2, "qword ptr [rcx + 0x20], rdi"), (0x1709AB, "rax, qword ptr [rax + 0x10]"),
    ):
        assert code[site].op_str == operands, hex(site)
    writer, probe = RecordAttachmentProbe(image), NativeTransferProbe(image)
    files, _ = installed_files(tables)
    files.pop("trace-agent.exe")
    cases = dict(instructions=0, indirect=0, direct=0, conditional=0, profile_rows=0, candidate_handoffs=0)
    synthetic, witnesses = constructed(writer, probe, cases), {}
    for name, file in sorted(files.items()):
        data = (members / file["member"]).read_bytes()
        assert data[4:8] == b"BTF0" and len(data) == file["size_bytes"]
        root, = struct.unpack_from("<I", data)
        branch, _ = profile_vectors(data, root)
        outgoing, _, _ = writer.attach(branch[:64 * BRANCH.size], b"", (FUNCTION_ADDRESS,), 0, FUNCTION_ADDRESS, 0x100000000)
        probe.load_profile(writer)
        offsets = sorted(address - FUNCTION_ADDRESS for address in outgoing if 0 <= address - FUNCTION_ADDRESS <= 0xFFFFFFFF)
        assert offsets
        examples = [probe.compare(outgoing, offset, cases) for offset in (*offsets[:5], next(i for i in range(16) if i not in offsets))]
        witnesses[name] = dict(sha256=hashlib.sha256(data).hexdigest(), examples=examples)
    assert len(witnesses) == 32
    return dict(dll_sha256=digest, ranges=ranges, profiles=witnesses, constructed=synthetic, comparison=cases,
                fixtures=["decoded transfers and original offsets", "binary symbol and function maps", "annotation arena services"])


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
