"""Replay the original AGLF cache and execute its recovered synthetic code."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_inline_profile_layout import InlineProfileLayoutProbe
from .audit_intel_module_file_fingerprint import FingerprintProbe
from .audit_intel_module_identity import ModuleIdentityProbe
from .audit_intel_optimized_static_execution import (
    BASES, CALLEE_OFFSET, execute, optimized_program, original_program, source_image,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_thunk_function_records import BASE, RECORD_SIZE, FunctionRecordProbe
from .audit_intel_thunk_layout_offsets import ThunkLayoutProbe
from .audit_intel_thunk_target_discovery import TEXT_START
from .audit_intel_translation_image_loader import ImageVectors
from .audit_intel_x86_emission import EmissionProbe


NAME = b"Synthetic.exe"
CACHE_LABEL = b"profile-guided test"


class OptimizedCacheProbe(ModuleIdentityProbe):
    def verify_fixups(self, writer, code, original, translated):
        checked = super().verify_fixups(writer, code, original, translated)
        self.recovered_code = bytes(self.machine.mem_read(code, len(self.vectors.code)))
        return checked


def bind_function(producer, binder, baseline, prefix, original_size, optimized_size):
    caller, target = TEXT_START + prefix, TEXT_START + CALLEE_OFFSET
    producer.instructions = ((caller, baseline[prefix:prefix + 5], 6, target),)
    flags, marked = producer.mark(((TEXT_START, 0),), (target,))
    assert flags == {TEXT_START: 0} and marked == 0
    producer.prepare_output(0)
    engine, = producer.get(producer.frame + 0x3E0, "Q")
    producer.put(engine + 0x90, "Q", BASE)
    assert producer.eligible(TEXT_START, original_size, 1, 0, 0, 0)
    start, end = producer.get(producer.writer + 0x60, "2Q")
    assert end - start == RECORD_SIZE
    index = producer.read_record_index()
    assert index == {TEXT_START: 0}
    source = bytes(producer.machine.mem_read(start, RECORD_SIZE))
    bound, extents, writes = binder.bind_extents(source, index, ((TEXT_START, ((0, optimized_size), (0, 0), (0, 0))),),
                                                LAYOUT_BASE, LAYOUT_BASE)
    assert writes == 1 and extents == [[[0, optimized_size], [0, 0], [0, 0]]]
    return bytes(bound), ((TEXT_START, 1),), index


def select_identity(probe, fingerprint, source):
    digest = bytes.fromhex(fingerprint.fingerprint(bytes(source))["sha512"])
    identity = probe.select(source, (2, digest), NAME, digest=digest)
    assert identity["service_calls"] == ("map", "unmap", "close", "close", "module_handle", "module_path", "digest")
    assert not identity["second_calls"]
    return identity["identity_kind"], bytes.fromhex(identity["identity"])


def compare(image):
    optimizer, encoder, fixups, padding = InlineProfileLayoutProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    probe, fingerprint = OptimizedCacheProbe(image), FingerprintProbe(image)
    producer, binder = FunctionRecordProbe(image), ThunkLayoutProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for profile, prefix in product(((30, 4), (4, 30)), (1, 9, 16)):
        expected, body, layout, order, _ = optimized_program(optimizer, encoder, fixups, padding, decoder, profile, 9000, prefix)
        assert order != tuple(range(4))
        baseline, original_size = original_program(prefix)
        native, functions, index = bind_function(producer, binder, baseline, prefix, original_size, len(body))
        probe.vectors = ImageVectors(bytes(body), index, ((), (), ()), (layout, (), ()), ())
        source, _, _, _ = source_image(baseline, 1, 0x1000, 0x200)
        changed = bytearray(source)
        changed[-1] ^= 1
        stored = select_identity(probe, fingerprint, source)
        mismatched = select_identity(probe, fingerprint, changed)
        assert mismatched != stored
        accepted_hash = None
        for identity in (stored, mismatched):
            probe.recovered_code = None
            checked = probe.reuse(native, functions, *stored, CACHE_LABEL, *identity, CACHE_LABEL, 3, False, False)
            cache_hash = hashlib.sha256(probe.cache_data).hexdigest()
            totals["cache_reads"] += 1
            if identity != stored:
                assert not checked["reused"] and not checked["payload_reads"] and probe.recovered_code is None
                assert cache_hash == accepted_hash
                totals["identity_rejections"] += 1
                continue
            accepted_hash = cache_hash
            assert checked["reused"] and checked["accepted"] and probe.recovered_code == expected
            for zero, base, (acc, arg) in product((False, True), BASES, ((0x123456789ABCDEF, 19), (11, 1 << 63))):
                assert execute(probe.recovered_code, base + 0x50000, zero_flag=zero, accumulator=acc,
                               argument=arg) == execute(baseline, base + TEXT_START, zero_flag=zero, accumulator=acc, argument=arg)
                totals["paired_executions"] += 1
            totals.update(reused_images=1, relocated_fields=len(layout), recovered_code_bytes=len(expected))
            digest.update(bytes.fromhex(cache_hash))
            if prefix == 9:
                witnesses.append(dict(callee_edge_counts=profile, order=order, function_rva=TEXT_START,
                                      relocated_fields=layout, cache_sha256=cache_hash, code_sha256=checked["relocated_sha256"]))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    components = ["optimized-static-execution.json", "thunk-layout-offsets.json", "module-identity.json", "translation-cache-reuse.json"]
    result = dict(sha256=digest, components=components,
                  fixtures=["synthetic PE source, native optimized bytes and relocation rows",
                            "simulated file reads, module queries, and Cabinet services"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
