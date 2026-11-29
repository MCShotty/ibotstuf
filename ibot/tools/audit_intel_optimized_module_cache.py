"""Reload the native writer's optimized module and execute its recovered entries."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from ibot.reference.function_order import ProfiledFunction
from .audit_intel_function_emission_order import ORIGINAL_BASE, WRITER
from .audit_intel_module_file_fingerprint import FingerprintProbe
from .audit_intel_module_layout import ModuleLayoutProbe
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_optimized_cache_execution import CACHE_LABEL, OptimizedCacheProbe, select_identity
from .audit_intel_optimized_module_execution import optimize_and_write
from .audit_intel_optimized_static_execution import BASES, execute, source_image
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_translation_image_loader import ImageVectors
from .audit_intel_x86_emission import EmissionProbe


class OptimizedModuleCache(OptimizedCacheProbe):
    def load(self, functions, records, capacity):
        writer, code = super().load(functions, records, capacity)
        start, = self.get(writer + 0x60, "Q")
        self.recovered_extents = {rva: self.get(start + i * RECORD_SIZE + 0x38, "2I")
                                  for rva, i in self.vectors.index.items()}
        return writer, code


def cache_input(writer, optimized):
    head, count = writer.get(WRITER + 0x50, "2Q")
    index = writer.read_tree(head)
    begin, end = writer.get(WRITER + 0x60, "2Q")
    order = tuple(address - ORIGINAL_BASE for address in optimized.function_order)
    assert len(order) == count == len(index) and end - begin == count * RECORD_SIZE
    records = bytes(writer.machine.mem_read(begin, end - begin))
    functions = []
    for i, rva in enumerate(order):
        record = begin + i * RECORD_SIZE
        assert index[rva] == i and writer.get(record, "QI") == (VTABLE, rva)
        thunk, = writer.get(record + 0x30, "B")
        assert writer.get(record + 0x38, "2I") == optimized.image.metadata[rva + ORIGINAL_BASE, 0]
        functions.append((rva, thunk))
    return records, tuple(functions), index


def compare(image):
    optimizer, encoder = ModuleLayoutProbe(image), EmissionProbe(image)
    writer = ModuleRelocationWriter(image, optimizer.opcodes["CALL64pcrel32"])
    loader, fingerprint = OptimizedModuleCache(image), FingerprintProbe(image)
    addresses = tuple(ORIGINAL_BASE + 0x1000 + offset for offset in SOURCE_OFFSETS)
    optimizer.addresses = addresses
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for profile, prefix, count, weight in product(((30, 4), (4, 30)), (9, 16), (100, 1500), (0, 300)):
        rows = tuple(ProfiledFunction(addr, None, hits, 1.0) for addr, hits in zip(addresses, (count, 300, 1), strict=True))
        optimized = optimize_and_write(optimizer, writer, encoder, rows, profile, 9000, prefix, weight, 7)
        records, functions, index = cache_input(writer, optimized)
        translated = optimized.image
        loader.vectors = ImageVectors(translated.code, index, ((), (), ()), (translated.fixups, (), ()), ())
        original, _ = original_module(prefix, 7)
        source, _, _, _ = source_image(original, 1, 0x1000, 0x200, entry_offset=SOURCE_OFFSETS[1])
        changed = bytearray(source)
        changed[-1] ^= 1
        identity = select_identity(loader, fingerprint, source)
        changed_identity = select_identity(loader, fingerprint, changed)
        assert identity != changed_identity

        cache_hash = None
        for lookup_identity, name in ((identity, CACHE_LABEL), (changed_identity, CACHE_LABEL), (identity, CACHE_LABEL + b"+")):
            loader.recovered_code = loader.recovered_extents = None
            result = loader.reuse(records, functions, *identity, CACHE_LABEL, *lookup_identity, name, 3, False, False)
            read_hash = hashlib.sha256(loader.cache_data).hexdigest()
            totals["cache_reads"] += 1
            if lookup_identity != identity or name != CACHE_LABEL:
                assert not result["reused"] and not result["payload_reads"] and not result["cabinet_calls"]
                assert loader.recovered_code is None and loader.recovered_extents is None and read_hash == cache_hash
                totals["image_identity_rejections" if lookup_identity != identity else "label_rejections"] += 1
                continue
            cache_hash = read_hash
            assert result["reused"] and result["accepted"]
            expected = bytearray(translated.code)
            for kind, _, _, target, _, field, width in translated.fixups:
                struct.pack_into("<b" if kind == 3 else "<i", expected, field, target - field - width)
            assert loader.recovered_code == expected
            expected_extents = {addr - ORIGINAL_BASE: extent for (addr, _), extent in translated.metadata.items()}
            assert loader.recovered_extents == expected_extents
            for entry, zero, base, (acc, arg) in product(range(3), (False, True), BASES, ((0x123456789ABCDEF, 19), (0, 1 << 63))):
                inputs = dict(zero_flag=zero, accumulator=acc, argument=arg)
                baseline = execute(original, base + 0x1000, entry_offset=SOURCE_OFFSETS[entry], **inputs)
                start, end = loader.recovered_extents[addresses[entry] - ORIGINAL_BASE]
                assert 0 <= start < end <= len(expected)
                actual = execute(loader.recovered_code, base + 0x50000, entry_offset=start, **inputs)
                assert actual == baseline == (acc, arg if zero or entry == 2 else acc)
                totals["execution_pairs"] += 1
            totals.update(reused_images=1, function_records=len(functions), relocated_fields=len(translated.fixups))
            digest.update(bytes.fromhex(cache_hash))
        if prefix == 9:
            witnesses.append(dict(profile=profile, function_count=count, call_weight=weight, records=functions,
                                  relocated_extents=expected_extents, cache_sha256=cache_hash))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, components=["optimized-module-execution.json", "optimized-cache-execution.json", "translation-image-loader.json"],
                  fixtures=["synthetic source PE and original fingerprint", "native code, relocation and function records",
                            "simulated file and Cabinet services", "reloaded code execution at two emulated bases"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
