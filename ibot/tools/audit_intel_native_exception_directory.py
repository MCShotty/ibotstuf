"""Carry the native exception writers' bytes and references into a static PE directory."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from .audit_intel_basic_unwind_metadata import BasicUnwindProbe
from .audit_intel_exception_image_append import ExceptionImageAppendProbe, metadata
from .audit_intel_fh3_split_metadata import FH3SplitProbe
from .audit_intel_fh4_split_metadata import FH4SplitProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_seh_image_metadata import SEHImageProbe
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe, exception_fixture, observe


def compare(image):
    writers = (BasicUnwindProbe(image), SEHImageProbe(image), FH3SplitProbe(image), FH4SplitProbe(image))
    append = ExceptionImageAppendProbe(image)
    directory = StaticExceptionDirectoryProbe(image)
    file_alignment, section_alignment = 0x400, 0x1000
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for kind, split, existing, slots, active in product(range(4), (False, True), (0, 3), (0, 3), (False, True)):
        source, rva, raw, original, tail = exception_fixture(existing, file_alignment, section_alignment)
        prefix = b"\xcc" * 0x5000
        append.seed(0, prefix, len(prefix) + 0x800)
        extents, words, runtime_functions, cursor = [], [], [], len(prefix)
        for index, tag in enumerate((kind, kind + 4)):
            layout_split = split if index == 0 else not split
            hot, cold, refs = metadata(writers, tag, layout_split, True, slots, cursor, code_offset=0x2000 * index)
            cursor, _, spans = append.append(tag, hot, cold, cursor, False)
            extents.append(spans)
            words.extend(refs)
            for start, end in (spans[:2], spans[2:]):
                if end - start >= 12:
                    assert all(start + offset in refs for offset in (0, 4, 8))
                    row = struct.unpack_from("<3I", append.contents, start)
                    runtime_functions.append(tuple(value + rva for value in row))

        assert len(set(words)) == len(words)
        assert len(runtime_functions) == 3
        result = directory.write_image(source, append.contents, rva, raw, file_alignment, section_alignment, active,
                                       fixups=((), ()), exception_words=words, exception_ranges=extents)
        assert result["status"] == "appended"
        merged = directory.collect_directory(original, tail, runtime_functions, extents, active=active, rva=rva,
                                             payload_size=cursor, file_alignment=file_alignment, section_alignment=section_alignment)
        assert merged["emitted_rows"] == (existing + 3 if active else 0)
        totals.update(images=1, translated_functions=2, active_directories=int(active),
                      translated_rows=merged["translated_rows"], original_rows=existing if active else 0,
                      rebased_words=len(words) if active else 0, native_exception_checks=result["exception_checks"])
        witness = dict(kind_pair=(kind, kind + 4), first_split=split, unwind_slots=slots, active=active, source_rows=existing,
                       metadata_extents=extents, translated_runtime_functions=runtime_functions, emitted=merged)
        digest.update(repr(witness).encode("ascii"))
        if slots and active and existing:
            witnesses.append(witness)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["exception-image-append.json", "static-exception-words.json", "static-exception-directory.json"],
                  fixtures=["native metadata bytes, function ranges, and tracked reference positions",
                            "private PE buffers with supplied code placements and optional original exception records"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
