"""Trace native decoder-derived function metadata through the translation-file framing."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from ..reference.translation_metadata import TranslationFile, read_translation_file
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_metadata_vector import FunctionVectorProbe
from .audit_intel_translation_file import OUTPUT, TranslationFileProbe


class FunctionMetadataFileProbe(TranslationFileProbe, FunctionVectorProbe):
    code_ranges = {**FunctionVectorProbe.code_ranges, **TranslationFileProbe.code_ranges}

    def frame_metadata(self, records, expected, capacity, kind, compressed_size):
        self.machine.mem_write(FRAME, bytes(0x1380))
        self.machine.ctl_flush_tb()
        metadata = self.compose(records, expected, capacity, bool(expected))
        identity = bytes(range(20 if kind == 1 else 64))
        strings = (b"Synthetic.exe", b"Function metadata integration")
        compressed = hashlib.shake_256(metadata).digest(compressed_size)
        self.uncompressed = metadata
        header = self.prepare_header(kind, identity, strings, compressed)
        data = self.write()
        assert data == header + struct.pack("<2I", len(compressed), len(metadata)) + compressed
        assert len(self.chunks) == len(data) // 4096
        info = read_translation_file(data)
        assert info == TranslationFile(len(header), len(metadata), 3, b"1125" + bytes(4), b"b406088059895db4",
                                       1, kind, identity, strings, compressed)
        info_pointer = self.read(data[:info.header_size])
        assert self.get(info_pointer + 0x18, "3Q") == (len(metadata), 8 + len(compressed), 3)
        assert self.get(info_pointer + 0x58, "I") == (kind,)
        assert tuple(self.get_string(info_pointer + field) for field in (0x88, 0xA8)) == strings
        if kind == 1:
            assert bytes(self.machine.mem_read(info_pointer + 0x5C, 20)) == identity
        else:
            start, end = self.get(info_pointer + 0x70, "2Q")
            assert bytes(self.machine.mem_read(start, end - start)) == identity
        accepted, recovered = self.uncompress(data[info.header_size:])
        assert accepted and recovered == metadata
        address, = self.get(OUTPUT, "Q")
        self.check_functions(address, recovered, expected, records)
        assert self.cabinet_events[-3:] == ["create_decompressor", "decompress", "close_decompressor"]
        return dict(metadata_sha256=hashlib.sha256(recovered).hexdigest(), file_sha256=hashlib.sha256(data).hexdigest(),
                    metadata_size=len(recovered), file_size=len(data), full_writes=len(self.chunks))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    writer, container = FunctionRecordProbe(image), FunctionMetadataFileProbe(image)
    controls = fixtures()
    cases = []
    for initial in (0, 12):
        emitted = writer.replay(initial, *controls)["records"]
        begin, = writer.get(writer.writer + 0x60, "Q")
        for n, capacity, kind, compressed in product((0, len(emitted)), (16, 0x400), (1, 2), (48, 8201)):
            native = writer.machine.mem_read(begin, n * RECORD_SIZE) if n else b""
            actual = container.frame_metadata(native, emitted[:n], capacity, kind, compressed)
            cases.append(dict(initial_writer_capacity=initial, metadata_builder_capacity=capacity, identity_kind=kind,
                              compressed_size=compressed, records=emitted[:n], **actual))
    return dict(dll_sha256=REFERENCE_SHA256, cases=cases,
                comparison=dict(files=len(cases), recovered_functions=sum(len(case["records"]) for case in cases),
                                full_buffer_writes=sum(case["full_writes"] for case in cases)),
                prior_receipts=["thunk-metadata-vector.json", "translation-file.json"],
                fixtures=["native function records and finished metadata", "image identity and header names",
                          "Cabinet API simulation and buffered file I/O in memory"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
