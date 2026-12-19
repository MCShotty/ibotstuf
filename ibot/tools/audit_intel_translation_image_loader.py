"""Follow an original AGLF payload through Intel's native image-vector loader."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RSI

from ..reference.translation_metadata import _fields, _target, _vector, apply_runtime_relocations, read_translation_relocations
from .audit_intel_function_data_emission import FIXUP_SIZE, FIXUP_VTABLE, WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_runtime_relocations import BASE, ENTRY, RuntimeRelocationProbe, fixup
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_metadata_loader import IMAGE_READER, LOAD, LOADED, FunctionLoaderProbe
from .audit_intel_thunk_metadata_vector import START
from .audit_intel_translation_file import OUTPUT
from .audit_intel_translation_metadata import FINISHED, VECTOR_ORDER, fixture_rows


SERIALIZE_IMAGE = 0xC5368
LOAD_IMAGE, LOAD_INDEX, LOADED_IMAGE = 0xCC508, 0xCCB6B, 0xCE019
RELOCATION_READER = 0x1EC4730
ARRAY_FIELDS = (0x78, 0x90, 0xA8)
RANGES = {
    "serialize_code_bytes_and_the_address_index": (SERIALIZE_IMAGE, START),
    "copy_code_bytes": (LOAD_IMAGE, LOAD_INDEX),
    "rebuild_address_index": (LOAD_INDEX, LOAD),
    "load_compact_arrays_relocation_vectors_and_words": (LOADED, LOADED_IMAGE),
    "complete_nonempty_word_vector": (0xCE9FC, 0xCEA04),
    "release_preexisting_address_index_nodes": (0x9EFD0, 0x9F009),
    "append_a_compact_64_bit_entry": (0xA0CC0, 0xA0E57),
}


@dataclass(frozen=True)
class ImageVectors:
    code: bytes
    index: dict[int, int]
    arrays: tuple[tuple[int, ...], ...]
    relocations: tuple[tuple[tuple[int, ...], ...], ...]
    words: tuple[int, ...]


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert "@URelocation@" in vtable_class(image, RELOCATION_READER)
    assert rip_target(code[0xCDA30], 1) == RELOCATION_READER
    for site, operands in (
        (0xC5376, "rdi, qword ptr [rax + 0x20]"), (0xC53D7, "qword ptr [rbp + 0x11e8], rax"),
        (0xC53FA, "rax, qword ptr [rax + 0x50]"), (0xC5894, "qword ptr [rbp + 0x1280], rax"),
        (0xCC528, "esi, dword ptr [r13 + rax]"), (0xCCB64, "qword ptr [rbp + 0x118], rdi"),
        (0xCCC18, "qword ptr [rdx + 0x28], r14"), (0xCD6FC, "0xa0cc0"),
        (0xCDA54, "0xd4630"), (0xCDAD0, "qword ptr [rax + 0x18]"),
        (0xCDBB4, "0xd4630"), (0xCDD14, "0xd4630"), (0xCDE60, "r14d, dword ptr [rcx + r12*4 + 4]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class TranslationImageLoaderProbe(FunctionLoaderProbe, RuntimeRelocationProbe):
    code_ranges = {**FunctionLoaderProbe.code_ranges, **RuntimeRelocationProbe.code_ranges, **RANGES}

    def compose(self, records, expected, capacity, extra):
        assert len(records) == len(expected) * RECORD_SIZE
        assert extra == bool(expected)
        self.cursor, self.allocations = HEAP, {}
        self.machine.mem_write(WRITER, bytes(0x1A0))
        builder = self.reserve(0x88)
        self.put(builder + 0x18, "Q", capacity)
        self.put(builder + 0x20, "I", 0x7FFFFFFF)
        self.put(builder + 0x28, "Q", 8)
        self.put(builder + 0x70, "QH", 1, 0x100)
        vectors = self.vectors
        self.writer_vector(0x20, vectors.code)
        self.writer_vector(0x60, records)
        header = self.reserve(0x30 * (len(vectors.index) + 1))
        put_address_tree(self, header, vectors.index.items())
        self.put(WRITER + 0x50, "2Q", header, len(vectors.index))
        for offset, values in zip(ARRAY_FIELDS, vectors.arrays, strict=True):
            self.writer_vector(offset, struct.pack(f"<{len(values)}Q", *values))
        for offset, values in zip(VECTOR_ORDER, vectors.relocations, strict=True):
            self.seed_relocations(offset, values)
        self.writer_vector(0x108, struct.pack(f"<{len(vectors.words)}I", *vectors.words))
        self.put(FRAME + 0x1278, "5Q", builder + 8, 0, builder, WRITER, builder)
        self.run_span(SERIALIZE_IMAGE, FINISHED, instruction_limit=800_000)
        _, data = self.view(builder)
        self.check_serialized_vectors(data)
        return data

    def check_serialized_vectors(self, data):
        vectors = self.vectors
        metadata = read_translation_relocations(data)
        assert metadata[1:] == (*vectors.relocations, vectors.words)
        code, table = metadata.earlier_tables
        assert code is not None and table is not None
        length, = struct.unpack_from("<I", data, code)
        assert length == len(vectors.code) and data[code + 4:code + 4 + length] == vectors.code
        addresses, _, *fields = _fields(data, table, (4,) * 5)
        index = []
        for offset in _vector(data, _target(data, addresses)):
            row = _target(data, offset)
            key, value = _fields(data, row, (4, 8))
            index.append((struct.unpack_from("<I", data, key)[0] if key is not None else 0,
                          struct.unpack_from("<Q", data, value)[0] if value is not None else 0))
        assert index == sorted(vectors.index.items())
        for field, expected in zip(fields, vectors.arrays, strict=True):
            vector = _target(data, field)
            count, = struct.unpack_from("<I", data, vector)
            assert count == len(expected) and struct.unpack_from(f"<{count}Q", data, vector + 4) == expected

    def replace_storage(self, writer, capacity):
        """Put older, emulator-owned contents in the destination vectors."""
        self.machine.mem_write(writer, bytes(0x120))
        header = self.reserve(0x30)
        assert self.reserve(0x30) == header + 0x30
        stale = put_address_tree(self, header, ((0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF),))
        self.put(writer + 0x50, "2Q", header, len(stale))
        prior = {}
        for offset, width in ((0x20, 1), (0x60, RECORD_SIZE), *((field, 8) for field in ARRAY_FIELDS),
                              *((field, FIXUP_SIZE) for field in VECTOR_ORDER), (0x108, 4)):
            first = self.reserve(capacity * width) if capacity else 0
            self.put(writer + offset, "3Q", first, first + (width if capacity else 0), first + capacity * width)
            prior[offset] = first
        stale_name = 0
        if capacity:
            old = self.seed(0xFFFFFFFF, b"old image function", 1, 8, (0xFFFFFFFF,) * 12)
            self.machine.mem_write(prior[0x60], bytes(old))
            stale_name, = self.get(prior[0x60] + 0x10, "Q")
            for offset in VECTOR_ORDER:
                self.put(prior[offset], "Q6IQ", FIXUP_VTABLE, *fixture_rows(1, 6)[0])
        return header, prior, stale_name

    def check_index(self, writer, header):
        actual_header, count = self.get(writer + 0x50, "2Q")
        assert actual_header == header and count == len(self.vectors.index)
        first, root, last = self.get(header, "3Q")
        result, visited = [], set()

        def visit(node, parent):
            if node == header:
                return
            assert node not in visited
            visited.add(node)
            left, actual_parent, right, key, value = self.get(node, "3Q8xI4xQ")
            assert parent == actual_parent and self.allocations[node] == 0x30
            visit(left, node)
            result.append((key, value, node))
            visit(right, node)

        visit(root, header)
        assert [(key, value) for key, value, _ in result] == sorted(self.vectors.index.items())
        assert (first, last) == ((result[0][2], result[-1][2]) if result else (header, header))

    def open_root(self, address, length):
        root = address + self.get(address, "I")[0]
        wrapper = self.reserve(16)
        self.put(wrapper, "2Q", IMAGE_READER, root)
        return wrapper

    def load(self, functions, records, capacity):
        vectors = self.vectors
        writer = FRAME + 0xF0
        address, end = self.get(OUTPUT, "2Q")
        wrapper = self.open_root(address, end - address)
        self.put(FRAME + 0x3D8, "Q", wrapper)
        header, prior, stale_name = self.replace_storage(writer, capacity)
        self.run_span(LOAD_IMAGE, LOADED_IMAGE, ((UC_X86_REG_RAX, wrapper),), instruction_limit=800_000)
        assert self.machine.reg_read(UC_X86_REG_RSI) & 0xFF == 1
        assert header + 0x30 not in self.allocations and stale_name not in self.allocations
        self.check_index(writer, header)
        counts = {0x20: (len(vectors.code), 1), 0x60: (len(functions), RECORD_SIZE), 0x108: (len(vectors.words), 4)}
        counts.update((offset, (len(values), 8)) for offset, values in zip(ARRAY_FIELDS, vectors.arrays, strict=True))
        counts.update((offset, (len(values), FIXUP_SIZE)) for offset, values in zip(VECTOR_ORDER, vectors.relocations, strict=True))
        for offset, (count, width) in counts.items():
            first, end, last = self.get(writer + offset, "3Q")
            assert end - first == count * width and end <= last
            if first != prior[offset]:
                assert prior[offset] not in self.allocations
        code, = self.get(writer + 0x20, "Q")
        if vectors.code:
            assert bytes(self.machine.mem_read(code, len(vectors.code))) == vectors.code
        first, = self.get(writer + 0x60, "Q")
        for i, (rva, thunk) in enumerate(functions):
            record = first + i * RECORD_SIZE
            assert self.get(record, "QI") == (VTABLE, rva)
            assert self.get(record + 0x10, "16s2Q") == (bytes(16), 0, 15)
            words = struct.unpack_from("<12I", records, i * RECORD_SIZE + 0x38)
            assert self.get(record + 0x30, "B3xI12I") == (thunk, 0, *words)
        for offset, values in zip(ARRAY_FIELDS, vectors.arrays, strict=True):
            self.check_scalar_vector(writer + offset, "Q", values)
        for offset, values in zip(VECTOR_ORDER, vectors.relocations, strict=True):
            assert tuple(self.data_rows(writer + offset)) == values
        self.check_scalar_vector(writer + 0x108, "I", vectors.words)
        return writer, code

    def check_scalar_vector(self, vector, fmt, values):
        if values:
            first, = self.get(vector, "Q")
            assert self.get(first, f"{len(values)}{fmt}") == values

    def verify_fixups(self, writer, code, original, translated):
        settings, option = self.reserve(0x368), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", settings)
        self.put(settings + 0x360, "Q", option)
        expected = bytearray(self.vectors.code)
        layout, trampolines, _ = self.vectors.relocations
        accepted = apply_runtime_relocations(expected, layout, trampolines, original, translated)
        assert self.invoke(ENTRY, writer, translated, original) & 0xFF == int(accepted)
        actual = bytes(self.machine.mem_read(code, len(expected))) if expected else b""
        assert actual == expected
        return dict(accepted=accepted, relocated_sha256=hashlib.sha256(actual).hexdigest())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    records, probe = FunctionRecordProbe(image), TranslationImageLoaderProbe(image)
    emitted = records.replay(0, *fixtures())["records"]
    begin, = records.get(records.writer + 0x60, "Q")
    index = records.read_record_index()
    results = []
    for count, initial, kind in product((0, 1, len(emitted)), (0, 1, 12), (1, 2)):
        length = 0x700 if count > 1 else 13 if count else 0
        output = bytes((offset * 19 + 1) & 255 for offset in range(length))
        arrays = ((0, 7, 0x100000009), (8,), (0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF)) if count else ((), (), ())
        layout = (fixup(1, 0x250, 0x30, 5), fixup(3, 0x6A, 0x40, 1), fixup(4, 0x2A, 0x50)) if count > 1 else ()
        trampolines = (fixup(0, 0x1000, 0x90, 9), fixup(1, 0x1100, 0xA0, 4)) if count > 1 else ()
        words = (0, 8, 8, 0x1020304) if count else ()
        probe.vectors = ImageVectors(output, {key: value for key, value in index.items() if value < count}, arrays,
                                     (layout, trampolines, fixture_rows(count, 3)), words)
        source = bytes(records.machine.mem_read(begin, count * RECORD_SIZE)) if count else b""
        frame = probe.frame_metadata(source, emitted[:count], 16, kind, 48)
        writer, code = probe.load(emitted[:count], source, initial)
        fixed = probe.verify_fixups(writer, code, BASE, BASE + 0x10000)
        results.append(dict(functions=count, code_bytes=length, initial_capacity=initial, identity_kind=kind,
                            scalar_rows=sum(map(len, arrays)) + len(words), relocation_rows=len(layout) + len(trampolines) + count,
                            **frame, **fixed))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(files=len(results), functions=sum(case["functions"] for case in results),
                                relocation_rows=sum(case["relocation_rows"] for case in results),
                                scalar_rows=sum(case["scalar_rows"] for case in results)),
                fixtures=["output code buffers and synthetic relocation rows", "native function records and address index",
                          "Cabinet and runtime memory services simulated in the emulator"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
