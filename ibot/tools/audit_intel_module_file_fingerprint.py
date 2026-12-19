"""Replay the original file fingerprint stream and scalar SHA-512 implementation."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI

from .audit_intel_icp_call_candidates import HEAP, HEAP_CAPACITY
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_translation_metadata import TranslationMetadataProbe
from .audit_intel_x86_shortening import map_ranges


START, DONE = 0x55651, 0x55888
DISPATCH_SLOT, METHOD, CONSTANTS, FILL_TABLE = 0x215B000, 0x215BF10, 0x1BC5AE0, 0x1ECF870
FILL_FEATURES = 0x2211194
HASH_DISPATCH = {
    "state_length": (0x236C010, 0x236B008, 0x7760),
    "initialize_state": (0x236C040, 0x236B038, 0x7780),
    "initialize_scalar_method": (0x236C070, 0x236B068, 0x7900),
    "update_state": (0x236C0A0, 0x236B098, 0x7CF0),
    "finalize_state": (0x236C0D0, 0x236B0C8, 0x8200),
}
RANGES = {
    "read_fixed_file_chunks_and_finalize_the_fingerprint": (START, DONE),
    "allocate_the_32_kib_stream_buffer": (0x565A0, 0x56615),
    "store_the_digest_in_the_output_vector": (0x56650, 0x567B3),
    "release_the_stream_buffer": (0x342C0, 0x3432A),
    **{name: (entry, entry + 25) for name, (entry, _, _) in HASH_DISPATCH.items()},
    "hash_state_size_and_initialization": (0x7760, 0x780C),
    "bind_scalar_sha512_callbacks": (0x7900, 0x7A64),
    "stream_into_the_hash_state": (0x7CF0, 0x7F4A),
    "finalize_and_reset_the_hash_state": (0x8200, 0x829A),
    "pad_the_final_hash_blocks": (0x311C0, 0x312A2),
    "fill_the_padding_bytes": (0x172CE00, 0x172D188),
    "compress_sha512_blocks": (0x26060, 0x2971C),
}
STREAM_START, STREAM_END, STREAM_READ = 0x1752550, 0x1752560, 0x1752570
CHUNK = 0x8000


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for entry, table, handler in HASH_DISPATCH.values():
        assert rip_target(code[entry + 4], 1) == DISPATCH_SLOT
        assert rip_target(code[entry + 11], 1) == table
        assert struct.unpack("<Q", read_rva(image, table, 8))[0] - base == handler
    assert struct.unpack("<4I", read_rva(image, METHOD, 16)) == (4, 64, 128, 16)
    assert rip_target(code[0x79D4], 1) == CONSTANTS and code[0x79DB].op_str == "0x26060"
    constants = read_rva(image, CONSTANTS, 80 * 8)
    assert struct.unpack_from("<Q", constants, 0)[0] == 0x428A2F98D728AE22
    assert struct.unpack_from("<Q", constants, 79 * 8)[0] == 0x6C44198C4A475817
    for site, operands in (
        (0x565C5, "ecx, 0x8027"), (0x565E2, "rdi, [rcx + 0x8000]"),
        (0x5578C, "qword ptr [rax + 0x40]"), (0x55817, "0x236c0a0"), (0x55831, "0x236c0d0"),
        (0x5586A, "0x56650"), (0x55883, "0x342c0"), (0x7961, "rax, 0xbb67ae8584caa73b"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, hashlib.sha256(constants).hexdigest()


class FingerprintProbe(TranslationMetadataProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, ((CONSTANTS, CONSTANTS + 640), (FILL_TABLE, 0x1ECF91C),
                                        (METHOD, METHOD + 16)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_protect(METHOD & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(FILL_FEATURES & -0x1000, 0x1000, UC_PROT_READ)
        self.put(DISPATCH_SLOT, "I", 0)
        tables = tuple((table, table + 40) for _, table, _ in HASH_DISPATCH.values())
        map_ranges(self.machine, image, tables, UC_PROT_READ)
        for _, table, _ in HASH_DISPATCH.values():
            self.put(table, "5Q", *(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in self.get(table, "5Q")))
        self.machine.mem_map(STREAM_START & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for entry, callback in ((STREAM_START, self.begin_read), (STREAM_END, self.end_read), (STREAM_READ, self.read_bytes)):
            self.machine.mem_write(entry, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)

    def reserve(self, length):
        if length != CHUNK + 0x27:
            return super().reserve(length)
        start = self.cursor
        assert start + length < HEAP + HEAP_CAPACITY
        self.cursor = (start + length + 15) & -16
        self.allocations[start] = length
        self.machine.mem_write(start, bytes(length))
        return start

    def zero(self, vm, address, size, data):
        if vm.reg_read(UC_X86_REG_R8) != CHUNK:
            super().zero(vm, address, size, data)
            return
        target = vm.reg_read(UC_X86_REG_RCX)
        assert vm.reg_read(UC_X86_REG_RDX) == 0
        vm.mem_write(target, bytes(CHUNK))
        vm.reg_write(UC_X86_REG_RAX, target)

    def begin_read(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.stream
        self.stream_events.append("begin")

    def end_read(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.stream
        self.stream_events.append("end")

    def read_bytes(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.stream and self.stream_events[-1] == "begin"
        target, count = (vm.reg_read(register) for register in (UC_X86_REG_RDX, UC_X86_REG_R8))
        assert count == CHUNK
        payload = self.file_content[self.position:self.position + count]
        if payload:
            vm.mem_write(target, payload)
        self.position += len(payload)
        self.read_sizes.append(len(payload))
        self.stream_events.append("read")
        vm.reg_write(UC_X86_REG_RAX, len(payload))

    def fingerprint(self, data):
        self.cursor, self.allocations = HEAP, {}
        self.file_content, self.position, self.read_sizes, self.stream_events = data, 0, [], []
        self.machine.mem_write(FRAME - 0x60, bytes(0x1B0))
        dispatch, layout, self.stream, output = (self.reserve(n) for n in (0x48, 8, 8, 24))
        self.put(dispatch + 0x8, "2Q", STREAM_START, STREAM_END)
        self.put(dispatch + 0x40, "Q", STREAM_READ)
        self.put(self.stream, "Q", dispatch)
        self.put(FRAME - 0x58, "Q", output)
        self.put(FRAME - 0x10, "Q", layout)
        self.put(FRAME + 0x38, "Q", self.stream)
        before = set(self.allocations)
        self.run_span(START, DONE, instruction_limit=8_000_000)
        assert self.machine.reg_read(UC_X86_REG_RSI) & 0xFF == 1
        first, last, limit = self.get(output, "3Q")
        assert last == limit == first + 64 and set(self.allocations) == before | {first}
        result = bytes(self.machine.mem_read(first, 64))
        assert result == hashlib.sha512(data).digest()
        chunks, remainder = divmod(len(data), CHUNK)
        assert self.read_sizes == [CHUNK] * chunks + [remainder]
        assert self.stream_events == ["begin", "read", "end"] * (chunks + 1)
        assert self.position == len(data)
        return dict(bytes=len(data), read_sizes=self.read_sizes, sha512=result.hex())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges, constants = observe(dll, image)
    probe = FingerprintProbe(image)
    lengths = (0, 1, 111, 112, 127, 128, 129, 0x7FFF, 0x8000, 0x8001, 0x10000, 0x10031)
    results = [probe.fingerprint(bytes((47 * i + i // 11 + 7) & 255 for i in range(length))) for length in lengths]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, round_constants_sha256=constants, cases=results,
                comparison=dict(files=len(results), bytes=sum(row["bytes"] for row in results),
                                reads=sum(len(row["read_sizes"]) for row in results)),
                fixtures=["controlled private file bytes and simulated input stream", "original scalar hash path"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
