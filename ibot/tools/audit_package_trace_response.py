"""Replay the packaged trace agent's response writer and Intel's native client."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R14, UC_X86_REG_RAX,
    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import RETURN, map_ranges
from .audit_package_btf0 import (
    PROFILE, STACK, STATE, TRACE_AGENT_SHA256, TRACE_POINTS, AgentProfileProbe, installed_files, read_module,
)


ENCODE, FINALIZED = 0xA3E70, 0xA4035
AGENT_IDENTIFIER, CLIENT_IDENTIFIER = 0x35D94B, 0x1ED75FA
DECODE_MESSAGE, LOGGER = 0x210B0, 0x1BF3E20
NEW, DELETE, COPY = 0x1863E0, 0x186430, 0x2F7780
HEAP, HEAP_SIZE = 0x9000000, 0x18000000
AGENT_RANGES = {
    "construct_gettrace_response": (ENCODE, 0xA40C3),
    "copy_profile_to_response": (0xA4110, 0xA513A),
    "finish_response_buffer": (0xA71B0, 0xA737F),
}
CLIENT_RANGES = {
    "extract_gettrace_response_from_message": (DECODE_MESSAGE, 0x213AC),
    "verify_gettrace_response": (0x5C00, 0x5E7F),
    "verify_nested_profile": (0x5EF0, 0x6261),
    "verify_module_in_nested_profile": (0x6340, 0x64E0),
}


def put(vm, address, layout, *values):
    vm.mem_write(address, struct.pack(f"<{layout}", *values))


def get(vm, address, layout):
    fields = struct.Struct(f"<{layout}")
    return fields.unpack(vm.mem_read(address, fields.size))


def map_buffer(vm, data):
    page_size = (len(data) + 4095) & -4096
    vm.mem_map(PROFILE, page_size, UC_PROT_READ)
    vm.mem_write(PROFILE, data)
    return page_size


def observe(agent_path, agent, dll_path, dll):
    code, agent_spans = observe_instruction_ranges(agent_path, agent, AGENT_RANGES)
    assert rip_target(code[0xA401D], 1) == AGENT_IDENTIFIER
    assert read_rva(agent, AGENT_IDENTIFIER, 5) == b"GTR0\0"
    assert code[0xA3FA3].op_str == hex(0xA4110)
    assert code[0xA4030].op_str == hex(0xA71B0)
    code, client_spans = observe_instruction_ranges(dll_path, dll, CLIENT_RANGES)
    assert rip_target(code[0x212BA], 1) == CLIENT_IDENTIFIER
    assert read_rva(dll, CLIENT_IDENTIFIER, 5) == b"GTR0\0"
    assert code[0x21383].op_str == hex(0x5C00)
    assert code[0x5D60].op_str == hex(0x5EF0)
    return dict(agent=agent_spans, client=client_spans)


class AgentTraceResponseProbe(AgentProfileProbe):
    def __init__(self, image):
        super().__init__(image)
        for section in image.sections[:3]:
            start = section.VirtualAddress
            protection = UC_PROT_READ
            if section.Name.rstrip(b"\0") == b".text":
                protection |= UC_PROT_EXEC
            map_ranges(self.vm, image, ((start, start + section.SizeOfRawData),), protection, reuse_pages=True)
        self.vm.mem_map(HEAP, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        for entry, callback in ((NEW, self.allocate), (DELETE, self.release), (COPY, self.copy)):
            self.vm.mem_write(entry, b"\xc3")
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=entry, end=entry)

    def allocate(self, vm, address, size, data):
        length = vm.reg_read(UC_X86_REG_RCX)
        pointer = self.heap
        self.heap = (pointer + length + 15) & -16
        assert 0 < length and self.heap < HEAP + HEAP_SIZE
        self.allocations.add(pointer)
        vm.reg_write(UC_X86_REG_RAX, pointer)

    def release(self, vm, address, size, data):
        self.allocations.remove(vm.reg_read(UC_X86_REG_RCX))

    def copy(self, vm, address, size, data):
        dest, src, length = (vm.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert length < HEAP_SIZE
        if length:
            vm.mem_write(dest, bytes(vm.mem_read(src, length)))
        vm.reg_write(UC_X86_REG_RAX, dest)

    def response(self, profile, identifier):
        self.heap, self.allocations = HEAP, set()
        self.offsets = {role: [] for role, _ in TRACE_POINTS.values()}
        vm = self.vm
        page_size = map_buffer(vm, profile)
        request, text = STATE + 0x100, STATE + 0x800
        vm.mem_write(text, identifier + b"\0")
        put(vm, request, "B7xQ8x5Q", 1, text, len(identifier), max(len(identifier), 16), 0,
            PROFILE, PROFILE + len(profile))
        for reg, value in ((UC_X86_REG_RSP, STACK + 0x2008), (UC_X86_REG_RCX, STATE + 0x200),
                           (UC_X86_REG_RDX, STATE + 0x300), (UC_X86_REG_R8, STATE + 0x400),
                           (UC_X86_REG_R9, request)):
            vm.reg_write(reg, value)
        try:
            vm.emu_start(ENCODE, FINALIZED, count=30_000_000)
            assert vm.reg_read(UC_X86_REG_RIP) == FINALIZED
            builder = vm.reg_read(UC_X86_REG_R14)
            length, = get(vm, builder + 0x30, "I")
            begin, cursor = get(vm, builder + 0x38, "2Q")
            assert self.allocations == {begin} and begin <= cursor < cursor + length <= self.heap
            return bytes(vm.mem_read(cursor, length))
        finally:
            vm.mem_unmap(PROFILE, page_size)


class IntelTraceClientProbe:
    def __init__(self, dll):
        vm = self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        code = ((0x5000, 0x7100), (0xD2A50, 0xD2ABD), (DECODE_MESSAGE, 0x21502), (0x22000, 0x220B5),
                (0x172D450, 0x172D4CD))
        map_ranges(vm, dll, code, UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(vm, dll, ((CLIENT_IDENTIFIER, CLIENT_IDENTIFIER + 5),), UC_PROT_READ)
        vm.mem_map(LOGGER & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(STACK, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(STATE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        put(vm, LOGGER, "Q", STATE + 0x800)

    def decode(self, data):
        vm = self.vm
        page_size = map_buffer(vm, data)
        put(vm, STACK + 0x2008, "Q", RETURN)
        put(vm, STATE, "2xH12x2Q", 2, STATE + 0x80, 0)
        put(vm, STATE + 0x80, "3Q", PROFILE, PROFILE + len(data), PROFILE + len(data))
        vm.reg_write(UC_X86_REG_RSP, STACK + 0x2008)
        vm.reg_write(UC_X86_REG_RCX, STATE)
        try:
            vm.emu_start(DECODE_MESSAGE, RETURN, count=100_000)
            assert vm.reg_read(UC_X86_REG_RIP) == RETURN
            return vm.reg_read(UC_X86_REG_RAX) - PROFILE
        finally:
            vm.mem_unmap(PROFILE, page_size)


def profile_components(data, root):
    version, module, wide, narrow = _fields(data, root, (4, 4, 4, 4))
    images = [read_module(data, _target(data, slot)) for slot in _vector(data, _target(data, module))]
    for image in images:
        image["identity"].pop("offset")
    records = {}
    for field, width in ((wide, 40), (narrow, 32)):
        start = _target(data, field)
        count, = struct.unpack_from("<I", data, start)
        end = start + 4 + width * count
        assert end <= len(data)
        records[width] = memoryview(data)[start + 4:end]
    return struct.unpack_from("<I", data, version)[0], images, records


def check_response(profile, response, root, identifier):
    assert response[4:8] == b"GTR0" and root == struct.unpack_from("<I", response)[0]
    status, trace, name = _fields(response, root, (1, 4, 4))
    assert status is None or response[status] == 0
    name = _target(response, name)
    assert struct.unpack_from("<I", response, name)[0] == len(identifier)
    assert response[name + 4:name + 5 + len(identifier)] == identifier + b"\0"
    nested = _target(response, trace)
    original = profile_components(profile, struct.unpack_from("<I", profile)[0])
    current = profile_components(response, nested)
    assert original == current
    _, _, records = current
    return dict(size_bytes=len(response), sha256=hashlib.sha256(response).hexdigest(), root=root, profile_root=nested,
                rows={str(width): len(rows) // width for width, rows in records.items()},
                rows_sha256={str(width): hashlib.sha256(rows).hexdigest() for width, rows in records.items()})


def audit(dll_path, tables, members):
    dll = dll_path.read_bytes()
    if hashlib.sha256(dll).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    dll = pefile.PE(data=dll, fast_load=True)
    files, _ = installed_files(tables)
    agent_path = members / files.pop("trace-agent.exe")["member"]
    agent = agent_path.read_bytes()
    if hashlib.sha256(agent).hexdigest() != TRACE_AGENT_SHA256:
        raise ValueError("Unexpected Intel trace agent SHA-256")
    agent = pefile.PE(data=agent, fast_load=True)
    ranges = observe(agent_path, agent, dll_path, dll)
    producer, consumer = AgentTraceResponseProbe(agent), IntelTraceClientProbe(dll)
    samples, rows = {}, 0
    for name, file in sorted(files.items()):
        profile = (members / file["member"]).read_bytes()
        assert len(profile) == file["size_bytes"]
        identifier = name.removesuffix(".bin").encode("ascii")
        response = producer.response(profile, identifier)
        proof = check_response(profile, response, consumer.decode(response), identifier)
        samples[name] = dict(input_sha256=hashlib.sha256(profile).hexdigest(), **proof)
        rows += sum(proof["rows"].values())
    assert len(samples) == 32
    return dict(dll_sha256=REFERENCE_SHA256, agent_sha256=TRACE_AGENT_SHA256, ranges=ranges, responses=samples,
                comparison=dict(responses=len(samples), rows_preserved=rows),
                fixtures=["agent input object and allocator", "CRT byte copy",
                          "completed response buffer in the client's message object", "disabled trace event logging"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("tables", type=Path)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")


if __name__ == "__main__":
    main()
