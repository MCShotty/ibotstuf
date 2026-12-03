"""Compare the installed BTF0 profiles with the original trace-agent verifier."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from uuid import UUID

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, RANGE
from ..reference.translation_metadata import _fields, _target, _vector
from .audit_intel_pass_dispatch import observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import RETURN, map_ranges


TRACE_AGENT_SHA256 = "c810ff30323b00896b6693918006889c7b40be9dc08ca98cfdef8ca976e29441"
VERIFY_BUFFER, IDENTIFIER = 0x5CA30, 0x35D973
STACK, STATE, PROFILE = 0x5200000, 0x5300000, 0x6000000
RANGES = {
    "verify_profile_header": (VERIFY_BUFFER, 0x5CA8E),
    "verify_profile_table": (0x5DD60, 0x5E0D1),
    "verify_relative_field": (0x5E0E0, 0x5E147),
    "verify_vector_stride_40": (0x5E150, 0x5E1BA),
    "verify_vector_stride_32": (0x5E1C0, 0x5E218),
    "verify_module_entry": (0x5E220, 0x5E3C0),
    "verify_module_descriptor": (0x5E3C0, 0x5E784),
    "verify_module_string": (0x5E790, 0x5E7F9),
    "verify_module_guid_identity": (0x5E800, 0x5E94D),
    "verify_module_byte_identity": (0x5E950, 0x5EB27),
    "compare_file_identifier": (0x2F8300, 0x2F837D),
    "prepare_gettrace_response": (0xA3E70, 0xA40C3),
}
TRACE_POINTS = {
    0x5DF6C: ("module", UC_X86_REG_RCX),
    0x5E016: ("vector_40", UC_X86_REG_RDX),
    0x5E07B: ("vector_32", UC_X86_REG_RDX),
    0x5E719: ("guid_identity", UC_X86_REG_RCX),
    0x5E76D: ("byte_identity", UC_X86_REG_RCX),
}


def installed_files(tables, suffixes=(".bin",)):
    """Read the short string IDs and column widths in the captured MSI File table."""
    stream_names = ("!File", "!_StringPool", "!_StringData")
    raw, pool, strings = streams = tuple((tables / name).read_bytes() for name in stream_names)
    assert struct.unpack_from("<I", pool) == (1252,)
    names, offset = [""], 0
    for length, _ in struct.iter_unpack("<2H", pool[4:]):
        names.append(strings[offset:offset + length].decode("cp1252"))
        offset += length
    assert offset == len(strings)
    rows, extra = divmod(len(raw), 20)
    assert extra == 0
    columns, offset = [], 0
    for slot in ("H", "H", "H", "I", "H", "H", "H", "I"):
        layout = struct.Struct(f"<{rows}{slot}")
        columns.append(layout.unpack_from(raw, offset))
        offset += layout.size
    return (
        {name: dict(member=names[key], size_bytes=size - 0x80000000, version=names[version])
         for key, _, name_id, size, version, _, _, _ in zip(*columns, strict=True)
         if (name := names[name_id].split("|")[-1]).lower().endswith(suffixes) or name == "trace-agent.exe"},
        {name: hashlib.sha256(data).hexdigest() for name, data in zip(stream_names, streams, strict=True)},
    )


def read_module(data, table):
    tag, descriptor = _fields(data, table, (4, 4))
    descriptor = _target(data, descriptor)
    name, _, _, guid_field, bytes_field = _fields(data, descriptor, (4, 4, 4, 4, 4))
    name = _target(data, name)
    size, = struct.unpack_from("<I", data, name)
    end = name + 4 + size
    if end >= len(data) or data[end] != 0:
        raise ValueError("Invalid module name length or terminator")
    assert (guid_field is None) != (bytes_field is None)
    if guid_field is not None:
        identity = _target(data, guid_field)
        prefix, tail = _fields(data, identity, (16, 8))
        fields = dict(kind="guid", offset=identity, guid=str(UUID(bytes_le=data[prefix:prefix + 16])),
                      tail=struct.unpack_from("<Q", data, tail)[0] if tail is not None else 0)
    else:
        identity = _target(data, bytes_field)
        payload, first, second = _fields(data, identity, (4, 1, 1))
        payload = _target(data, payload)
        length, = struct.unpack_from("<I", data, payload)
        if payload + 4 + length > len(data):
            raise ValueError("Invalid image identity byte vector length")
        fields = dict(kind="bytes", offset=identity, flags=[data[first] if first is not None else 0,
                      data[second] if second is not None else 0], value=data[payload + 4:payload + 4 + length].hex())
    return dict(
        file_name=data[name + 4:end].decode("utf-8"),
        index=struct.unpack_from("<I", data, tag)[0] if tag is not None else 0,
        identity=fields,
    )


def scan_records(data, start, stride, indices):
    length, = struct.unpack_from("<I", data, start)
    end = start + 4 + stride * length
    if end > len(data) or (start + 4) % 8:
        raise ValueError("Invalid profile vector extent or alignment")
    payload = memoryview(data)[start + 4:end]
    layout = BRANCH if stride == BRANCH.size else RANGE
    total, last_total, nonzero_last, max_address = 0, 0, 0, 0
    for row in layout.iter_unpack(payload):
        source, target, first, second, count = row[:5]
        assert source in indices and target in indices and count > 0
        total += count
        max_address = max(max_address, first, second)
        if stride == BRANCH.size:
            last = row[5]
            assert last <= count
            last_total += last
            nonzero_last += last > 0
    words = struct.Struct(f"<{stride // 8}Q")
    return dict(offset=start, stride=stride, rows=length, address_max=max_address, count_total=total,
                last_field_total=last_total, last_field_nonzero_rows=nonzero_last,
                first_row=words.unpack_from(payload), last_row=words.unpack_from(payload, len(payload) - stride))


def read_profile(data):
    if len(data) < 12 or data[4:8] != b"BTF0":
        raise ValueError("Expected a BTF0 profile")
    root, = struct.unpack_from("<I", data)
    version, modules, wide, narrow = _fields(data, root, (4, 4, 4, 4))
    module_tables = tuple(_target(data, slot) for slot in _vector(data, _target(data, modules)))
    module_rows = [read_module(data, table) for table in module_tables]
    indices = {module["index"] for module in module_rows}
    vectors = [scan_records(data, _target(data, field), stride, indices)
               for field, stride in ((wide, 40), (narrow, 32))]
    return dict(root=root, version=struct.unpack_from("<I", data, version)[0], modules=module_rows,
                vectors=vectors), dict(module=list(module_tables), vector_40=[vectors[0]["offset"]],
                                      vector_32=[vectors[1]["offset"]],
                                      guid_identity=[row["identity"]["offset"] for row in module_rows
                                                     if row["identity"]["kind"] == "guid"],
                                      byte_identity=[row["identity"]["offset"] for row in module_rows
                                                     if row["identity"]["kind"] == "bytes"])


class AgentProfileProbe:
    def __init__(self, image):
        vm = self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(vm, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(vm, image, ((IDENTIFIER, IDENTIFIER + 5),), UC_PROT_READ)
        vm.mem_map(STACK, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(STATE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address in TRACE_POINTS:
            vm.hook_add(UC_HOOK_CODE, self.capture_pointer, begin=address, end=address)

    def capture_pointer(self, vm, address, size, data):
        name, register = TRACE_POINTS[address]
        self.offsets[name].append(vm.reg_read(register) - PROFILE)

    def verify(self, data):
        vm = self.vm
        size = (len(data) + 4095) & -4096
        vm.mem_map(PROFILE, size, UC_PROT_READ)
        vm.mem_write(PROFILE, data)
        vm.mem_write(STATE, struct.pack("<2Q2I2B6xQ32x", PROFILE, len(data), 64, 1_000_000, 1, 1, 0x7FFFFFFF))
        vm.mem_write(STACK + 0x2008, struct.pack("<Q", RETURN))
        vm.reg_write(UC_X86_REG_RSP, STACK + 0x2008)
        vm.reg_write(UC_X86_REG_RCX, STATE)
        self.offsets = {name: [] for name, _ in TRACE_POINTS.values()}
        try:
            vm.emu_start(VERIFY_BUFFER, RETURN, count=100_000)
            assert vm.reg_read(UC_X86_REG_RIP) == RETURN
            return bool(vm.reg_read(UC_X86_REG_RAX) & 0xFF), self.offsets
        finally:
            vm.mem_unmap(PROFILE, size)


def audit(tables, members):
    files, tables_sha256 = installed_files(tables)
    agent = files.pop("trace-agent.exe")
    path = members / agent["member"]
    agent_data = path.read_bytes()
    digest = hashlib.sha256(agent_data).hexdigest()
    if digest != TRACE_AGENT_SHA256 or len(agent_data) != agent["size_bytes"]:
        raise ValueError(f"Unexpected trace-agent SHA-256 {digest}")
    image = pefile.PE(data=agent_data, fast_load=True)
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0x5CA4B], 1) == rip_target(code[0xA3F01], 1) == IDENTIFIER
    assert read_rva(image, IDENTIFIER, 5) == b"BTF0\0"
    assert code[0x5CA89].op_str == code[0xA4099].op_str == hex(0x5DD60)
    probe = AgentProfileProbe(image)
    totals = {"32": 0, "40": 0}
    samples, identities = {}, {"guid": 0, "bytes": 0}
    for name, file in sorted(files.items()):
        raw = (members / file["member"]).read_bytes()
        assert len(raw) == file["size_bytes"]
        profile, expected_offsets = read_profile(raw)
        accepted, offsets = probe.verify(raw)
        assert accepted and offsets == expected_offsets, (name, offsets, expected_offsets)
        for vector in profile["vectors"]:
            totals[str(vector["stride"])] += vector["rows"]
        for module in profile["modules"]:
            identities[module["identity"]["kind"]] += 1
        samples[name] = {**file, "sha256": hashlib.sha256(raw).hexdigest(), **profile}
    assert len(samples) == 32
    assert not probe.verify(b"\x08\0\0\0btf0\0\0\0\0")[0]
    assert not probe.verify(b"\x08\0\0\0BTF0")[0]
    return dict(trace_agent={**agent, "sha256": digest}, msi_table_sha256=tables_sha256, ranges=ranges, profiles=samples,
                comparison=dict(native_accepts=len(samples), native_rejects=2, rows_by_stride=totals,
                                identities_by_kind=identities),
                fixtures=["in-memory profile and verifier options from gettrace response construction"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tables", type=Path)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.tables, args.members)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
