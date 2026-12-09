"""Clean-room binary anatomy, RTTI, IPC FlatBuffers, and cache framing models for ibtpgo64.dll."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import PureWindowsPath
import re
import struct
from typing import NamedTuple

from .branch_profile_writer import write_file_hash_profile
from .profile_records import BRANCH, RANGE, profile_vectors


TEXT_SPLIT_BOUNDARY_RVA = 0x02089F0
UNW_FLAG_CHAININFO = 0x4

WIN_COMPRESSOR_VTABLE_RVA = 0x1EC2A28
WIN_COMPRESSOR_SLOTS = (0x0053800, 0x0053870, 0x00539E0, 0x0053AE0)
CABINET_COMPRESSAPI_ORDINALS = (30, 31, 33, 35, 40, 43, 45)
AGLF_V4_MAGIC = b"AGLF\x04\x00\x00\x00"

BT_MESSAGE_TYPE_TABLE_RVA = 0x1BF6FA8
BT_MESSAGE_HEADER_STRUCT = struct.Struct("<BBHIQ")
BT_MESSAGE_HEADER_SIZE = BT_MESSAGE_HEADER_STRUCT.size

VALIDATE_MESSAGE_HEADER_RVA = 0x0034000
DLLMAIN_RVA = 0x00569D0
CPUID_GENUINE_INTEL_SPAN = (0x01FD8AE, 0x01FD8DD)
CPUID_GENUINE_INTEL_FAILURE_RVA = 0x01FD9C5
GENUINE_INTEL_REGS = (0x756E6547, 0x49656E69, 0x6C65746E)  # EBX="Genu", EDX="ineI", ECX="ntel"

BT_MESSAGE_TYPE_NAMES = (
    "BtMessageType::Invalid",
    "BtMessageType::GetTrace",
    "BtMessageType::GetTraceResponse",
    "BtMessageType::UploadCrashData",
    "BtMessageType::UploadCrashDataResponse",
    "BtMessageType::GetSetConsent",
    "BtMessageType::GetSetConsentResponse",
    "BtMessageType::GetVersionedBinary",
    "BtMessageType::GetVersionedBinaryResponse",
)

BT_MESSAGE_BUILDER_RVAS = {
    "GTQ0": (1, 0x0020A20),
    "GTR0": (2, 0x00210B0),
    "UCQ0": (3, 0x0021510),
    "UCR0": (4, 0x0021650),
    "GBQ0": (7, 0x0021780),
}

CACHE_EXTENSIONS = (".fd", ".bt", ".btmc", ".omc")


class TextZone(NamedTuple):
    name: str
    start_rva: int
    end_rva: int


LINK_ORDER_ZONES: tuple[TextZone, ...] = (
    TextZone("skr_ipc_and_bt_messages", 0x0001000, 0x00537F0),
    TextZone("ibtpgo_core_config_and_cache", 0x00537F0, 0x009FD40),
    TextZone("ibtpgo_translator_sdk_staticbt", 0x009FD40, 0x00E8230),
    TextZone("ibtpgo_eh_engine_and_writers", 0x00E8230, 0x01730C0),
    TextZone("ibtpgo_dispatch_fd_xed_exports", 0x01730C0, 0x02089F0),
    TextZone("crt_xcu_static_initializers", 0x02089F0, 0x026A130),
    TextZone("apc_detours_and_dbghelp", 0x026A130, 0x0275000),
    TextZone("llvm_bolt_and_angelfire_passes", 0x0275000, 0x03B4000),
    TextZone("msvc_cxx_eh_and_rtti_runtime", 0x03B4000, 0x03BE000),
    TextZone("llvm19_mc_and_target_core", 0x03BE000, 0x0820000),
    TextZone("angelfire_ir_vect_misp_helpers", 0x0820000, 0x0879000),
    TextZone("llvm19_codegen_and_analysis", 0x0879000, 0x16ECC00),
    TextZone("ucrt_vcruntime_and_iat_thunks", 0x16ECC00, 0x1753000),
)


class ZonePdataSummary(NamedTuple):
    name: str
    start_rva: int
    end_rva: int
    total_entries: int
    root_functions: int
    chained_fragments: int


class PdataAnatomy(NamedTuple):
    total_entries: int
    root_functions: int
    chained_fragments: int
    unsplit_prefix_roots: int
    unsplit_prefix_chained: int
    split_suffix_roots: int
    split_suffix_chained: int
    zones: tuple[ZonePdataSummary, ...]


def zone_for_rva(rva: int, zones: Sequence[TextZone] = LINK_ORDER_ZONES) -> TextZone:
    """Locate the contiguous .text link-order zone containing a function start RVA."""
    for zone in zones:
        if zone.start_rva <= rva < zone.end_rva:
            return zone
    raise ValueError(f"RVA {rva:#x} lies outside the configured .text zones")


def partition_pdata_entries(
    entries: Iterable[tuple[int, int, int, int]],
    zones: Sequence[TextZone] = LINK_ORDER_ZONES,
) -> PdataAnatomy:
    """Partition (begin_rva, end_rva, unwind_rva, unwind_info_byte0) rows across .text zones."""
    ordered_zones = tuple(zones)
    if not ordered_zones:
        raise ValueError("At least one .text zone is required")
    for prev, curr in zip(ordered_zones, ordered_zones[1:]):
        if prev.end_rva != curr.start_rva or prev.start_rva >= prev.end_rva:
            raise ValueError("Link-order .text zones must be contiguous and non-empty")

    zone_counts = {z.name: [0, 0] for z in ordered_zones}
    prev_end = 0
    total = roots = chained = 0
    prefix_roots = prefix_chained = suffix_roots = suffix_chained = 0

    for begin_rva, end_rva, _unwind_rva, byte0 in entries:
        if not (0 < begin_rva < end_rva) or begin_rva < prev_end:
            raise ValueError(f"Non-monotonic or invalid .pdata entry [{begin_rva:#x}..{end_rva:#x})")
        prev_end = end_rva
        version = byte0 & 0x7
        if version not in (1, 2):
            raise ValueError(f"Unexpected AMD64 UNWIND_INFO version {version}")
        flags = (byte0 >> 3) & 0x1F
        is_chained = bool(flags & UNW_FLAG_CHAININFO)
        zone = zone_for_rva(begin_rva, ordered_zones)
        total += 1
        if is_chained:
            chained += 1
            zone_counts[zone.name][1] += 1
            if begin_rva < TEXT_SPLIT_BOUNDARY_RVA:
                prefix_chained += 1
            else:
                suffix_chained += 1
        else:
            roots += 1
            zone_counts[zone.name][0] += 1
            if begin_rva < TEXT_SPLIT_BOUNDARY_RVA:
                prefix_roots += 1
            else:
                suffix_roots += 1

    summaries = tuple(
        ZonePdataSummary(
            name=z.name,
            start_rva=z.start_rva,
            end_rva=z.end_rva,
            total_entries=zone_counts[z.name][0] + zone_counts[z.name][1],
            root_functions=zone_counts[z.name][0],
            chained_fragments=zone_counts[z.name][1],
        )
        for z in ordered_zones
    )
    return PdataAnatomy(
        total_entries=total,
        root_functions=roots,
        chained_fragments=chained,
        unsplit_prefix_roots=prefix_roots,
        unsplit_prefix_chained=prefix_chained,
        split_suffix_roots=suffix_roots,
        split_suffix_chained=suffix_chained,
        zones=summaries,
    )


class TypeDescriptorRecord(NamedTuple):
    rva: int
    vftable_rva: int
    mangled_name: str


class CompleteObjectLocatorRecord(NamedTuple):
    rva: int
    offset: int
    cd_offset: int
    type_descriptor_rva: int
    class_descriptor_rva: int


class RttiVtableRecord(NamedTuple):
    vtable_rva: int
    col_rva: int
    type_descriptor_rva: int
    mangled_name: str
    vtable_offset: int
    methods: tuple[int, ...]


class RttiAnatomy(NamedTuple):
    type_descriptors: tuple[TypeDescriptorRecord, ...]
    complete_object_locators: tuple[CompleteObjectLocatorRecord, ...]
    vtables: tuple[RttiVtableRecord, ...]
    total_virtual_slots: int


_MANGLED_RTTI_RE = re.compile(rb"\.\?A[A-Z][^\x00]+\x00")


def extract_msvc_rtti(
    mapped: bytes | bytearray | memoryview,
    image_base: int,
    *,
    rdata_range: tuple[int, int],
    text_range: tuple[int, int],
    data_range: tuple[int, int] | None = None,
) -> RttiAnatomy:
    """Extract MSVC x64 TypeDescriptors, CompleteObjectLocators, and RTTI-backed vtables."""
    view = memoryview(mapped)
    image_len = len(view)
    rdata_lo, rdata_hi = rdata_range
    text_lo, text_hi = text_range
    scan_ranges = [(rdata_lo, rdata_hi)]
    if data_range is not None:
        scan_ranges.append(data_range)

    td_by_rva: dict[int, TypeDescriptorRecord] = {}
    for lo, hi in scan_ranges:
        blob = bytes(view[lo:hi])
        for match in _MANGLED_RTTI_RE.finditer(blob):
            name_rva = lo + match.start()
            if name_rva < 16:
                continue
            td_rva = name_rva - 16
            vft_va, spare = struct.unpack_from("<2Q", view, td_rva)
            vft_rva = vft_va - image_base
            if spare == 0 and rdata_lo <= vft_rva < rdata_hi:
                mangled = match.group(0)[:-1].decode("ascii")
                td_by_rva[td_rva] = TypeDescriptorRecord(td_rva, vft_rva, mangled)

    type_descriptors = tuple(td_by_rva[k] for k in sorted(td_by_rva))

    col_by_rva: dict[int, CompleteObjectLocatorRecord] = {}
    for rva in range(rdata_lo, rdata_hi - 24 + 1, 4):
        sig, offset, cd_offset, td_rva, chd_rva, self_rva = struct.unpack_from("<6I", view, rva)
        if sig == 1 and self_rva == rva and td_rva in td_by_rva and rdata_lo <= chd_rva <= rdata_hi - 24:
            col_by_rva[rva] = CompleteObjectLocatorRecord(rva, offset, cd_offset, td_rva, chd_rva)

    complete_object_locators = tuple(col_by_rva[k] for k in sorted(col_by_rva))
    col_va_to_rva = {image_base + rva: rva for rva in col_by_rva}

    col_ptr_sites: list[tuple[int, int]] = []
    for rva in range(rdata_lo, rdata_hi - 16 + 1, 8):
        qword, = struct.unpack_from("<Q", view, rva)
        col_rva = col_va_to_rva.get(qword)
        if col_rva is not None:
            col_ptr_sites.append((rva + 8, col_rva))

    col_meta_rvas = {vt_rva - 8 for vt_rva, _ in col_ptr_sites}
    vtables: list[RttiVtableRecord] = []
    total_slots = 0
    for vt_rva, col_rva in col_ptr_sites:
        methods: list[int] = []
        cursor = vt_rva
        while cursor + 8 <= min(rdata_hi, image_len) and cursor not in col_meta_rvas:
            fn_va, = struct.unpack_from("<Q", view, cursor)
            fn_rva = fn_va - image_base
            if not (text_lo <= fn_rva < text_hi):
                break
            methods.append(fn_rva)
            cursor += 8
        col = col_by_rva[col_rva]
        td = td_by_rva[col.type_descriptor_rva]
        total_slots += len(methods)
        vtables.append(
            RttiVtableRecord(
                vtable_rva=vt_rva,
                col_rva=col_rva,
                type_descriptor_rva=td.rva,
                mangled_name=td.mangled_name,
                vtable_offset=col.offset,
                methods=tuple(methods),
            )
        )

    return RttiAnatomy(
        type_descriptors=type_descriptors,
        complete_object_locators=complete_object_locators,
        vtables=tuple(vtables),
        total_virtual_slots=total_slots,
    )


def frame_win_compressor_payload(compressed: bytes, uncompressed_size: int) -> bytes:
    """Pack WinCompressor's 8-byte <2I [compressed_size, uncompressed_size] header and payload."""
    if uncompressed_size < 0 or uncompressed_size > 0xFFFFFFFF:
        raise ValueError("uncompressed_size must fit in uint32")
    if len(compressed) > 0xFFFFFFFF:
        raise ValueError("compressed payload exceeds uint32 framing")
    return struct.pack("<2I", len(compressed), uncompressed_size) + bytes(compressed)


def unframe_win_compressor_payload(framed: bytes) -> tuple[bytes, int]:
    """Validate and unpack WinCompressor's 8-byte <2I header exactly like RVA 0x539e0."""
    if len(framed) < 8:
        raise ValueError("Truncated WinCompressor frame (< 8 bytes)")
    compressed_size, uncompressed_size = struct.unpack_from("<2I", framed, 0)
    if len(framed) - 8 != compressed_size:
        raise ValueError("WinCompressor compressed_size does not match payload byte length")
    return bytes(framed[8:]), uncompressed_size


def validate_message_header(
    major_version: int,
    minor_version: int,
    message_type: int,
    total_size: int,
) -> bool:
    """Clean-room replica of skr::shared::bt_messages::validate_message_header at RVA 0x34000."""
    del minor_version
    if not (0 <= (major_version & 0xFF) < 2):
        return False
    msg_u16 = message_type & 0xFFFF
    if not (1 <= msg_u16 <= 8):
        return False
    if (total_size & 0xFFFFFFFF) < BT_MESSAGE_HEADER_SIZE:
        return False
    return True


class BtMessageHeader(NamedTuple):
    major_version: int = 1
    minor_version: int = 0
    message_type: int = 1
    total_size: int = BT_MESSAGE_HEADER_SIZE
    correlation_id: int = 0

    @property
    def type_name(self) -> str:
        if 0 <= self.message_type < len(BT_MESSAGE_TYPE_NAMES):
            return BT_MESSAGE_TYPE_NAMES[self.message_type]
        return "BtMessageType::Undefined"

    def is_valid(self) -> bool:
        return validate_message_header(
            self.major_version, self.minor_version, self.message_type, self.total_size
        )

    def to_bytes(self) -> bytes:
        if not (0 <= self.major_version <= 0xFF and 0 <= self.minor_version <= 0xFF):
            raise ValueError("Version fields must fit in uint8")
        if not (0 <= self.message_type <= 0xFFFF):
            raise ValueError("message_type must fit in uint16")
        if not (0 <= self.total_size <= 0xFFFFFFFF):
            raise ValueError("total_size must fit in uint32")
        if not (0 <= self.correlation_id <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("correlation_id must fit in uint64")
        return BT_MESSAGE_HEADER_STRUCT.pack(
            self.major_version,
            self.minor_version,
            self.message_type,
            self.total_size,
            self.correlation_id,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> BtMessageHeader:
        if len(raw) < BT_MESSAGE_HEADER_SIZE:
            raise ValueError("Truncated 16-byte BtMessageHeader")
        return cls(*BT_MESSAGE_HEADER_STRUCT.unpack_from(raw, 0))


def wrap_bt_message(
    message_type: int,
    payload: bytes = b"",
    *,
    correlation_id: int = 0,
    major_version: int = 1,
    minor_version: int = 0,
) -> bytes:
    """Prepend a 16-byte <BBHIQ BtMessageHeader to a FlatBuffers IPC payload."""
    total_size = BT_MESSAGE_HEADER_SIZE + len(payload)
    header = BtMessageHeader(
        major_version=major_version,
        minor_version=minor_version,
        message_type=message_type,
        total_size=total_size,
        correlation_id=correlation_id,
    )
    if not header.is_valid():
        raise ValueError(f"Invalid BtMessageHeader: {header}")
    return header.to_bytes() + bytes(payload)


def unwrap_bt_message(packet: bytes) -> tuple[BtMessageHeader, bytes]:
    """Parse and validate a wire-framed BtMessage packet into (header, payload)."""
    header = BtMessageHeader.from_bytes(packet)
    if not header.is_valid():
        raise ValueError(f"Rejected BtMessageHeader: {header}")
    if len(packet) != header.total_size:
        raise ValueError(f"Packet length {len(packet)} != header.total_size {header.total_size}")
    return header, bytes(packet[BT_MESSAGE_HEADER_SIZE:])


class CleanFlatBufferBuilder:
    """Minimal downward FlatBuffers serializer matching Intel's embedded FlatBuffers 23.x layout."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._minalign = 1
        self._vtables: list[tuple[bytes, int]] = []
        self._active_fields: list[tuple[int, int]] | None = None
        self._object_end: int = 0
        self._max_voffset: int = 4

    def size(self) -> int:
        return len(self._buf)

    def _prep(self, size: int, additional_bytes: int) -> None:
        if size > self._minalign:
            self._minalign = size
        align_size = (-(len(self._buf) + additional_bytes)) & (size - 1)
        if align_size:
            self._buf[0:0] = bytes(align_size)

    def _prepend_bytes(self, raw: bytes) -> int:
        self._buf[0:0] = raw
        return len(self._buf)

    def _prepend_u32(self, value: int) -> int:
        self._buf[0:0] = struct.pack("<I", value & 0xFFFFFFFF)
        return len(self._buf)

    def _prepend_i32(self, value: int) -> int:
        self._buf[0:0] = struct.pack("<i", value)
        return len(self._buf)

    def create_string(self, value: str | bytes) -> int:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        self._prep(4, len(raw) + 5)
        self._buf[0:0] = b"\x00"
        if raw:
            self._buf[0:0] = raw
        return self._prepend_u32(len(raw))

    def create_byte_vector(self, data: bytes) -> int:
        raw = bytes(data)
        self._prep(4, len(raw) + 4)
        if raw:
            self._buf[0:0] = raw
        return self._prepend_u32(len(raw))

    def create_offset_vector(self, offsets: Sequence[int]) -> int:
        count = len(offsets)
        self._prep(4, 4 * count + 4)
        for uoff in reversed(offsets):
            self._prep(4, 0)
            rel = self.size() - uoff + 4
            self._prepend_u32(rel)
        return self._prepend_u32(count)

    def start_table(self) -> None:
        if self._active_fields is not None:
            raise RuntimeError("Nested FlatBuffers table construction is not allowed")
        self._active_fields = []
        self._object_end = self.size()
        self._max_voffset = 4

    def add_u8(self, voffset: int, value: int, default: int = 0) -> None:
        assert self._active_fields is not None
        u8 = value & 0xFF
        if u8 == (default & 0xFF):
            return
        self._prep(1, 0)
        self._buf[0:0] = bytes((u8,))
        self._record_field(voffset, self.size())

    def add_u32(self, voffset: int, value: int, default: int = 0) -> None:
        assert self._active_fields is not None
        u32 = value & 0xFFFFFFFF
        if u32 == (default & 0xFFFFFFFF):
            return
        self._prep(4, 0)
        self._prepend_u32(u32)
        self._record_field(voffset, self.size())

    def add_struct(self, voffset: int, raw: bytes, align: int = 1) -> None:
        assert self._active_fields is not None
        self._prep(align, 0)
        self._prepend_bytes(raw)
        self._record_field(voffset, self.size())

    def add_offset(self, voffset: int, uoff: int) -> None:
        assert self._active_fields is not None
        if uoff == 0:
            return
        self._prep(4, 0)
        rel = self.size() - uoff + 4
        self._prepend_u32(rel)
        self._record_field(voffset, self.size())

    def _record_field(self, voffset: int, field_loc: int) -> None:
        assert self._active_fields is not None
        self._active_fields.append((voffset, field_loc))
        if voffset + 2 > self._max_voffset:
            self._max_voffset = voffset + 2

    def end_table(self) -> int:
        if self._active_fields is None:
            raise RuntimeError("end_table called without start_table")
        fields = self._active_fields
        self._active_fields = None

        self._prep(4, 0)
        table_loc = self._prepend_i32(0)
        object_size = table_loc - self._object_end
        vtable_size = self._max_voffset
        slots = [0] * (vtable_size // 2)
        slots[0] = vtable_size
        slots[1] = object_size
        for voffset, field_loc in fields:
            slots[voffset // 2] = table_loc - field_loc
        vtable_bytes = struct.pack(f"<{len(slots)}H", *slots)

        existing_vtable_loc = next((loc for raw, loc in self._vtables if raw == vtable_bytes), None)
        if existing_vtable_loc is not None:
            soffset = existing_vtable_loc - table_loc
            struct.pack_into("<i", self._buf, self.size() - table_loc, soffset)
        else:
            self._prep(2, 0)
            vtable_loc = self._prepend_bytes(vtable_bytes)
            self._vtables.append((vtable_bytes, vtable_loc))
            soffset = vtable_loc - table_loc
            struct.pack_into("<i", self._buf, self.size() - table_loc, soffset)
        return table_loc

    def finish(self, root_table: int, file_identifier: bytes) -> bytes:
        if len(file_identifier) != 4:
            raise ValueError("FlatBuffers file_identifier must be exactly 4 bytes")
        self._prep(max(self._minalign, 4), 8)
        self._prepend_bytes(file_identifier)
        rel_root = self.size() - root_table + 4
        self._prepend_u32(rel_root)
        return bytes(self._buf)


def _fb_root(data: bytes, expected_identifier: bytes) -> int:
    if len(data) < 12:
        raise ValueError("FlatBuffers payload is shorter than 12 bytes")
    if data[4:8] != expected_identifier:
        raise ValueError(f"Expected FlatBuffers identifier {expected_identifier!r}, got {data[4:8]!r}")
    root, = struct.unpack_from("<I", data, 0)
    if not (8 <= root <= len(data) - 4):
        raise ValueError("FlatBuffers root offset is out of bounds")
    return root


def _fb_fields(data: bytes, table: int, widths: Sequence[int]) -> tuple[int | None, ...]:
    if not (4 <= table <= len(data) - 4):
        raise ValueError("FlatBuffers table offset is out of bounds")
    vtable = table - struct.unpack_from("<i", data, table)[0]
    if not (4 <= vtable <= len(data) - 4):
        raise ValueError("FlatBuffers vtable offset is out of bounds")
    vtable_size, table_size = struct.unpack_from("<2H", data, vtable)
    if vtable_size < 4 or vtable_size % 2 or vtable + vtable_size > len(data):
        raise ValueError("Invalid FlatBuffers vtable size")
    if table_size < 4 or table + table_size > len(data):
        raise ValueError("Invalid FlatBuffers table object size")
    result: list[int | None] = []
    for idx, width in enumerate(widths):
        slot = 4 + 2 * idx
        off = struct.unpack_from("<H", data, vtable + slot)[0] if slot < vtable_size else 0
        if off:
            if not (4 <= off <= table_size - width):
                raise ValueError("FlatBuffers field offset exceeds table bounds")
            result.append(table + off)
        else:
            result.append(None)
    return tuple(result)


def _fb_deref(data: bytes, field: int | None) -> int | None:
    if field is None:
        return None
    rel, = struct.unpack_from("<I", data, field)
    target = field + rel
    if not (4 <= rel and target <= len(data) - 4):
        raise ValueError("FlatBuffers uoffset32 target is out of bounds")
    return target


def _fb_read_string(data: bytes, field: int | None) -> str:
    target = _fb_deref(data, field)
    if target is None:
        return ""
    length, = struct.unpack_from("<I", data, target)
    end = target + 4 + length
    if end >= len(data) or data[end] != 0:
        raise ValueError("FlatBuffers string is truncated or missing NUL terminator")
    return bytes(data[target + 4:end]).decode("utf-8")


def _fb_read_bytes(data: bytes, field: int | None) -> bytes:
    target = _fb_deref(data, field)
    if target is None:
        return b""
    length, = struct.unpack_from("<I", data, target)
    end = target + 4 + length
    if end > len(data):
        raise ValueError("FlatBuffers byte vector exceeds payload bounds")
    return bytes(data[target + 4:end])


def _fb_read_offset_vector(data: bytes, field: int | None) -> tuple[int, ...]:
    target = _fb_deref(data, field)
    if target is None:
        return ()
    count, = struct.unpack_from("<I", data, target)
    end = target + 4 + 4 * count
    if end > len(data):
        raise ValueError("FlatBuffers offset vector exceeds payload bounds")
    items: list[int] = []
    for pos in range(target + 4, end, 4):
        elem = _fb_deref(data, pos)
        assert elem is not None
        items.append(elem)
    return tuple(items)


class BtPdbIdentity(NamedTuple):
    guid: bytes
    age: int = 0


class BtHashIdentity(NamedTuple):
    digest: bytes
    algorithm: int = 0
    kind: int = 0


class BtTraceModuleQuery(NamedTuple):
    module_name: str
    process_name: str = ""
    app_version: str = ""
    pdb: BtPdbIdentity | None = None
    file_hash: BtHashIdentity | None = None


class BtGetTraceQuery(NamedTuple):
    modules: tuple[BtTraceModuleQuery, ...] = ()
    flag: bool = False


class BtUploadCrashDataQuery(NamedTuple):
    application_name: str
    crash_data: bytes


class BtUploadCrashDataResponse(NamedTuple):
    status: int = 3


class BtVersionedBinaryEntry(NamedTuple):
    name: str
    version: str


class BtGetVersionedBinaryQuery(NamedTuple):
    entries: tuple[BtVersionedBinaryEntry, ...] = ()
    flag: bool = False


def build_gtq0_payload(query: BtGetTraceQuery) -> bytes:
    """Serialize a GTQ0 (BtMessageType::GetTrace = 1, RVA 0x20a20 / 0x21ab0) FlatBuffers payload."""
    fbb = CleanFlatBufferBuilder()
    module_offsets: list[int] = []
    for mod in query.modules:
        pdb_off = 0
        if mod.pdb is not None:
            if len(mod.pdb.guid) != 16:
                raise ValueError("PDB GUID must be 16 bytes")
            fbb.start_table()
            fbb.add_u32(6, mod.pdb.age, 0)
            fbb.add_struct(4, mod.pdb.guid, align=1)
            pdb_off = fbb.end_table()

        hash_off = 0
        if mod.file_hash is not None:
            digest_vec = fbb.create_byte_vector(mod.file_hash.digest)
            fbb.start_table()
            fbb.add_offset(4, digest_vec)
            fbb.add_u8(8, mod.file_hash.kind, 0)
            fbb.add_u8(6, mod.file_hash.algorithm, 0)
            hash_off = fbb.end_table()

        ver_off = fbb.create_string(mod.app_version)
        proc_off = fbb.create_string(mod.process_name)
        name_off = fbb.create_string(mod.module_name)
        fbb.start_table()
        fbb.add_offset(12, hash_off)
        fbb.add_offset(10, pdb_off)
        fbb.add_offset(8, ver_off)
        fbb.add_offset(6, proc_off)
        fbb.add_offset(4, name_off)
        module_offsets.append(fbb.end_table())

    vec_off = fbb.create_offset_vector(module_offsets)
    fbb.start_table()
    fbb.add_offset(4, vec_off)
    fbb.add_u8(6, int(bool(query.flag)), 0)
    root = fbb.end_table()
    return fbb.finish(root, b"GTQ0")


def read_gtq0_payload(data: bytes) -> BtGetTraceQuery:
    """Deserialize and validate a GTQ0 FlatBuffers payload."""
    root = _fb_root(data, b"GTQ0")
    modules_field, flag_field = _fb_fields(data, root, (4, 1))
    flag = bool(data[flag_field]) if flag_field is not None else False
    modules: list[BtTraceModuleQuery] = []
    for mod_table in _fb_read_offset_vector(data, modules_field):
        f_name, f_proc, f_ver, f_pdb, f_hash = _fb_fields(data, mod_table, (4, 4, 4, 4, 4))
        pdb = None
        pdb_table = _fb_deref(data, f_pdb)
        if pdb_table is not None:
            f_guid, f_age = _fb_fields(data, pdb_table, (16, 4))
            guid = bytes(data[f_guid:f_guid + 16]) if f_guid is not None else bytes(16)
            age = struct.unpack_from("<I", data, f_age)[0] if f_age is not None else 0
            pdb = BtPdbIdentity(guid=guid, age=age)
        file_hash = None
        hash_table = _fb_deref(data, f_hash)
        if hash_table is not None:
            f_dig, f_alg, f_kind = _fb_fields(data, hash_table, (4, 1, 1))
            file_hash = BtHashIdentity(
                digest=_fb_read_bytes(data, f_dig),
                algorithm=data[f_alg] if f_alg is not None else 0,
                kind=data[f_kind] if f_kind is not None else 0,
            )
        modules.append(
            BtTraceModuleQuery(
                module_name=_fb_read_string(data, f_name),
                process_name=_fb_read_string(data, f_proc),
                app_version=_fb_read_string(data, f_ver),
                pdb=pdb,
                file_hash=file_hash,
            )
        )
    return BtGetTraceQuery(modules=tuple(modules), flag=flag)


def build_gtr0_payload(
    *,
    status: int = 0,
    trace_name: str = "",
    btf0_profile: bytes | None = None,
    module_name: str = "module.dll",
    file_sha512: bytes = b"\x5a" * 64,
    branches: Sequence[tuple[int, int, int, int]] = (),
    intervals: Sequence[tuple[int, int, int]] = (),
) -> bytes:
    """Serialize a GTR0 (BtMessageType::GetTraceResponse = 2, RVA 0x210b0) wrapping a BTF0 profile."""
    if btf0_profile is None:
        btf0_profile = write_file_hash_profile(module_name, file_sha512, branches, intervals)
    if len(btf0_profile) < 12 or btf0_profile[4:8] != b"BTF0":
        raise ValueError("Expected a valid BTF0 profile buffer")
    btf_root, = struct.unpack_from("<I", btf0_profile, 0)

    out = bytearray(b"\x00\x00\x00\x00GTR0")
    has_status = (status & 0xFF) != 0
    vtable = struct.pack("<5H", 10, 16 if has_status else 12, 12 if has_status else 0, 4, 8)
    out.extend(vtable)
    out.extend(bytes((-len(out)) % 4))
    root_pos = len(out)
    out.extend(bytes(16 if has_status else 12))
    struct.pack_into("<I", out, 0, root_pos)
    struct.pack_into("<i", out, root_pos, root_pos - 8)
    if has_status:
        out[root_pos + 12] = status & 0xFF

    name_bytes = trace_name.encode("utf-8")
    out.extend(bytes((-len(out)) % 4))
    name_pos = len(out)
    struct.pack_into("<I", out, root_pos + 8, name_pos - (root_pos + 8))
    out.extend(struct.pack("<I", len(name_bytes)) + name_bytes + b"\x00")

    out.extend(bytes((-len(out)) % 16))
    embed_base = len(out)
    out.extend(btf0_profile)
    nested_profile_root = embed_base + btf_root
    struct.pack_into("<I", out, root_pos + 4, nested_profile_root - (root_pos + 4))
    return bytes(out)


def read_gtr0_payload(data: bytes) -> dict[str, object]:
    """Deserialize and validate a GTR0 FlatBuffers payload matching RVA 0x210b0 / 0x5c00."""
    root = _fb_root(data, b"GTR0")
    f_status, f_trace, f_name = _fb_fields(data, root, (1, 4, 4))
    status = data[f_status] if f_status is not None else 0
    trace_name = _fb_read_string(data, f_name)
    trace_table = _fb_deref(data, f_trace)
    profile_version = 0
    modules: list[str] = []
    branch_span = b""
    range_span = b""
    if trace_table is not None:
        f_ver, f_mods, _, _ = _fb_fields(data, trace_table, (4, 4, 4, 4))
        profile_version = struct.unpack_from("<I", data, f_ver)[0] if f_ver is not None else 0
        for mod_table in _fb_read_offset_vector(data, f_mods):
            _, f_desc = _fb_fields(data, mod_table, (4, 4))
            desc_table = _fb_deref(data, f_desc)
            if desc_table is not None:
                f_mname, *_ = _fb_fields(data, desc_table, (4, 4, 4, 4, 4))
                modules.append(_fb_read_string(data, f_mname))
        raw_branches, raw_ranges = profile_vectors(data, trace_table)
        branch_span = bytes(raw_branches)
        range_span = bytes(raw_ranges)
    return {
        "status": status,
        "trace_name": trace_name,
        "profile_root": trace_table,
        "profile_version": profile_version,
        "modules": tuple(modules),
        "branch_rows": len(branch_span) // BRANCH.size,
        "range_rows": len(range_span) // RANGE.size,
        "branches_bytes": branch_span,
        "ranges_bytes": range_span,
    }


def build_ucq0_payload(query: BtUploadCrashDataQuery) -> bytes:
    """Serialize a UCQ0 (BtMessageType::UploadCrashData = 3, RVA 0x21510) FlatBuffers payload."""
    fbb = CleanFlatBufferBuilder()
    crash_off = fbb.create_byte_vector(query.crash_data)
    app_off = fbb.create_string(query.application_name)
    fbb.start_table()
    fbb.add_offset(6, crash_off)
    fbb.add_offset(4, app_off)
    root = fbb.end_table()
    return fbb.finish(root, b"UCQ0")


def read_ucq0_payload(data: bytes) -> BtUploadCrashDataQuery:
    """Deserialize and validate a UCQ0 FlatBuffers payload."""
    root = _fb_root(data, b"UCQ0")
    f_app, f_crash = _fb_fields(data, root, (4, 4))
    return BtUploadCrashDataQuery(
        application_name=_fb_read_string(data, f_app),
        crash_data=_fb_read_bytes(data, f_crash),
    )


def build_ucr0_payload(response: BtUploadCrashDataResponse) -> bytes:
    """Serialize a UCR0 (BtMessageType::UploadCrashDataResponse = 4, RVA 0x21650) payload (default=3)."""
    fbb = CleanFlatBufferBuilder()
    fbb.start_table()
    fbb.add_u8(4, response.status, default=3)
    root = fbb.end_table()
    return fbb.finish(root, b"UCR0")


def read_ucr0_payload(data: bytes) -> BtUploadCrashDataResponse:
    """Deserialize and validate a UCR0 FlatBuffers payload (honoring default status=3)."""
    root = _fb_root(data, b"UCR0")
    (f_status,) = _fb_fields(data, root, (1,))
    status = data[f_status] if f_status is not None else 3
    return BtUploadCrashDataResponse(status=status)


def build_gbq0_payload(query: BtGetVersionedBinaryQuery | Mapping[str, str], *, flag: bool | None = None) -> bytes:
    """Serialize a GBQ0 (BtMessageType::GetVersionedBinary = 7, RVA 0x21780) FlatBuffers payload."""
    if isinstance(query, Mapping):
        ordered = tuple(BtVersionedBinaryEntry(k, query[k]) for k in sorted(query))
        query_obj = BtGetVersionedBinaryQuery(entries=ordered, flag=bool(flag))
    else:
        query_obj = query if flag is None else BtGetVersionedBinaryQuery(query.entries, flag)

    fbb = CleanFlatBufferBuilder()
    entry_offsets: list[int] = []
    for item in query_obj.entries:
        name_off = fbb.create_string(item.name)
        ver_off = fbb.create_string(item.version)
        fbb.start_table()
        fbb.add_offset(6, ver_off)
        fbb.add_offset(4, name_off)
        entry_offsets.append(fbb.end_table())

    vec_off = fbb.create_offset_vector(entry_offsets)
    fbb.start_table()
    fbb.add_offset(4, vec_off)
    fbb.add_u8(6, int(bool(query_obj.flag)), 0)
    root = fbb.end_table()
    return fbb.finish(root, b"GBQ0")


def read_gbq0_payload(data: bytes) -> BtGetVersionedBinaryQuery:
    """Deserialize and validate a GBQ0 FlatBuffers payload."""
    root = _fb_root(data, b"GBQ0")
    f_vec, f_flag = _fb_fields(data, root, (4, 1))
    flag = bool(data[f_flag]) if f_flag is not None else False
    entries: list[BtVersionedBinaryEntry] = []
    for elem in _fb_read_offset_vector(data, f_vec):
        f_name, f_ver = _fb_fields(data, elem, (4, 4))
        entries.append(
            BtVersionedBinaryEntry(
                name=_fb_read_string(data, f_name),
                version=_fb_read_string(data, f_ver),
            )
        )
    return BtGetVersionedBinaryQuery(entries=tuple(entries), flag=flag)


class IbtCachePaths(NamedTuple):
    cache_dir: str
    stem: str
    fd: str
    bt: str
    btmc: str
    omc: str

    def as_dict(self) -> dict[str, str]:
        return {
            "cache_dir": self.cache_dir,
            ".fd": self.fd,
            ".bt": self.bt,
            ".btmc": self.btmc,
            ".omc": self.omc,
        }


def ibt_cache_dir(local_appdata: str = r"%LOCALAPPDATA%") -> PureWindowsPath:
    """Resolve %LOCALAPPDATA%\\ibt exactly like RVA 0xb9018..0xb909d."""
    if not local_appdata or not local_appdata.strip():
        raise ValueError("LOCALAPPDATA path must be non-empty")
    return PureWindowsPath(local_appdata) / "ibt"


def ibt_module_cache_paths(
    module_name: str,
    local_appdata: str = r"%LOCALAPPDATA%",
    *,
    prefix: str = "",
    is_admin: bool = False,
) -> IbtCachePaths:
    """Derive (.fd, .bt, .btmc, .omc) cache paths under %LOCALAPPDATA%\\ibt like RVA 0xbc0b0..0xbd260."""
    raw_name = prefix + module_name
    leaf = PureWindowsPath(raw_name).name
    if not leaf:
        raise ValueError("Module cache name must contain a filename component")
    stem = PureWindowsPath(leaf).stem if PureWindowsPath(leaf).suffix else leaf
    if is_admin:
        stem = f"{stem}_admin"
    root = ibt_cache_dir(local_appdata)
    return IbtCachePaths(
        cache_dir=str(root),
        stem=stem,
        fd=str(root / f"{stem}.fd"),
        bt=str(root / f"{stem}.bt"),
        btmc=str(root / f"{stem}.btmc"),
        omc=str(root / f"{stem}.omc"),
    )


def decode_cpuid_vendor(ebx: int, edx: int, ecx: int) -> bytes:
    """Assemble the 12-byte CPUID leaf-0 vendor string in EBX || EDX || ECX order."""
    return struct.pack("<3I", ebx & 0xFFFFFFFF, edx & 0xFFFFFFFF, ecx & 0xFFFFFFFF)


def is_genuine_intel_vendor(ebx: int, edx: int, ecx: int) -> bool:
    """Check CPUID leaf-0 registers against 'GenuineIntel' like RVA 0x1fd8ae..0x1fd8dd."""
    return (ebx & 0xFFFFFFFF, edx & 0xFFFFFFFF, ecx & 0xFFFFFFFF) == GENUINE_INTEL_REGS
