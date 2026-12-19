"""Comprehensive unit tests for ibot.reference.binary_anatomy (Reconstruction 803)."""

from __future__ import annotations

import hashlib
import struct
import unittest

from ibot.reference.binary_anatomy import (
    AGLF_V4_MAGIC,
    BT_MESSAGE_BUILDER_RVAS,
    BT_MESSAGE_HEADER_SIZE,
    BT_MESSAGE_TYPE_NAMES,
    BtGetTraceQuery,
    BtGetVersionedBinaryQuery,
    BtHashIdentity,
    BtMessageHeader,
    BtPdbIdentity,
    BtTraceModuleQuery,
    BtUploadCrashDataQuery,
    BtUploadCrashDataResponse,
    BtVersionedBinaryEntry,
    CABINET_COMPRESSAPI_ORDINALS,
    CleanFlatBufferBuilder,
    GENUINE_INTEL_REGS,
    LINK_ORDER_ZONES,
    TEXT_SPLIT_BOUNDARY_RVA,
    UNW_FLAG_CHAININFO,
    WIN_COMPRESSOR_SLOTS,
    WIN_COMPRESSOR_VTABLE_RVA,
    build_gbq0_payload,
    build_gtq0_payload,
    build_gtr0_payload,
    build_ucq0_payload,
    build_ucr0_payload,
    decode_cpuid_vendor,
    extract_msvc_rtti,
    frame_win_compressor_payload,
    ibt_cache_dir,
    ibt_module_cache_paths,
    is_genuine_intel_vendor,
    partition_pdata_entries,
    read_gbq0_payload,
    read_gtq0_payload,
    read_gtr0_payload,
    read_ucq0_payload,
    read_ucr0_payload,
    unframe_win_compressor_payload,
    unwrap_bt_message,
    validate_message_header,
    wrap_bt_message,
    zone_for_rva,
)


def _build_synthetic_btf0_profile(
    module_name: str = "Cyberpunk2077.exe",
    profile_version: int = 1,
    branch_count: int = 2,
    range_count: int = 1,
) -> bytes:
    """Build a self-contained BTF0 FlatBuffer matching read_gtr0_payload & profile_vectors layout."""
    fbb = CleanFlatBufferBuilder()

    # Branch records: 40 bytes each; Range records: 32 bytes each
    branch_bytes = b"".join(
        struct.pack("<5Q", 0x1000 + i * 0x20, 0x1040 + i * 0x20, 100 + i, 5 + i, 1)
        for i in range(branch_count)
    )
    range_bytes = b"".join(
        struct.pack("<4Q", 0x2000 + i * 0x40, 0x2030 + i * 0x40, 250 + i, 0)
        for i in range(range_count)
    )

    fbb._prep(8, len(branch_bytes) + 4)
    if branch_bytes:
        fbb._buf[0:0] = branch_bytes
    branches_vec = fbb._prepend_u32(branch_count)

    fbb._prep(8, len(range_bytes) + 4)
    if range_bytes:
        fbb._buf[0:0] = range_bytes
    ranges_vec = fbb._prepend_u32(range_count)

    mname_off = fbb.create_string(module_name)
    fbb.start_table()
    fbb.add_offset(4, mname_off)
    desc_table = fbb.end_table()

    fbb.start_table()
    fbb.add_offset(6, desc_table)
    mod_entry = fbb.end_table()

    mods_vec = fbb.create_offset_vector((mod_entry,))

    fbb.start_table()
    fbb.add_offset(10, ranges_vec)
    fbb.add_offset(8, branches_vec)
    fbb.add_offset(6, mods_vec)
    fbb.add_u32(4, profile_version, default=0)
    root = fbb.end_table()
    return fbb.finish(root, b"BTF0")


class BinaryAnatomyTests(unittest.TestCase):
    def test_13_link_order_zones_and_dual_toolchain_split_invariant(self) -> None:
        self.assertEqual(len(LINK_ORDER_ZONES), 13)
        self.assertEqual(LINK_ORDER_ZONES[0].start_rva, 0x0001000)
        self.assertEqual(LINK_ORDER_ZONES[4].end_rva, TEXT_SPLIT_BOUNDARY_RVA)
        self.assertEqual(LINK_ORDER_ZONES[5].start_rva, TEXT_SPLIT_BOUNDARY_RVA)
        self.assertEqual(LINK_ORDER_ZONES[-1].end_rva, 0x1753000)

        for zone in LINK_ORDER_ZONES:
            self.assertEqual(zone_for_rva(zone.start_rva), zone)
            self.assertEqual(zone_for_rva(zone.end_rva - 1), zone)

        with self.assertRaises(ValueError):
            zone_for_rva(0x0000FFF)
        with self.assertRaises(ValueError):
            zone_for_rva(0x1753000)

        entries: list[tuple[int, int, int, int]] = []
        for idx, zone in enumerate(LINK_ORDER_ZONES):
            base = zone.start_rva + 0x10
            # Every zone gets two root functions (version=1, flags=0 -> byte0=0x01)
            entries.append((base, base + 0x20, 0x1753100 + idx * 0x20, 0x01))
            entries.append((base + 0x30, base + 0x50, 0x1753108 + idx * 0x20, 0x01))
            # Only MSVC PGO suffix zones (>= 0x02089f0) get UNW_FLAG_CHAININFO cold fragments (byte0=0x21)
            if zone.start_rva >= TEXT_SPLIT_BOUNDARY_RVA:
                entries.append((base + 0x60, base + 0x78, 0x1753110 + idx * 0x20, (UNW_FLAG_CHAININFO << 3) | 1))

        anatomy = partition_pdata_entries(entries)
        self.assertEqual(anatomy.unsplit_prefix_roots, 10)
        self.assertEqual(anatomy.unsplit_prefix_chained, 0)
        self.assertEqual(anatomy.split_suffix_roots, 16)
        self.assertEqual(anatomy.split_suffix_chained, 8)
        self.assertEqual(anatomy.root_functions, 26)
        self.assertEqual(anatomy.chained_fragments, 8)
        self.assertEqual(anatomy.total_entries, 34)
        for z_summary in anatomy.zones[:5]:
            self.assertEqual(z_summary.chained_fragments, 0)
        for z_summary in anatomy.zones[5:]:
            self.assertEqual(z_summary.chained_fragments, 1)

    def test_partition_pdata_entries_rejects_invalid_ordering_and_unwind_versions(self) -> None:
        with self.assertRaises(ValueError):
            partition_pdata_entries((), zones=())

        # Non-monotonic entries
        with self.assertRaises(ValueError):
            partition_pdata_entries([
                (0x1100, 0x1140, 0x1753100, 0x01),
                (0x1120, 0x1160, 0x1753110, 0x01),
            ])

        # Invalid AMD64 UNWIND_INFO version (3)
        with self.assertRaises(ValueError):
            partition_pdata_entries([
                (0x1100, 0x1140, 0x1753100, 0x03),
            ])

    def test_extract_msvc_rtti_recovers_type_descriptors_cols_and_vtables(self) -> None:
        image_base = 0x180000000
        text_range = (0x0001000, 0x1753000)
        rdata_range = (0x1753000, 0x1756000)
        data_range = (0x215B000, 0x215C000)
        mapped = bytearray(0x215C000)

        type_info_vft_va = image_base + 0x1753020

        # TypeDescriptor 1 in .data: WinCompressor
        td1_rva = 0x215B100
        td1_name = b".?AVWinCompressor@ibt@@\x00"
        struct.pack_into("<2Q", mapped, td1_rva, type_info_vft_va, 0)
        mapped[td1_rva + 16 : td1_rva + 16 + len(td1_name)] = td1_name

        # TypeDescriptor 2 in .rdata: IpcClientChannel
        td2_rva = 0x1753200
        td2_name = b".?AVIpcClientChannel@ipc@skr@@\x00"
        struct.pack_into("<2Q", mapped, td2_rva, type_info_vft_va, 0)
        mapped[td2_rva + 16 : td2_rva + 16 + len(td2_name)] = td2_name

        # CompleteObjectLocators in .rdata (sig=1, offset=0, cd_offset=0, td_rva, chd_rva, self_rva)
        col1_rva = 0x1753400
        col2_rva = 0x1753440
        chd_rva = 0x1753500
        struct.pack_into("<6I", mapped, col1_rva, 1, 0, 0, td1_rva, chd_rva, col1_rva)
        struct.pack_into("<6I", mapped, col2_rva, 1, 8, 0, td2_rva, chd_rva, col2_rva)

        # Vtable 1: [col1_va, 4 WinCompressor method VAs, 0 terminator]
        vt1_meta_rva = 0x1753800
        struct.pack_into("<Q", mapped, vt1_meta_rva, image_base + col1_rva)
        for idx, fn_rva in enumerate(WIN_COMPRESSOR_SLOTS):
            struct.pack_into("<Q", mapped, vt1_meta_rva + 8 * (idx + 1), image_base + fn_rva)

        # Vtable 2 immediately following vtable 1 without zero padding (terminated by col_meta_rvas check!)
        vt2_meta_rva = vt1_meta_rva + 8 * (1 + len(WIN_COMPRESSOR_SLOTS))
        ipc_slots = (0x0023FFD, 0x00319FC)
        struct.pack_into("<Q", mapped, vt2_meta_rva, image_base + col2_rva)
        for idx, fn_rva in enumerate(ipc_slots):
            struct.pack_into("<Q", mapped, vt2_meta_rva + 8 * (idx + 1), image_base + fn_rva)

        rtti = extract_msvc_rtti(
            mapped,
            image_base,
            rdata_range=rdata_range,
            text_range=text_range,
            data_range=data_range,
        )
        self.assertEqual(len(rtti.type_descriptors), 2)
        self.assertEqual(len(rtti.complete_object_locators), 2)
        self.assertEqual(len(rtti.vtables), 2)
        self.assertEqual(rtti.total_virtual_slots, 6)
        self.assertEqual(rtti.vtables[0].mangled_name, ".?AVWinCompressor@ibt@@")
        self.assertEqual(rtti.vtables[0].methods, WIN_COMPRESSOR_SLOTS)
        self.assertEqual(rtti.vtables[1].mangled_name, ".?AVIpcClientChannel@ipc@skr@@")
        self.assertEqual(rtti.vtables[1].vtable_offset, 8)
        self.assertEqual(rtti.vtables[1].methods, ipc_slots)

    def test_win_compressor_framing_and_aglf_constants(self) -> None:
        self.assertEqual(CABINET_COMPRESSAPI_ORDINALS, (30, 31, 33, 35, 40, 43, 45))
        self.assertEqual(AGLF_V4_MAGIC, b"AGLF\x04\x00\x00\x00")
        self.assertEqual(WIN_COMPRESSOR_VTABLE_RVA, 0x1EC2A28)
        self.assertEqual(WIN_COMPRESSOR_SLOTS, (0x0053800, 0x0053870, 0x00539E0, 0x0053AE0))

        payload = b"compressed-flatbuffer-stream"
        framed = frame_win_compressor_payload(payload, 4096)
        self.assertEqual(len(framed), 8 + len(payload))
        self.assertEqual(struct.unpack_from("<2I", framed, 0), (len(payload), 4096))

        raw, uncomp_len = unframe_win_compressor_payload(framed)
        self.assertEqual(raw, payload)
        self.assertEqual(uncomp_len, 4096)

        with self.assertRaises(ValueError):
            unframe_win_compressor_payload(b"\x01\x02\x03")
        with self.assertRaises(ValueError):
            unframe_win_compressor_payload(framed[:-1])
        with self.assertRaises(ValueError):
            frame_win_compressor_payload(payload, -1)

    def test_57_message_header_vectors_and_packet_wrapping(self) -> None:
        # 48 accepted vectors (major in {0, 1} x minor in {0, 1, 255} x message_type in 1..8)
        vectors: list[tuple[int, int, int, int, bool]] = []
        for major in (0, 1):
            for minor in (0, 1, 255):
                for msg_type in range(1, 9):
                    vectors.append((major, minor, msg_type, 16 + msg_type * 4, True))
        # 9 rejected boundary vectors
        rejected = [
            (2, 0, 1, 16, False),       # major == 2 rejected
            (255, 0, 1, 64, False),     # major == 255 rejected
            (1, 0, 0, 16, False),       # message_type == 0 (Invalid) rejected
            (1, 0, 9, 16, False),       # message_type == 9 (> 8) rejected
            (1, 0, 0xFFFF, 32, False),  # uint16 max message_type rejected
            (1, 0, 1, 0, False),        # total_size == 0 (< 16) rejected
            (1, 0, 1, 1, False),        # total_size == 1 (< 16) rejected
            (1, 0, 8, 15, False),       # total_size == 15 (< 16) rejected
            (2, 1, 0, 8, False),        # multi-field invalid rejected
        ]
        vectors.extend(rejected)
        self.assertEqual(len(vectors), 57)

        accepted_count = 0
        rejected_count = 0
        for major, minor, mtype, tsize, expected in vectors:
            got = validate_message_header(major, minor, mtype, tsize)
            self.assertEqual(got, expected, f"Vector {(major, minor, mtype, tsize)} -> {got} != {expected}")
            if got:
                accepted_count += 1
            else:
                rejected_count += 1
        self.assertEqual((accepted_count, rejected_count), (48, 9))

        pkt = wrap_bt_message(1, b"GTQ0payload", correlation_id=0xCAFEBABE12345678)
        hdr, body = unwrap_bt_message(pkt)
        self.assertEqual(hdr.major_version, 1)
        self.assertEqual(hdr.minor_version, 0)
        self.assertEqual(hdr.message_type, 1)
        self.assertEqual(hdr.type_name, "BtMessageType::GetTrace")
        self.assertEqual(hdr.total_size, BT_MESSAGE_HEADER_SIZE + len(b"GTQ0payload"))
        self.assertEqual(hdr.correlation_id, 0xCAFEBABE12345678)
        self.assertEqual(body, b"GTQ0payload")
        self.assertEqual(len(BT_MESSAGE_TYPE_NAMES), 9)
        self.assertEqual(set(BT_MESSAGE_BUILDER_RVAS), {"GTQ0", "GTR0", "UCQ0", "UCR0", "GBQ0"})

        with self.assertRaises(ValueError):
            wrap_bt_message(9, b"bad")
        with self.assertRaises(ValueError):
            unwrap_bt_message(pkt[:-1])
        with self.assertRaises(ValueError):
            BtMessageHeader.from_bytes(b"short")

    def test_all_five_skr_ipc_flatbuffers_codecs_roundtrip_and_malformed_checks(self) -> None:
        # 1. GTQ0 (GetTrace = 1)
        empty_gtq0 = build_gtq0_payload(BtGetTraceQuery())
        self.assertEqual(len(empty_gtq0), 28)
        self.assertEqual(read_gtq0_payload(empty_gtq0), BtGetTraceQuery())

        flagged_empty_gtq0 = build_gtq0_payload(BtGetTraceQuery(flag=True))
        self.assertEqual(len(flagged_empty_gtq0), 32)
        self.assertEqual(
            hashlib.sha256(flagged_empty_gtq0).hexdigest(),
            "0ea917ba6116fe9d048b93b6bbf05d6c92722f6a25e798fc01fe72fd270430ae",
        )
        self.assertEqual(read_gtq0_payload(flagged_empty_gtq0), BtGetTraceQuery(flag=True))

        guid = bytes(range(16))
        sha512 = bytes(range(64))
        rich_gtq0_obj = BtGetTraceQuery(
            modules=(
                BtTraceModuleQuery(
                    module_name="Cyberpunk2077.exe",
                    process_name="Cyberpunk2077.exe",
                    app_version="2.2",
                    pdb=BtPdbIdentity(guid=guid, age=1),
                ),
                BtTraceModuleQuery(
                    module_name="nvwgf2umx.dll",
                    process_name="Cyberpunk2077.exe",
                    app_version="32.0.15",
                    file_hash=BtHashIdentity(digest=sha512, algorithm=2, kind=1),
                ),
            ),
            flag=True,
        )
        rich_gtq0_bytes = build_gtq0_payload(rich_gtq0_obj)
        self.assertEqual(read_gtq0_payload(rich_gtq0_bytes), rich_gtq0_obj)

        with self.assertRaises(ValueError):
            build_gtq0_payload(
                BtGetTraceQuery(modules=(BtTraceModuleQuery("bad.exe", pdb=BtPdbIdentity(b"short", 1)),))
            )

        # 2. GTR0 (GetTraceResponse = 2) with 16-byte aligned nested BTF0
        synthetic_btf0 = _build_synthetic_btf0_profile("Cyberpunk2077.exe", profile_version=4, branch_count=3, range_count=2)
        gtr0_bytes = build_gtr0_payload(status=1, trace_name="cp2077_retail_trace", btf0_profile=synthetic_btf0)
        btf0_pos = gtr0_bytes.find(b"BTF0") - 4
        self.assertGreaterEqual(btf0_pos, 16)
        self.assertEqual(btf0_pos % 16, 0, "Nested BTF0 buffer inside GTR0 must be 16-byte aligned")

        parsed_gtr0 = read_gtr0_payload(gtr0_bytes)
        self.assertEqual(parsed_gtr0["status"], 1)
        self.assertEqual(parsed_gtr0["trace_name"], "cp2077_retail_trace")
        self.assertEqual(parsed_gtr0["profile_version"], 4)
        self.assertEqual(parsed_gtr0["modules"], ("Cyberpunk2077.exe",))
        self.assertEqual(parsed_gtr0["branch_rows"], 3)
        self.assertEqual(parsed_gtr0["range_rows"], 2)

        # Also test GTR0 with default status=0 omission
        gtr0_default = build_gtr0_payload(status=0, trace_name="trace0", btf0_profile=synthetic_btf0)
        self.assertEqual(read_gtr0_payload(gtr0_default)["status"], 0)
        with self.assertRaises(ValueError):
            build_gtr0_payload(btf0_profile=b"INVALID_PROFILE_BYTES")

        # 3. UCQ0 (UploadCrashData = 3)
        ucq0_obj = BtUploadCrashDataQuery(application_name="Cyberpunk2077.exe", crash_data=b"\x01\x02\x03\x04\xaa\xbb")
        ucq0_bytes = build_ucq0_payload(ucq0_obj)
        self.assertEqual(read_ucq0_payload(ucq0_bytes), ucq0_obj)

        # 4. UCR0 (UploadCrashDataResponse = 4, schema default status = 3 omitted from table)
        ucr0_default = build_ucr0_payload(BtUploadCrashDataResponse(status=3))
        self.assertEqual(
            hashlib.sha256(ucr0_default).hexdigest(),
            "60917a547f6a59c63613178449dab19e5dce6653303bdf3959e2636a42a80736",
        )
        self.assertEqual(read_ucr0_payload(ucr0_default), BtUploadCrashDataResponse(status=3))

        ucr0_custom = build_ucr0_payload(BtUploadCrashDataResponse(status=1))
        self.assertGreater(len(ucr0_custom), len(ucr0_default))
        self.assertEqual(read_ucr0_payload(ucr0_custom), BtUploadCrashDataResponse(status=1))

        # 5. GBQ0 (GetVersionedBinary = 7)
        gbq0_from_map = build_gbq0_payload({"Cyberpunk2077.exe": "2.20", "nvwgf2umx.dll": "32.0.15"}, flag=True)
        parsed_gbq0 = read_gbq0_payload(gbq0_from_map)
        self.assertTrue(parsed_gbq0.flag)
        self.assertEqual(
            parsed_gbq0.entries,
            (
                BtVersionedBinaryEntry("Cyberpunk2077.exe", "2.20"),
                BtVersionedBinaryEntry("nvwgf2umx.dll", "32.0.15"),
            ),
        )

        # Malformed FlatBuffers checks
        with self.assertRaises(ValueError):
            read_gtq0_payload(b"short")
        with self.assertRaises(ValueError):
            read_ucq0_payload(b"\x0c\x00\x00\x00XXXX\x00\x00\x00\x00")
        with self.assertRaises(ValueError):
            read_gbq0_payload(b"\xff\x00\x00\x00GBQ0\x00\x00\x00\x00")

    def test_ibt_module_cache_paths_and_admin_suffix(self) -> None:
        self.assertEqual(str(ibt_cache_dir(r"C:\Users\Dev\AppData\Local")), r"C:\Users\Dev\AppData\Local\ibt")
        with self.assertRaises(ValueError):
            ibt_cache_dir("   ")
        with self.assertRaises(ValueError):
            ibt_module_cache_paths("C:\\")

        user_paths = ibt_module_cache_paths(r"C:\Games\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe")
        self.assertEqual(user_paths.stem, "Cyberpunk2077")
        self.assertEqual(user_paths.bt, r"%LOCALAPPDATA%\ibt\Cyberpunk2077.bt")
        self.assertEqual(user_paths.fd, r"%LOCALAPPDATA%\ibt\Cyberpunk2077.fd")
        self.assertEqual(user_paths.btmc, r"%LOCALAPPDATA%\ibt\Cyberpunk2077.btmc")
        self.assertEqual(user_paths.omc, r"%LOCALAPPDATA%\ibt\Cyberpunk2077.omc")
        self.assertEqual(set(user_paths.as_dict()), {"cache_dir", ".fd", ".bt", ".btmc", ".omc"})

        admin_paths = ibt_module_cache_paths("Cyberpunk2077.exe", is_admin=True)
        self.assertEqual(admin_paths.stem, "Cyberpunk2077_admin")
        self.assertEqual(admin_paths.bt, r"%LOCALAPPDATA%\ibt\Cyberpunk2077_admin.bt")

    def test_cpuid_genuine_intel_vendor_check(self) -> None:
        self.assertEqual(decode_cpuid_vendor(*GENUINE_INTEL_REGS), b"GenuineIntel")
        self.assertTrue(is_genuine_intel_vendor(*GENUINE_INTEL_REGS))

        amd_regs = (0x68747541, 0x69746E65, 0x444D4163)
        self.assertEqual(decode_cpuid_vendor(*amd_regs), b"AuthenticAMD")
        self.assertFalse(is_genuine_intel_vendor(*amd_regs))


if __name__ == "__main__":
    unittest.main()
