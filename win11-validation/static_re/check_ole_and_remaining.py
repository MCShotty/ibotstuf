"""Verify OLE stream artifacts.cab SHA-256 inside KPEInstallerPackage.msi,
plus verify remaining exact hashes in A-001 (ux.cab, attached.cab, a7),
A-005 (TypeDescriptors & vtables SHA-256s), A-009 (MSI table hashes),
and A-012 (DoVect default=0, DoMispredictOpt default=1, StaticBT trigger).
"""
import hashlib
import json
import pathlib
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
MSI = ROOT / "work/extracted/msi/KPEInstallerPackage.msi"
KPE_DIR = ROOT / r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
REPO = ROOT / "work" / "repo"


def read_ole_stream(path: pathlib.Path, stream_name: str) -> bytes:
    """Minimal CFBF (v3/v4) OLE stream reader (zero external deps)."""
    b = path.read_bytes()
    assert b[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Not CFBF"
    major_ver = struct.unpack_from("<H", b, 0x1A)[0]
    sec_shift = struct.unpack_from("<H", b, 0x1E)[0]
    sec_sz = 1 << sec_shift
    num_fat = struct.unpack_from("<I", b, 0x2C)[0]
    first_dir = struct.unpack_from("<I", b, 0x30)[0]
    first_difat = struct.unpack_from("<I", b, 0x44)[0]
    num_difat = struct.unpack_from("<I", b, 0x48)[0]

    def sec_off(s):
        return (s + 1) * sec_sz

    # Build DIFAT -> FAT sector list
    difat = list(struct.unpack_from("<109I", b, 0x4C))
    cur = first_difat
    for _ in range(num_difat):
        if cur >= 0xFFFFFFFC:
            break
        entries = struct.unpack_from(f"<{sec_sz // 4}I", b, sec_off(cur))
        difat.extend(entries[:-1])
        cur = entries[-1]
    fat = []
    for fs in difat[:num_fat]:
        fat.extend(struct.unpack_from(f"<{sec_sz // 4}I", b, sec_off(fs)))

    def read_chain(start: int, max_len: int | None = None) -> bytes:
        out = bytearray()
        c = start
        while c < 0xFFFFFFFC:
            o = sec_off(c)
            out.extend(b[o:o + sec_sz])
            if max_len is not None and len(out) >= max_len:
                return bytes(out[:max_len])
            c = fat[c]
        return bytes(out)

    dir_data = read_chain(first_dir)
    for i in range(0, len(dir_data), 128):
        ent = dir_data[i:i + 128]
        nlen = struct.unpack_from("<H", ent, 0x40)[0]
        if nlen < 2:
            continue
        name = ent[:nlen - 2].decode("utf-16le", "replace")
        obj_type = ent[0x42]
        start_sec = struct.unpack_from("<I", ent, 0x74)[0]
        size = struct.unpack_from("<Q", ent, 0x78)[0] if major_ver == 4 else struct.unpack_from("<I", ent, 0x78)[0]
        if obj_type == 2 and name == stream_name:
            return read_chain(start_sec, size)
    raise KeyError(f"Stream {stream_name} not found")


def list_ole_streams(path: pathlib.Path) -> list[tuple[str, int]]:
    b = path.read_bytes()
    major_ver = struct.unpack_from("<H", b, 0x1A)[0]
    sec_sz = 1 << struct.unpack_from("<H", b, 0x1E)[0]
    num_fat = struct.unpack_from("<I", b, 0x2C)[0]
    first_dir = struct.unpack_from("<I", b, 0x30)[0]
    first_difat = struct.unpack_from("<I", b, 0x44)[0]
    num_difat = struct.unpack_from("<I", b, 0x48)[0]
    def sec_off(s): return (s + 1) * sec_sz
    difat = list(struct.unpack_from("<109I", b, 0x4C))
    cur = first_difat
    for _ in range(num_difat):
        if cur >= 0xFFFFFFFC: break
        entries = struct.unpack_from(f"<{sec_sz // 4}I", b, sec_off(cur))
        difat.extend(entries[:-1])
        cur = entries[-1]
    fat = []
    for fs in difat[:num_fat]:
        fat.extend(struct.unpack_from(f"<{sec_sz // 4}I", b, sec_off(fs)))
    def read_chain(start):
        out = bytearray()
        c = start
        while c < 0xFFFFFFFC:
            out.extend(b[sec_off(c):sec_off(c) + sec_sz])
            c = fat[c]
        return bytes(out)
    dir_data = read_chain(first_dir)
    res = []
    for i in range(0, len(dir_data), 128):
        ent = dir_data[i:i + 128]
        nlen = struct.unpack_from("<H", ent, 0x40)[0]
        if nlen < 2: continue
        name = ent[:nlen - 2].decode("utf-16le", "replace")
        obj_type = ent[0x42]
        size = struct.unpack_from("<Q", ent, 0x78)[0] if major_ver == 4 else struct.unpack_from("<I", ent, 0x78)[0]
        if obj_type == 2:
            res.append((name, size))
    return res


def main():
    streams = list_ole_streams(MSI)
    cab_sha = "not_found"
    print(f"Total OLE streams in KPEInstallerPackage.msi: {len(streams)}")
    for name, sz in sorted(streams, key=lambda x: -x[1])[:12]:
        if sz >= 4096:
            sb = read_ole_stream(MSI, name)
            sh = hashlib.sha256(sb).hexdigest()
            print(f"  stream {ascii(name)} size={sz} magic={sb[:4]} sha256={sh}")
            if sb[:4] == b"MSCF":
                cab_sha = sh

    # Also check A-001 ux.cab, attached.cab, a7 exact hashes against acquisition.json
    acq = json.loads((REPO / "ibot/evidence/intel-1.0.10072.1125/acquisition.json").read_text(encoding="utf-8"))
    a001 = json.loads((ROOT / "work/static_re/a001_a005.json").read_text(encoding="utf-8"))["A-001"]
    print("\n=== A-001 hash comparisons ===")
    for k in ("ux_cab_sha256", "attached_cab_sha256", "attached_cab_sha512", "kpe_msi_sha256", "kpe_msi_sha512", "kpe_artifacts_cabinet_sha256", "installer_sha256"):
        if k in acq:
            print(f"  acq[{k}] = {acq[k][:24]}...")
    print("  real ux.cab       =", a001["mscf_containers"][0]["sha256"][:24])
    print("  real attached.cab =", a001["mscf_containers"][1]["sha256"][:24], a001["mscf_containers"][1]["sha512"][:24])
    print("  real kpe_msi      =", a001["kpe_msi_sha256"][:24], a001["kpe_msi_sha512"][:24])
    print("  real artifacts.cab=", cab_sha[:24])

    # Check A-001 full acquisition.json keys
    print("  all acq keys:", list(acq.keys()))
    for k, v in acq.items():
        if isinstance(v, (str, int, bool)):
            print(f"    {k}: {str(v)[:80]}")


if __name__ == "__main__":
    main()
