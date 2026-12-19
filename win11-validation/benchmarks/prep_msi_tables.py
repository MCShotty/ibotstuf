import hashlib
import os
from pathlib import Path
import shutil
import olefile

MSI_PATH = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\msi\KPEInstallerPackage.msi")
KPE_FILES = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\extracted\packages\KPEInstallerPackage\files")
TABLES_DIR = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\msi_tables")
MEMBERS_DIR = Path(r"C:\Users\23j20\Downloads\iBOT Article\work\runtime_bench\msi_members")

# MSI CFB stream name decoding (Microsoft Installer base64-like encoding)
_ALPH = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
def decode_msi_name(s: str) -> str:
    out = []
    for ch in s:
        cp = ord(ch)
        if 0x3800 <= cp < 0x4800:
            v = cp - 0x3800
            out.append(_ALPH[v & 0x3F])
            out.append(_ALPH[(v >> 6) & 0x3F])
        elif 0x4800 <= cp < 0x4840:
            out.append(_ALPH[cp - 0x4800])
        elif cp == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)

TABLES_DIR.mkdir(parents=True, exist_ok=True)
MEMBERS_DIR.mkdir(parents=True, exist_ok=True)

wanted = {"!File", "!_StringPool", "!_StringData"}
with olefile.OleFileIO(str(MSI_PATH)) as ole:
    for entry in ole.listdir():
        raw_name = "/".join(entry)
        dec = decode_msi_name(raw_name)
        if dec in wanted:
            data = ole.openstream(entry).read()
            (TABLES_DIR / dec).write_bytes(data)
            print(f"Extracted {dec}: {len(data)} B sha256={hashlib.sha256(data).hexdigest()}")

import sys
sys.path.insert(0, r"C:\Users\23j20\Downloads\iBOT Article\work\repo")
from ibot.tools.audit_package_btf0 import installed_files

files, table_shas = installed_files(TABLES_DIR, suffixes=(".bin", ".json"))
print(f"Cataloged {len(files)} installed files from MSI tables")

# Map filename -> actual extracted file under KPE_FILES
real_by_name = {}
for p in KPE_FILES.rglob("*"):
    if p.is_file():
        real_by_name.setdefault(p.name, p)

copied = 0
for fname, info in files.items():
    member = info["member"]
    src = real_by_name.get(fname)
    if src is None:
        raise FileNotFoundError(f"Missing extracted file for {fname} (member {member})")
    assert src.stat().st_size == info["size_bytes"], f"Size mismatch for {fname}: {src.stat().st_size} != {info['size_bytes']}"
    dst = MEMBERS_DIR / member
    if not dst.exists():
        shutil.copy2(src, dst)
    copied += 1
print(f"Populated {copied} member files in {MEMBERS_DIR}")
