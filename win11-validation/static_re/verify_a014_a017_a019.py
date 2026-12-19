"""Static RE verification for Lane A items A-014, A-015, A-016, A-017, and A-019.

Directly inspects ibtpgo64.dll, kpe_apo.sys, APO_PROCS64.dll,
DptfPolicyApplicationOptimizer.dll, and work/repo/ integrity checks.
"""
import hashlib
import json
import pathlib
import re
import struct
import ast
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
EXTRACTED = ROOT / "work" / "extracted"
KPE_DIR = EXTRACTED / r"packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
DTT_DIR = EXTRACTED / r"packages\DTTInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) Dynamic Tuning Technology Drivers\x64"
REPO = ROOT / "work" / "repo"
OUT = ROOT / "work" / "static_re" / "a014_a017_a019.json"


def disasm_range(pe: pefile.PE, data: bytes, start_rva: int, nbytes: int) -> list[dict]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    return [{
        "rva": hex(ins.address - imgbase),
        "bytes": ins.bytes.hex(),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
    } for ins in md.disasm(data[off:off + nbytes], imgbase + start_rva)]


def verify_a014(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # 1. PerformanceController around 0x10b823 and PCI enum around 0x10a3ce
    pc_dis = disasm_range(pe, ibtpgo_bytes, 0x10b800, 0x100)
    pci_dis = disasm_range(pe, ibtpgo_bytes, 0x10a3b0, 0xc0)

    pc_strs = {}
    for s in [b"VEN_10DE", b"SYSTEM\\CurrentControlSet\\Enum\\PCI", b"nvwgf2umx.dll"]:
        idx = ibtpgo_bytes.find(s)
        pc_strs[s.decode()] = hex(pe.get_rva_from_offset(idx)) if idx != -1 else None
    for s in ["VEN_10DE", "SYSTEM\\CurrentControlSet\\Enum\\PCI", "nvwgf2umx.dll"]:
        idx = ibtpgo_bytes.find(s.encode("utf-16le"))
        pc_strs[s + "_utf16"] = hex(pe.get_rva_from_offset(idx)) if idx != -1 else None

    # Check mt19937 seed 5489 (0x1571) near PerformanceController/hot thread code
    # Also check 0x1571 in .text around 0x100000..0x115000
    mt_hits = [hex(pe.get_rva_from_offset(m.start())) for m in list(re.finditer(b"\x71\x15\x00\x00", ibtpgo_bytes[:0x200000]))[:10]]

    # 2. kpe_apo.sys: \BaseNamedObjects\APOParameters, 0x268-byte records
    sys_bytes = (KPE_DIR / "kpe_apo.sys").read_bytes()
    sys_pe = pefile.PE(data=sys_bytes)
    sys_apo_param_a = sys_bytes.find(b"APOParameters")
    sys_apo_param_w = sys_bytes.find("APOParameters".encode("utf-16le"))
    sys_bname_w = sys_bytes.find("\\BaseNamedObjects\\APOParameters".encode("utf-16le"))
    sys_0x268_hits = [hex(sys_pe.get_rva_from_offset(m.start())) for m in list(re.finditer(b"\x68\x02\x00\x00", sys_bytes[:0x17000]))[:10]]

    # 3. APO_PROCS64.dll: HookMask
    apo_bytes = (KPE_DIR / "APO_PROCS64.dll").read_bytes()
    apo_pe = pefile.PE(data=apo_bytes)
    hookmask_a = apo_bytes.find(b"HookMask")
    hookmask_w = apo_bytes.find("HookMask".encode("utf-16le"))
    apo_strs = [m.group(0).decode("ascii", "replace") for m in re.finditer(rb"Hook[A-Za-z0-9_]*|APO[A-Za-z0-9_]*|ibtpgo[A-Za-z0-9_.]*", apo_bytes)][:25]

    # 4. DptfPolicyApplicationOptimizer.dll: prefetcher regs & RDT L3 CAT
    dptf_bytes = (DTT_DIR / "DptfPolicyApplicationOptimizer.dll").read_bytes()
    dptf_kws = {}
    for kw in [b"Prefetch", b"CAT", b"RDT", b"L3", b"MSR", b"0x1a4", b"0xc8f", b"0xc90", b"Clos", b"CLOS"]:
        dptf_kws[kw.decode()] = len(re.findall(kw, dptf_bytes, re.I))
    # Search for MSR 0x1A4 (IA32_MISC_ENABLE/prefetch) or 0xC90 (IA32_L3_MASK_0) or 0x1320 etc. in text
    dptf_pe = pefile.PE(data=dptf_bytes)
    dptf_pref_strs = sorted(set(m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[A-Za-z0-9_]{0,20}(?:Prefetch|L3Cat|Rdt|ClosMask|CosMask)[A-Za-z0-9_]{0,30}", dptf_bytes, re.I)))[:30]

    return {
        "perf_controller_strings": pc_strs,
        "mt19937_seed_5489_hits_in_first_2MB": mt_hits,
        "pc_disasm_0x10b800": pc_dis[:20],
        "pci_disasm_0x10a3b0": pci_dis[:20],
        "kpe_apo_sys": {
            "APOParameters_ascii_off": hex(sys_apo_param_a) if sys_apo_param_a != -1 else None,
            "APOParameters_utf16_off": hex(sys_apo_param_w) if sys_apo_param_w != -1 else None,
            "BaseNamedObjects_APOParameters_utf16_off": hex(sys_bname_w) if sys_bname_w != -1 else None,
            "imm_0x268_rvas": sys_0x268_hits,
        },
        "apo_procs64_dll": {
            "HookMask_ascii_off": hex(hookmask_a) if hookmask_a != -1 else None,
            "HookMask_utf16_off": hex(hookmask_w) if hookmask_w != -1 else None,
            "sample_strings": sorted(set(apo_strs)),
        },
        "dptf_policy": {
            "keyword_counts": dptf_kws,
            "sample_symbols_strings": dptf_pref_strs,
        },
    }


def verify_a015(ibtpgo_bytes: bytes, pe: pefile.PE) -> dict:
    # Check GSWriter (0x11f180, 0x11d7e0), 0xdc456, metadata ctor (0xd98d0, call 0xa3e91),
    # whole-module writer (0x14f410), apply_runtime_relocations (0xe1ba0), kind-0 reject (0xc3947, 0xc370a),
    # thunk overlap filter (0x183ee7), StaticBT (.modified.exe/.modified.dll)
    snippets = {
        "gswriter_0x11f180": disasm_range(pe, ibtpgo_bytes, 0x11f180, 0x60),
        "gswriter_0x11d7e0": disasm_range(pe, ibtpgo_bytes, 0x11d7e0, 0x60),
        "source_thunk_0xdc456": disasm_range(pe, ibtpgo_bytes, 0xdc440, 0x50),
        "meta_ctor_0xd98d0": disasm_range(pe, ibtpgo_bytes, 0xd98d0, 0x50),
        "meta_call_0xa3e91": disasm_range(pe, ibtpgo_bytes, 0xa3e80, 0x28),
        "whole_module_writer_0x14f410": disasm_range(pe, ibtpgo_bytes, 0x14f410, 0x40),
        "apply_runtime_relocs_0xe1ba0": disasm_range(pe, ibtpgo_bytes, 0xe1ba0, 0x60),
        "live_kind0_0xc3947": disasm_range(pe, ibtpgo_bytes, 0xc3938, 0x38),
        "staticbt_kind0_0xc370a": disasm_range(pe, ibtpgo_bytes, 0xc36f8, 0x38),
        "thunk_overlap_0x183ee7": disasm_range(pe, ibtpgo_bytes, 0x183ed8, 0x40),
    }
    mod_exe = ibtpgo_bytes.find(b".modified.exe")
    mod_dll = ibtpgo_bytes.find(b".modified.dll")
    mod_exe_w = ibtpgo_bytes.find(".modified.exe".encode("utf-16le"))
    mod_dll_w = ibtpgo_bytes.find(".modified.dll".encode("utf-16le"))
    return {
        "snippets": {k: v[:14] for k, v in snippets.items()},
        "staticbt_strings": {
            ".modified.exe_ascii": hex(pe.get_rva_from_offset(mod_exe)) if mod_exe != -1 else None,
            ".modified.dll_ascii": hex(pe.get_rva_from_offset(mod_dll)) if mod_dll != -1 else None,
            ".modified.exe_utf16": hex(pe.get_rva_from_offset(mod_exe_w)) if mod_exe_w != -1 else None,
            ".modified.dll_utf16": hex(pe.get_rva_from_offset(mod_dll_w)) if mod_dll_w != -1 else None,
        },
        "fixups_rejected_rva": hex(pe.get_rva_from_offset(ibtpgo_bytes.find(b"fixups_rejected"))) if ibtpgo_bytes.find(b"fixups_rejected") != -1 else None,
    }


def verify_a016_a017_a019() -> dict:
    # A-016: counts
    ref_files = sorted(str(p.relative_to(REPO)) for p in (REPO / "ibot/reference").rglob("*") if p.is_file())
    hist_md = sorted(p.name for p in (REPO / "ibot/evidence/historical-chapters").glob("*.md"))
    hist_idx = (REPO / "ibot/evidence/historical-chapters/index.json").exists()
    rc = json.loads((REPO / "ibot/evidence/retained-checkpoints.json").read_text(encoding="utf-8"))

    # A-017: independently verify DISC-01..DISC-10 on disk
    ev_dir = REPO / "ibot/evidence/intel-1.0.10072.1125"
    missing_5 = [
        "ibtpgo-full-binary-anatomy.json",
        "wine-translated-handler-unwind.json",
        "cleanroom-translated-handler-unwind.json",
        "ibtpgo-pdata-symbol-index.json",
        "apo-config-policy-summary.json",
    ]
    missing_check = {fn: (ev_dir / fn).exists() for fn in missing_5}

    mono_p = ev_dir / "package-mono-miss-promotion.json"
    mono_raw = mono_p.read_bytes()
    mono_lf = mono_raw.replace(b"\r\n", b"\n")
    mono_hashes = {
        "raw_sha256": hashlib.sha256(mono_raw).hexdigest(),
        "lf_sha256": hashlib.sha256(mono_lf).hexdigest(),
        "doc_cited": "af1391d62f05ae8376a105170764845b47aba1b8536da407f2b90feedd1b8558",
    }

    # Check OPTIMIZATION-PARITY.md headings
    op_txt = (REPO / "ibot/docs/OPTIMIZATION-PARITY.md").read_text(encoding="utf-8")
    nums = [int(m.group(1)) for m in re.finditer(r"^## Reconstruction (\d+)\b", op_txt, re.M)]
    missing_recon = [n for n in range(1, max(nums) + 1) if n not in set(nums)]

    # Check docs/ARCHITECTURE.md line 55
    arch_lines = (REPO / "docs/ARCHITECTURE.md").read_text(encoding="utf-8").splitlines()
    arch_55 = arch_lines[54] if len(arch_lines) >= 55 else None

    # Count test_* methods across ibot/tests/*.py
    test_files = sorted((REPO / "ibot/tests").glob("test_*.py"))
    test_methods = 0
    for tf in test_files:
        tree = ast.parse(tf.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                test_methods += 1

    # Check REVERSE-ENGINEERING.md claims of 256 tests
    re_md = (REPO / "docs/reference/REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    has_256 = "256/256" in re_md or "256 tests" in re_md

    # A-019: verify patch already applied
    patch_txt = (REPO / "patches/audit_package_mono_compiler_intake.patch").read_text(encoding="utf-8")
    intake_lines = (REPO / "ibot/tools/audit_package_mono_compiler_intake.py").read_text(encoding="utf-8").splitlines()
    intake_420_435 = [f"{i+1}: {intake_lines[i]}" for i in range(419, min(435, len(intake_lines)))]

    return {
        "A-016": {
            "reference_files_count": len(ref_files),
            "historical_chapters_md_count": len(hist_md),
            "historical_index_exists": hist_idx,
            "retained_checkpoints_keys": list(rc.keys()) if isinstance(rc, dict) else len(rc),
        },
        "A-017": {
            "missing_5_receipts_exist": missing_check,
            "mono_miss_promotion_hashes": mono_hashes,
            "optimization_parity_headings_count": len(nums),
            "optimization_parity_missing_nums": missing_recon,
            "architecture_md_line_55": arch_55,
            "binary_anatomy_py_actual_exists": (REPO / "ibot/reference/binary_anatomy.py").exists(),
            "test_files_count": len(test_files),
            "test_methods_count": test_methods,
            "re_md_claims_256": has_256,
        },
        "A-019": {
            "patch_text": patch_txt,
            "intake_lines_420_435": intake_420_435,
        },
    }


def main():
    ibtpgo_bytes = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=ibtpgo_bytes)
    out = {
        "A-014": verify_a014(ibtpgo_bytes, pe),
        "A-015": verify_a015(ibtpgo_bytes, pe),
        **verify_a016_a017_a019(),
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("A-014 pc_strs:", out["A-014"]["perf_controller_strings"], "mt5489:", out["A-014"]["mt19937_seed_5489_hits_in_first_2MB"])
    print("A-014 kpe_apo.sys:", out["A-014"]["kpe_apo_sys"], "APO_PROCS64:", out["A-014"]["apo_procs64_dll"])
    print("A-014 dptf:", out["A-014"]["dptf_policy"]["keyword_counts"])
    print("A-015 staticbt:", out["A-015"]["staticbt_strings"], "fixups_rejected:", out["A-015"]["fixups_rejected_rva"])
    print("A-016:", out["A-016"])
    print("A-017:", json.dumps(out["A-017"], indent=2))
    print("A-019 intake 420-435:", out["A-019"]["intake_lines_420_435"])


if __name__ == "__main__":
    main()
