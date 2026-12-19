"""Find and disassemble the exact Intel AddComputeEFLAGS lowering (`ADD8mi [slot], 0; SETCCm [dst], 4`)
and verify the default values of key pass flags (DoVect, DoMispredictOpt, DoReorderData, etc.)
and also inspect the 4 geekbench_avx2.exe xref contexts + KPEInstallerPackage.msi cab check.
"""
import json
import pathlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = pathlib.Path(r"C:\Users\23j20\Downloads\iBOT Article")
KPE_DIR = ROOT / r"work\extracted\packages\KPEInstallerPackage\files\PFiles64\Intel Corporation\Intel(R) KPE Driver"
OUT = ROOT / "work" / "static_re" / "flag_emitter_exact.json"


def disasm(pe, data, start_rva, end_rva):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    off = pe.get_offset_from_rva(start_rva)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    out = []
    for ins in md.disasm(data[off:off + (end_rva - start_rva)], imgbase + start_rva):
        rva = ins.address - imgbase
        note = ""
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        if m:
            delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            tgt = rva + ins.size + delta
            if 0x1753000 <= tgt < 0x215b000:
                try:
                    toff = pe.get_offset_from_rva(tgt)
                    end = data.find(b"\x00", toff, toff + 96)
                    if end != -1:
                        s = data[toff:end].decode("ascii", "replace")
                        if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s[:min(8, len(s))]):
                            note = f' ; "{s}"'
                except Exception:
                    pass
        out.append(f"0x{rva:x}: {ins.bytes.hex():20s} {ins.mnemonic} {ins.op_str}{note}")
    return out


def main():
    data = (KPE_DIR / "ibtpgo64.dll").read_bytes()
    pe = pefile.PE(data=data)
    imgbase = pe.OPTIONAL_HEADER.ImageBase

    # 1. Inspect vtable at 0x1d9ef88 (created inside AddComputeEFLAGS at 0x85611f)
    # and vtable at 0x1d9ef88 - wait: 0x85611f + 7 + 0x1548e62 = 0x1d9ef88
    vt_off = pe.get_offset_from_rva(0x1d9ef88)
    vt_slots = [struct.unpack_from("<Q", data, vt_off + i * 8)[0] - imgbase for i in range(6)]
    # Also inspect vtable created in SpillAndRestoreEFLAGS at 0x856499: 0x856499 + 7 + 0x1548ae8 = 0x1d9ef88 (same!)
    # Inspect the vtable referenced at 0x856070..0x85609e -> 0x856430 -> let's find ALL `SETCCm` / `ADD8mi` lowering functions in 0x850000..0x863000!
    # Search for calls to `0x18085...` or read the lowering vtable around 0x1d9ef88..0x1d9f200!
    vt_dump = {}
    for vt_rva in range(0x1d9ef80, 0x1d9f1a0, 8):
        off = pe.get_offset_from_rva(vt_rva)
        val = struct.unpack_from("<Q", data, off)[0] - imgbase
        if 0x850000 <= val < 0x865000:
            vt_dump[hex(vt_rva)] = hex(val)

    # Also read audit_intel_mispredict_lowering.py or search ibot/tools for `ADD8mi`
    tools_dir = ROOT / "work/repo/ibot/tools"
    add8mi_files = []
    for p in sorted(tools_dir.glob("*mispredict*.py")):
        txt = p.read_text(encoding="utf-8")
        if "ADD8mi" in txt or "add8mi" in txt.lower() or "lower_flag_computation" in txt:
            hits = [f"{i+1}: {line}" for i, line in enumerate(txt.splitlines()) if any(k in line for k in ("ADD8mi", "SETCCm", "XOR8ri", "0x85", "0x86", "0x84", "COND_E", "0x1", "flag"))]
            add8mi_files.append({"file": p.name, "hits": hits[:20]})

    # 2. Check the exact functions inside `ibtpgo64.dll` for `ADD8mi` emission (once we have RVAs from vt_dump or tool hints)
    # First inspect `0x85f800..0x860600`? Better yet, read the RVAs straight from add8mi_files OR locate `not` / `and` lowering directly via string/immediate!
    # Let's disassemble the distinct lowering functions referenced in `vt_dump`!
    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    pr = data[pdata_sec.PointerToRawData:pdata_sec.PointerToRawData + pdata_sec.Misc_VirtualSize]
    pdata = [struct.unpack_from("<III", pr, i * 12) for i in range(len(pr) // 12)]

    def bounds(rva):
        for b, e, u in pdata:
            if b <= rva < e:
                return (b, e)
        return None

    # Find `add_compute_eflags` emitter in 0x85e000..0x863000 by looking for the unique `SETCCm` + `ADD8mi` pair
    # Actually let's check what `add8mi_files` finds first AND also dump `vt_dump` + check `0x856300..0x8563d0`!
    # Check 0x856262..0x8563d0 (end of AddComputeEFLAGS!)
    dis_6262 = disasm(pe, data, 0x856262, 0x8563d0)

    # 3. Check global cl::opt defaults for DoVect, DoMispredictOpt, DoReorderData, etc.
    # Remember in pass_opt_ctx: [rip + 0x20d9dcb] = 0x22502b7? Let's compute exact pointer global!
    ptr_global = 0x1764de + 7 + 0x20d9dcb  # 0x22502b0!
    # Find all writers/initializers of `[0x22502b0]` (Wait: `[0x22502b0]` holds pointer to options struct, let's check `DoVect` string!)
    dovect_rvas = [hex(pe.get_rva_from_offset(m.start())) for m in re.finditer(rb"DoVect\x00|do-vect|ibt-vect|EnableVect|AngelFireVect", data)]
    # Check `mispredict` option cl::opt string & `DoMispredictOpt`
    domisp_rvas = [hex(pe.get_rva_from_offset(m.start())) for m in re.finditer(rb"DoMispredict|mispredict-opt\x00|IBTMispredictOpt", data)]

    # Check KPEInstallerPackage.msi SHA-256 of ALL embedded MSCF cabs (just to see what `571eddeb` is — maybe compressed cab vs stream!)
    re_md = (ROOT / "work/repo/docs/reference/REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    # Also check `geekbench` contexts from prove_add_zero_sete.json
    pzs = json.loads((ROOT / "work/static_re/prove_add_zero_sete.json").read_text(encoding="utf-8"))

    # Search for the exact instruction encoding of `ADD8mi` opcode ID and `SETCCm` opcode ID in 0x850000..0x865000?
    # Let's output add8mi_files first so we can jump straight to the exact RVA!
    out = {
        "vt_0x1d9ef88_slots": [hex(x) for x in vt_slots],
        "vt_dump_0x1d9ef80_1d9f1a0": vt_dump,
        "add8mi_tool_hints": add8mi_files,
        "dis_0x856262_0x8563d0": dis_6262[:60],
        "ptr_global_options": hex(ptr_global),
        "dovect_str_rvas": dovect_rvas,
        "domisp_str_rvas": domisp_rvas,
    }
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    print("add8mi_tool_hints files:", [x["file"] for x in add8mi_files])
    for x in add8mi_files:
        print(f"  === {x['file']} ===")
        for h in x["hits"][:15]:
            print("   ", h[:140])
    print("dovect_str_rvas:", dovect_rvas[:10])
    print("domisp_str_rvas:", domisp_rvas[:10])


if __name__ == "__main__":
    main()
