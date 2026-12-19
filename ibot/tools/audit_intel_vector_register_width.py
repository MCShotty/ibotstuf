"""Compare x86 alias selection across the register catalogue and trace it through complete numerical callers."""

import argparse
from collections import Counter
from functools import partial
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_registers import register_alias_for_bits
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_compiled_sibling_loads import CompiledSiblings
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_sibling_callee_emission import sibling_decisions
from .audit_intel_vectorizer_instruction_lift import WIDTHS
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, VTABLE
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags, register_aliases


SELECT, RETURN_ALIAS = 0x3A5050, 0x3A50F6
RANGES = {"classify_and_get_use_aliases": (SELECT, 0x3A5098), "find_matching_width": (0x3A50F7, 0x3A5147)}


def compare_catalog(vendor, catalog):
    widths, aliases = catalog
    p = CompiledSiblings(vendor)
    names, original_aliases, _ = decode_aliases(vendor)
    assert len(names) == len(aliases) == len(widths)
    assert tuple(frozenset(original_aliases[r]) for r in range(len(names))) == aliases
    assert bytes(widths) == bytes(p.machine.mem_read(WIDTHS, len(widths)))
    assert p.get(VTABLE + 0x1E8, "Q") == (SELECT,)
    bits = tuple(sorted({0, 1, 7, 24, 31, 48, 63, 127, 255, 511, 1023, 2048, (1 << 64) - 1,
                         *(8 * width + offset for width in set(widths) for offset in (0, 1, 7))}))
    checksum, totals, examples = hashlib.sha256(), Counter(), {}
    controls = (400, 401, 420, 65535, 65536 + 51, 65536 + 404)
    for register in (*range(len(names)), *controls):
        for size in bits:
            expected = register_alias_for_bits(register, size, aliases, widths)
            got = p.call(SELECT, ((reg.UC_X86_REG_RCX, BUILDER), (reg.UC_X86_REG_RDX, register),
                                  (reg.UC_X86_REG_R8, size)), count=4000)
            assert got == expected, (register, size, expected, got)
            checksum.update(struct.pack("<IQH", register, size, got))
            totals["comparisons"] += 1
            r = register & 0xFFFF
            if r < len(names):
                matches = [a for a in aliases[r] if widths[a] == size >> 3]
                totals.update(changed=int(got != r), no_matching_width=int(not matches),
                              several_matching_aliases=int(len(matches) > 1))
                if register == r and names[r] in ("AL", "AH", "AX", "RAX", "R8", "XMM3", "YMM5", "ZMM7") and size in (8, 16, 32, 64, 128, 256, 512):
                    examples.setdefault(names[r], {})[str(size)] = names[got]
    assert examples["RAX"]["8"] == "AH" and examples["AL"]["8"] == "AL"
    return dict(physical_entries=len(widths), additional_controls=controls, bit_widths=bits, **totals,
                results_sha256=checksum.hexdigest(), examples=examples)


class WidthProbe(SourceAllocatedProbe):
    def __init__(self, vendor, plan, helper, caller, rvas, mode, *, tables, catalog):
        super().__init__(vendor, plan, helper, caller, rvas, mode, tables=tables, catalog=catalog)
        self.catalog = catalog
        self.pending_width = None
        self.width_sites, self.width_results = Counter(), Counter()
        for site in (SELECT, RETURN_ALIAS):
            self.machine.hook_add(UC_HOOK_CODE, self.width_call, begin=site, end=site)

    def width_call(self, machine, pc, size, data):
        reg_read = machine.reg_read
        if pc == SELECT:
            assert self.pending_width is None
            caller, = self.get(reg_read(reg.UC_X86_REG_RSP), "Q")
            self.pending_width = caller, reg_read(reg.UC_X86_REG_RDX) & 0xFFFF, reg_read(reg.UC_X86_REG_R8)
        else:
            widths, aliases = self.catalog
            caller, register, bits = self.pending_width
            result = register_alias_for_bits(register, bits, aliases, widths)
            assert reg_read(reg.UC_X86_REG_RAX) == result
            self.width_sites[hex(caller)] += 1
            self.width_results[register, bits, result] += 1
            self.pending_width = None

    def plan_report(self):
        assert self.pending_width is None and self.width_sites
        return dict(**super().plan_report(), alias_calls=sum(self.width_sites.values()), alias_call_sites=dict(sorted(self.width_sites.items())),
                    aliases=[dict(source=r, bits=b, result=a, calls=n) for (r, b, a), n in sorted(self.width_results.items())])


def audit(dll, directory, tool):
    raw = dll.read_bytes()
    if digest(raw) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=raw, fast_load=True)
    rows, ranges = observe_instruction_ranges(dll, vendor, RANGES)
    assert (rows[0x3A5105].mnemonic, rows[0x3A5105].op_str) == ("shr", "rsi, 3")
    catalog = register_aliases(tool)
    table = compare_catalog(vendor, catalog)
    tables, flags = llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    regs = {name: int(n) for n, name in (line.split() for line in subprocess.check_output([tool, "--registers"], text=True).splitlines())}
    roots = {name: tables[0][r] for name, r in regs.items()}

    def admit(*args):
        return sibling_decisions(tables, roots, opcodes, flags, *args)[1:]

    cases, totals = {}, Counter()
    for xmm, base, bound, live in ((0, "rsi", "r10", 0), (3, "rsi", "r10", 0), (5, "r13", "r11", 8)):
        work = directory / f"xmm{xmm}"
        work.mkdir()
        source = program(base, live, bound=bound, scratch=("r10d", "r10b") if bound == "r11" else ("r11d", "r11b"))
        for old in ("vmovss (%rsi,%rax,4), %xmm0", "vmovss %xmm0, 8(%r15)"):
            assert source.count(old) == 1
            source = source.replace(old, old.replace("%xmm0", f"%xmm{xmm}"))
        result = programs(vendor, work, tool, base, bound, regs, admission=admit, source_text=source, observed_vector=xmm,
                          packed_probe=partial(WidthProbe, tables=tables, catalog=catalog))
        assert result["cases"]["count_reads"]["lowered"] and not result["cases"]["keep_last_read"]["lowered"]
        assert sum(result["final_eight_lane_loads"].values()) == 56
        cases[f"XMM{xmm}"] = result
        totals.update(images=1, hardware_calls=result["hardware_calls"], linked_alias_calls=result["allocation"]["alias_calls"],
                      eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        for c in result["cases"].values():
            totals.update(callers=1, placements=len(c["outputs"]), matched_bytes=sum(o["matched_bytes"] for o in c["outputs"]))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, catalog=table, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
