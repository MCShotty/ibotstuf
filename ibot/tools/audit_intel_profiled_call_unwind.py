"""Walk the instruction states of the saved Intel numerical images in a live Wine AMD64 process."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn import x86_const as reg

from ibot.reference.windows_unwind import PlainUnwindImage
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_independent_pe_selection import build
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_call_image import FIXTURES, directory_rows, write_fixture_sections
from .audit_intel_profiled_distance_score import EVIDENCE
from .check_guarded_stack_unwind import INITIAL, REGISTERS, STACK_BYTES, STACK_FLOOR
from .check_prefetch_unwind import APP_STACK, MEMORY, STOP, WINE_NTDLL


PROBE = Path(__file__).with_name("fixtures") / "check_profiled_call_unwind.c"
PRIOR = EVIDENCE / "profiled-call-image.json"
STACK_PATTERN = bytes((19 * i + 7) & 255 for i in range(STACK_BYTES))


class Observation(NamedTuple):
    rva: int
    stack_offset: int
    frames: tuple
    stack: bytes


def observe(image, case):
    base = image.OPTIONAL_HEADER.ImageBase
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
    machine.mem_write(base, image.get_memory_mapped_image())
    machine.mem_map(MEMORY, 0x20000)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {}
    for start, end, _ in directory_rows(image):
        body = list(decoder.disasm(image.get_data(start, end - start), base + start))
        assert sum(i.size for i in body) == end - start
        ops.update((i.address - base, i) for i in body)

    states = []
    for entry in case["entries"]:
        machine.mem_write(STACK_FLOOR, STACK_PATTERN)
        machine.mem_write(APP_STACK, struct.pack("<Q", STOP))
        for rn, value in zip(REGISTERS, INITIAL, strict=True):
            machine.reg_write(rn, value)
        machine.reg_write(reg.UC_X86_REG_RIP, base + entry)
        machine.reg_write(reg.UC_X86_REG_RSP, APP_STACK)
        machine.reg_write(reg.UC_X86_REG_ECX, 0xfffffffc)
        machine.reg_write(reg.UC_X86_REG_EAX, 0xdeadbeef)
        frames = [(APP_STACK, STOP)]
        for rva, mnemonic in case["traces"][str(entry)]["trace"]:
            pc = machine.reg_read(reg.UC_X86_REG_RIP)
            sp = machine.reg_read(reg.UC_X86_REG_RSP)
            ins = ops[rva]
            assert (pc, mnemonic) == (ins.address, ins.mnemonic)
            assert tuple(machine.reg_read(r) for r in REGISTERS) == INITIAL
            assert STACK_FLOOR <= sp <= frames[-1][0] <= APP_STACK
            snapshot = bytearray(machine.mem_read(STACK_FLOOR, STACK_BYTES))
            active = []
            for slot, ret in reversed(frames):
                offset = slot - STACK_FLOOR
                assert struct.unpack_from("<Q", snapshot, offset) == (ret,)
                struct.pack_into("<Q", snapshot, offset, 0)
                active.append((offset, 0 if ret == STOP else ret - base))
            assert 1 <= len(active) <= 3
            states.append(Observation(rva, sp - STACK_FLOOR, tuple(active), bytes(snapshot)))
            if mnemonic == "call":
                assert sp % 16 == 0 and frames[-1][0] - sp >= 32
                frames.append((sp - 8, pc + ins.size))
            elif mnemonic == "ret":
                slot, ret = frames.pop()
                assert sp == slot
            machine.emu_start(pc, STOP, count=1)
            if mnemonic == "ret":
                assert (machine.reg_read(reg.UC_X86_REG_RIP), machine.reg_read(reg.UC_X86_REG_RSP)) == (ret, slot + 8)
        assert not frames and machine.reg_read(reg.UC_X86_REG_RIP) == STOP and machine.reg_read(reg.UC_X86_REG_EAX) == 3
    assert {s.rva for s in states} == set(ops)
    return states


def case_header(rows, directory_rva, boundaries, states):
    def initializer(values):
        return "{" + ", ".join(map(str, values)) + "}"

    assert INITIAL == tuple(INITIAL[0] + i for i in range(8))
    lines = [f"enum {{stack_bytes = {STACK_BYTES}, directory_rva = {directory_rva}}};",
             f"static const DWORD64 reg_first = {INITIAL[0]:#x}ULL;",
             "static const struct row rows[] = " + initializer(map(initializer, rows)) + ";",
             "static const unsigned boundaries[] = " + initializer(boundaries) + ";",
             "static const struct observation observations[] = {"]
    for rva, sp, frames, stack in states:
        literal = '"' + "".join(f"\\x{byte:02x}" for byte in stack) + '"'
        lines.append(initializer((rva, sp, len(frames), initializer(map(initializer, frames)), literal)) + ",")
    return "\n".join([*lines, "};", ""])


def check_case(translator, cc, wine, case, work):
    raw, source = build(work, 4, source=FIXTURES[case["fixture"]][0])
    assert digest(raw) == case["source_pe_sha256"]
    metadata = PlainUnwindImage(bytes.fromhex(case["metadata"]), tuple(case["word_offsets"]), tuple(map(tuple, case["metadata_ranges"])))
    image, proof = write_fixture_sections(translator, source, metadata, tuple(map(tuple, case["local_fixups"])),
                                          tuple(map(tuple, case["original_fixups"])))
    assert proof["file_sha256"] == case["file_sha256"]
    (work / "numeric-fixture.exe").write_bytes(image.__data__)
    rows = directory_rows(image)
    assert [row[0] for row in rows] == case["entries"]
    assert rows == list(map(tuple, case["source_rows"] + case["translated_rows"]))
    boundaries = sorted({rva for start, end, _ in rows for rva in (start - 1, start, end - 1, end)})
    states = observe(image, case)
    header = case_header(rows, proof["directory_rva"], boundaries, states).encode("ascii")
    (work / "numeric_case.h").write_bytes(header)
    probe = work / "check-unwind.exe"
    subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-Wl,--image-base,0x500000",
                    "-I", work, PROBE, "-o", probe, "-lntdll"], check=True)
    imports = {d.dll.lower(): {f.name for f in d.imports} for d in pefile.PE(str(probe)).DIRECTORY_ENTRY_IMPORT}
    assert {b"RtlLookupFunctionEntry", b"RtlVirtualUnwind"} <= imports[b"ntdll.dll"]
    result = subprocess.check_output([wine, probe.name], cwd=work, env=dict(os.environ, WINEDEBUG="-all"), text=True)
    counts = dict(zip(("range_lookups", "range_misses", "instruction_states", "frames_unwound", "arithmetic_returns"),
                      map(int, result.split()), strict=True))
    depths = Counter(len(s.frames) for s in states)
    misses = sum(all(rva < lo or rva >= hi for lo, hi, _ in rows) for rva in boundaries)
    assert tuple(counts.values()) == (len(boundaries), misses, len(states), sum(len(s.frames) for s in states), 7 * len(rows))
    assert set(depths) == {1, 2, 3}
    cross = sum(s.rva < case["section_rva"] and any(ret >= case["section_rva"] for _, ret in s.frames) for s in states)
    local = sum(s.rva >= case["section_rva"] and any(ret >= case["section_rva"] for _, ret in s.frames) for s in states)
    counts.update(instruction_positions=len({s.rva for s in states}), three_frame_states=depths[3],
                  source_leaf_with_translated_caller=cross, translated_leaf_with_translated_caller=local)
    assert bool(cross) == (len(case["translated_rows"]) == 1)
    assert bool(local) == (case["fixture"] == "stack_leaf" and len(case["translated_rows"]) == 2)
    return dict(fixture=case["fixture"], outer_calls=case["outer_calls"], independent_calls=case["independent_calls"],
                file_sha256=proof["file_sha256"], observation_header_sha256=digest(header), counts=counts)


def audit(dll, cc, wine, temp):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Expected the pinned Intel compiler")
    prior = json.loads(PRIOR.read_bytes())
    assert prior["sha256"] == REFERENCE_SHA256
    translator = pefile.PE(str(dll), fast_load=True)
    translator.parse_data_directories(directories=[1])
    cases, totals = [], Counter()
    for i, case in enumerate(prior["cases"]):
        work = temp / str(i)
        work.mkdir()
        checked = check_case(translator, cc, wine, case, work)
        cases.append(checked)
        totals.update(checked["counts"])
    prefix = Path(os.environ.get("WINEPREFIX", Path.home() / ".wine"))
    ntdll = digest((prefix / "drive_c/windows/system32/ntdll.dll").read_bytes())
    assert ntdll == WINE_NTDLL
    return dict(sha256=REFERENCE_SHA256, image_receipt_sha256=digest(PRIOR.read_bytes()),
                wine_version=subprocess.check_output([wine, "--version"], text=True).strip(), wine_ntdll_sha256=ntdll,
                cases=cases, totals=dict(totals))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--cc", default=os.environ.get("IBOT_MINGW_CC", "x86_64-w64-mingw32-gcc"))
    parser.add_argument("--wine", default=os.environ.get("IBOT_WINE64", shutil.which("wine64") or "wine"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        result = audit(args.dll, args.cc, args.wine, Path(tmp))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
