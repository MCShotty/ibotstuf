"""Decode packaged x86-64 performance routines with LLVM and check Intel's encoder, shortener and switch execution."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

from ibot.reference.decoded_module import X86_NOPS
from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.x86_shortening import SHORT_BRANCH_OPCODES, shorten_opcode
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_packaged_absolute_tables import ROUTINES, SECOND_BASE, source_tables
from .audit_intel_packaged_switch_execution import FILL_LIMIT, MODE, MemoryRoutineReplay, SOURCE, cases, checked_thresholds
from .audit_intel_packaged_switch_tables import RANGES as SWITCHES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder, REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import INST, OPCODE_COUNT, SYMBOL
from .llvm19_mc import build_encoder


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125"


def check_emission(encoder, opcodes, row, target, encoded):
    inst = row.instruction
    operands = inst.operands if target is None else ((SYMBOL, EXPRESSION), *inst.operands[1:])
    encoder.set_instruction(opcodes[inst.opcode], operands)
    encoder.put(INST + 4, "I", inst.flags)
    data, fixup = encoder.encode()
    assert data == row.encoded
    if target is not None:
        offset, kind, _ = row.fixups[0]
        width = {6: 1, 7: 2, 8: 4}[kind]
        assert fixup and (fixup.offset, fixup.addend) == (offset, -width)
        assert encoder.fixup_type(fixup.kind)[1] == width
        assert encoder.apply_fixup(target + fixup.addend - (row.address + offset)) == encoded
    else:
        assert fixup is None


def compare_range(image, intel, tool, encoder, opcodes, regs, narrow, instructions, name, start, end, base):
    raw = image.get_data(start, end - start)
    rows = decode_source(tool, raw, base + start)
    intel.load(raw)
    rebuilt, changed_nops, shortened, switches, displacements = bytearray(), [], Counter(), [], []
    count, flags = Counter(), Counter()
    canonical_bytes = 0
    digest = hashlib.sha256()
    for row in rows:
        offset = row.address - (base + start)
        rva = start + offset
        source = raw[offset:offset + row.size]
        reference = instructions[rva]
        status, original = intel.decode(offset, len(raw) - offset, base + start, include_memory=True)
        assert status == 0 and (original.address, original.size) == (row.address, row.size)
        assert reference.size == row.size and bytes(reference.bytes) == source
        inst = row.instruction
        count[inst.opcode] += 1
        flags[inst.flags] += 1
        target = row.direct_target()
        assert original.target == target
        encoded = row.encode_at_source(2, 0)
        check_emission(encoder, opcodes, row, target, encoded)
        if target is not None:
            assert base + reference.operands[0].imm == target
            displacements.append((rva, target - base))
        if row.size != len(row.encoded):
            assert inst.opcode in X86_NOPS
            changed_nops.append(dict(rva=rva, source=source.hex(), canonical=row.encoded.hex(), padded=encoded.hex()))
        else:
            assert encoded == source
        rebuilt.extend(encoded)
        canonical_bytes += len(row.encoded)

        narrowed = shorten_opcode(inst.opcode, inst.operands, narrow, branch=inst.opcode in SHORT_BRANCH_OPCODES)
        observed = encoder.shorten(opcodes[inst.opcode], inst.operands, inst.flags)
        assert observed == (narrowed, inst.flags, inst.operands), (hex(rva), inst, observed)
        if narrowed != inst.opcode:
            shortened[f"{inst.opcode} to {narrowed}"] += 1

        for i, op in enumerate(inst.operands):
            if op == (1, regs["RIP"]):
                memory = next(o.mem for o in reference.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP)
                assert inst.operands[i + 3] == (2, memory.disp)
                displacements.append((rva, rva + row.size + memory.disp))
        if inst.opcode == "JMP64m":
            (tag, memory, bits), = original.operands
            base_reg = regs[memory.base.upper()] if memory.base else 0
            index_reg = regs[memory.index.upper()] if memory.index else 0
            segment = regs[memory.segment.upper()] if memory.segment else 0
            assert (tag, bits) == (6, 64)
            assert inst.operands == ((1, base_reg), (2, memory.scale), (1, index_reg), (2, memory.displacement), (1, segment))
            switches.append((rva, inst.opcode, memory.base, memory.index, memory.scale))
        elif inst.opcode == "JMP64r":
            (tag, register, bits), = original.operands
            assert (tag, bits) == (2, 64) and inst.operands == ((1, regs[REG64[register].upper()]),)
            switches.append((rva, inst.opcode, REG64[register]))
        digest.update(repr((rva, row.size, inst.opcode, inst.flags, inst.operands, row.encoded.hex(), row.fixups)).encode("ascii"))
        digest.update(b"\n")
    assert len(rebuilt) == len(raw)
    return bytes(rebuilt), dict(name=name, start_rva=start, end_rva=end, source_sha256=hashlib.sha256(raw).hexdigest(),
                                rebuilt_sha256=hashlib.sha256(rebuilt).hexdigest(), input_bytes=len(raw), mc_sha256=digest.hexdigest(),
                                instructions=len(rows), opcodes=dict(sorted(count.items())), flags=dict(flags),
                                canonical_bytes=canonical_bytes, source_direct_branches=sum(row.direct_target() is not None for row in rows),
                                address_targets=displacements, switches=switches, shortening=dict(shortened), padding=changed_nops)


def execute_rebuilt(image, source, tables, rebuilt, base, expected):
    limits = checked_thresholds(image, source)
    groups = {name: cases(name, limit) for name, limit in limits.items()}
    reads, totals = defaultdict(Counter), {}
    for i, label in enumerate(("small", "threshold boundary")):
        maximum = max(case[0] for group in groups.values() for case in group[i])
        probe = MemoryRoutineReplay(image, base, tables, source, maximum)
        for name, code in rebuilt.items():
            probe.machine.mem_write(base + ROUTINES[name][0], code)
        for name, group in groups.items():
            for case in group[i]:
                probe.run(name, *case)
        assert bytes(probe.machine.mem_read(SOURCE, len(probe.source))) == probe.source
        totals[label] = dict(probe.tests)
        for site, indices in probe.reads.items():
            reads[site].update(indices)
    assert totals == expected["cases_per_base"]
    for site in expected["sites_per_base"]:
        observed = reads[site["jump_rva"]]
        assert sorted(observed) == site["indices"] and sum(observed.values()) == site["reads"]
    return dict(base=base, calls=sum(sum(group.values()) for group in totals.values()),
                dispatches=sum(sum(indices.values()) for indices in reads.values()))


def host_calls(directory, image, instructions, tables, rebuilt):
    # Ordinary linked text and read-only tables keep the original PE address
    # differences. Each table entry resolves to a local function plus its offset.
    low = ROUTINES["fill"][0]
    sections = {"code": low, "limits": FILL_LIMIT, "mode": MODE, "tables": tables[0].start}
    asm = ['.section .packaged_code,"ax",@progbits']
    for name, (begin, _) in ROUTINES.items():
        asm.extend([f".org {begin - low}", f".globl packaged_{name}", f"packaged_{name}:", f'.incbin "{name}.bin"'])
    asm.extend(['.section .packaged_limits,"a",@progbits', '.incbin "limits.bin"',
                '.section .packaged_mode,"aw",@progbits', ".globl packaged_cpu_mode", "packaged_cpu_mode: .long 0",
                '.section .packaged_tables,"a",@progbits'])
    for table in tables:
        asm.append(f".org {table.start - tables[0].start}")
        start = ROUTINES[table.owner][0]
        asm.extend(f".quad packaged_{table.owner} + {rva - start}" for rva in table.targets)
    asm.append('.section .note.GNU-stack,"",@progbits')
    (directory / "routines.S").write_text("\n".join(asm) + "\n")
    (directory / "limits.bin").write_bytes(image.get_data(FILL_LIMIT, 16))
    rows = [(int(name == "copy"), *case) for name, limit in checked_thresholds(image, instructions).items()
            for group in cases(name, limit) for case in group]
    stdin = [str(max(row[1] for row in rows)), *(" ".join(map(str, row)) for row in rows)]
    expected = [sum(row[0] == i for row in rows) for i in range(2)]
    driver = Path(__file__).with_name("check_packaged_memory.c").resolve()
    originals = {name: image.get_data(a, b - a) for name, (a, b) in ROUTINES.items()}
    for base, code in ((0x10000000, originals), (0x30000000, rebuilt)):
        for name, data in code.items():
            (directory / f"{name}.bin").write_bytes(data)
        placements = [f"-Wl,--section-start=.packaged_{name}={base + rva:#x}" for name, rva in sections.items()]
        binary = directory / "check-memory"
        subprocess.run(["cc", "-O2", "-std=c11", "-no-pie", driver, "routines.S", *placements, "-o", binary],
                       cwd=directory, check=True)
        out = subprocess.run([binary], input="\n".join(stdin) + "\n", text=True, capture_output=True, check=True)
        assert list(map(int, out.stdout.split())) == expected
    return dict(fill_pairs=expected[0], copy_pairs=expected[1], source_base=0x10000000, rebuilt_base=0x30000000)


def audit(dll, directory):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    tool = build_encoder(directory)
    version = subprocess.check_output([tool, "--version"], text=True).strip()
    assert version == "19.1.7"
    intel, encoder = NativeX86Decoder(image), EmissionProbe(image)
    opcodes = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    regs = {name: number for number, name in enumerate(decode_aliases(image)[0])}
    narrow = json.loads((EVIDENCE / "x86-shortening.json").read_bytes())["immediate8_opcodes"]
    expected = json.loads((EVIDENCE / "packaged-switch-execution.json").read_bytes())
    sources, _, tables, _ = source_tables(dll, image)
    controls, _ = observe_instruction_ranges(dll, image, SWITCHES)
    rebuilt, ranges, executions = {}, [], []
    for base in (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE):
        observed = []
        for name, (start, end) in (ROUTINES | SWITCHES).items():
            data, record = compare_range(image, intel, tool, encoder, opcodes, regs, narrow, sources | controls, name, start, end, base)
            observed.append(record)
            if name in ROUTINES:
                if name in rebuilt:
                    assert rebuilt[name] == data
                rebuilt[name] = data
        if ranges:
            assert observed == ranges
        ranges = observed
        executions.append(execute_rebuilt(image, sources, tables, rebuilt, base, expected))
    hardware = host_calls(directory, image, sources, tables, rebuilt)
    return dict(sha256=REFERENCE_SHA256, llvm_version=version, ranges=ranges, executions=executions, hardware=hardware,
                scope=["raw bytes at supplied PE routine and switch extents, original PE tables and data",
                       "Intel XED for instruction lengths and transfer targets, Intel MC for fixed bytes, symbolic branch fixups and shortening",
                       "rebuilt sections retain source positions using the reconstructed Windows x86 NOP writer with feature words (2, 0)",
                       "private x86 emulation checks the original dispatch coverage at two bases",
                       "separately linked source and rebuilt routines execute on x86-64 with Windows calling conventions and full-buffer checks"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + "\n")
