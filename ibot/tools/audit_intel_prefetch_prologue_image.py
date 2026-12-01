"""Replay Intel's prefetch policy and PE writer on functions with a described stack allocation."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.function_order import ProfiledFunction
from ibot.reference.prefetch import rewrite_prefetch_block
from ibot.reference.windows_unwind import remap_prologue_offsets
from ibot.reference.x86_shortening import Instruction
from .audit_intel_direct_call_layout import CallLayoutProbe
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import REGISTER, IMMEDIATE
from .audit_intel_icp_jump_validation import TABLE
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_extents import ModuleByteWriterProbe
from .audit_intel_module_writer_relocations import FunctionImage
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import GateProbe, RANGES as GATE_RANGES, discover_gates, settings
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe, exception_image
from .audit_intel_prefetch import PrefetchProbe
from .audit_intel_profiled_region_image import SECTION_ALIGNMENT, emit_image
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .profiled_plain_unwind import PlainUnwindWriter


PREFETCH = ("PREFETCHIT0", "PREFETCHIT1", "PREFETCHNTA", "PREFETCHT0", "PREFETCHT1", "PREFETCHT2", "PREFETCHW", "PREFETCHWT1")
POLICIES = {"default": None, "remove": (), "retarget": ("false",) * 6, "mixed": ("true", "false", "false", "true")}


def source(shape, allocation):
    # Both leaf functions use five-byte indexed hints. Each ends the prologue after the last hint or stack operation.
    leading = bytes.fromhex("0f184c4818") if shape != "after" else b""
    trailing = bytes.fromhex("0f18544820") if shape != "before" else b""
    prologue = leading + bytes.fromhex("4883ec") + bytes([allocation]) + trailing
    restore = bytes.fromhex("4883c4") + bytes([allocation]) + b"\xc3"
    bodies = {fn: prologue + bytes([0xb8, value, 0, 0, 0]) + bytes.fromhex("0f185c4828") + restore
              for fn, value in ((CALLEE, 17), (CALLER, 29))}
    header = bytes((1, len(prologue), 1, 0, len(leading) + 4, ((allocation // 8 - 1) << 4) | 2, 0, 0))
    code = (b"\x90" * (CALLEE - TABLE) + bodies[CALLEE]).ljust(CALLER - TABLE, b"\x90") + bodies[CALLER]
    xdata = 2 * SECTION_ALIGNMENT + 0x110
    rows = [(fn - BASES[0], fn - BASES[0] + len(body), xdata + 16 * i) for i, (fn, body) in enumerate(bodies.items())]
    layout = exception_image(code, rows, unwind_records=[(r[2], header) for r in rows],
                             text_rva=SECTION_ALIGNMENT, entry_offset=CALLER - TABLE)
    return bodies, rows, header, layout


def decoded_rows(decoder, regs, fn, raw):
    decoder.load(raw)
    rows, ends = [], {}
    offset = 0
    while offset < len(raw):
        status, inst = decoder.decode(offset, len(raw) - offset, fn, include_memory=True)
        assert not status and inst.address == fn + offset
        if 700 <= inst.opcode <= 707:
            (kind, mem, width), = inst.operands
            assert inst.kind == 0 and kind == 6 and width == 64
            def reg(name):
                return REGISTER, regs[name.upper()] if name else 0
            operands = (reg(mem.base), (IMMEDIATE, mem.scale), reg(mem.index), (IMMEDIATE, mem.displacement), reg(mem.segment))
            row = Instruction(PREFETCH[inst.opcode - 700], 0, inst.address, operands)
        elif inst.opcode == 499 and inst.operands[1][0] == 1:
            (dest, number, bits), (imm, value, width) = inst.operands
            assert (dest, number, bits, imm, width) == (2, 0, 32, 1, 32)
            row = Instruction("MOV32ri", 0, inst.address, ((REGISTER, regs["EAX"]), (IMMEDIATE, value)))
        else:
            lifted = lift_instruction(inst, regs)
            row = Instruction(lifted.opcode, 0, lifted.location, lifted.operands)
        offset += inst.size
        rows.append(row)
        ends[row.location] = offset
    return tuple(rows), ends


def compare(image, decoder, encoder, pass_probe, regs, cs, shape, policy, allocation, reverse, *, enabled):
    bodies, source_rows, header, layout = source(shape, allocation)
    original = pefile.PE(data=bytes(layout[0]))
    for base in BASES:
        assert decoder.discover(layout[0], base, True) == (tuple(row[:2] for row in source_rows), 24)
    counts = (50_000, 100_000) if reverse else (100_000, 50_000)
    source_instructions, ends, funcs = {}, {}, []
    for (fn, body), heat in zip(bodies.items(), counts, strict=True):
        src = original.get_data(fn - BASES[0], len(body))
        assert src == body
        source_instructions[fn], ends[fn] = decoded_rows(decoder, regs, fn, src)
        funcs.append((fn, heat, ((0, source_instructions[fn]),)))
    # Native pass is opt-in. Only the enabled cases enter its scheduler.
    decisions = POLICIES[policy]
    visits, count, cursor = [], 0, 0
    disps = (2048,) * 6 if policy == "retarget" else (-128, 2048, 127, -300, 0, 128)
    assert enabled == (decisions is not None)
    if not enabled:
        edited = tuple(source_instructions.values())
    else:
        edited, (count, cursor), _ = pass_probe.execute_pass(tuple(reversed(funcs)), decisions, disps, (), 1, 0)
        visits = pass_probe.order
        expected, index, modified = [], 0, 0
        for fn in source_instructions:
            rows, index, changed = rewrite_prefetch_block(source_instructions[fn], decisions, disps, index)
            expected.append(rows)
            modified += changed
        assert edited == tuple(expected) and (count, cursor) == (modified, index)
        assert [address for address, _, _ in visits] == list(bodies)
    functions = {}
    encoded = {}
    for fn, rows in zip(bodies, edited, strict=True):
        kept = {r.location: r for r in rows}
        extent, boundaries, block, hints = 0, {0: 0}, [], []
        for old in source_instructions[fn]:
            row = kept.get(old.location)
            if row is not None:
                opcode = pass_probe.opcodes[row.opcode]
                encoder.set_instruction(opcode, row.operands)
                data, fixup = encoder.encode()
                assert fixup is None
                ins, = cs.disasm(data, extent)
                if row.opcode in PREFETCH:
                    assert ins.mnemonic.upper() == row.opcode and ins.operands[0].mem.disp == row.operands[3][1]
                    hints.append((old.location - fn, extent, row.opcode, ins.operands[0].mem.disp))
                if policy == "default":
                    assert data == bodies[fn][old.location - fn:ends[fn][old.location]]
                extent += len(data)
                block.append((opcode, data))
            boundaries[ends[fn][old.location]] = extent
        mapped = remap_prologue_offsets(header, boundaries)
        functions[fn] = dict(source=fn, boundaries=list(boundaries.items()), hints=hints, remapped_header=mapped.hex())
        encoded[fn, 0] = 1, tuple(block)
    writer = ModuleByteWriterProbe(image)
    writer.cursor, writer.allocations = HEAP, {}
    writer.put(FRAGMENT_MODE, "I", 1)
    # Supply both physical orders; policy visitation has already finished.
    placed = tuple(ProfiledFunction(fn, 1-i if reverse else i, counts[i], 1.0) for i, fn in enumerate(bodies))
    assert writer.emit(writer.seed_functions(placed), set(), 1).emitted == tuple(sorted(bodies, reverse=reverse))
    fragments = {fn: (0,) for fn in bodies}
    blocks, warnings = writer.flatten(fragments)
    assert not warnings
    code, extents, padding_jumps = writer.write(blocks, fragments, encoded, 0, 0x400)
    output = FunctionImage(code, extents, (), {key: start for key, (start, _) in extents.items()}, 0, padding_jumps)
    probe = CallLayoutProbe(image)
    probe.prepare_owners(bodies)
    for owner in probe.functions.values():
        entry, slot = probe.reserve(0xc0), probe.reserve(8)
        probe.put(slot, "Q", entry)
        probe.put(owner + 0x410, "Q2I", slot, 1, 1)
    unwind = PlainUnwindWriter(probe, original, layout[1])
    assert unwind.source_rows == source_rows and unwind.unwind_bytes == {fn: header for fn in bodies}
    unwind.bind()
    pe, _, digest, metadata = emit_image(probe, StaticExceptionDirectoryProbe(image), output, bodies, cs, source_layout=layout, unwind=unwind)
    for fn, src, dst in zip(bodies, source_rows, metadata.translated_rows, strict=True):
        assert src[0] == fn - BASES[0] and dst[0] == layout[1] + output.positions[fn, 0]
        src_bytes, generated = (pe.get_data(start, end - start) for start, end, _ in (src, dst))
        assert pe.get_data(src[2], len(header)) == pe.get_data(dst[2], len(header)) == header
        assert generated == b"".join(b for _, b in encoded[fn, 0][1])
        assert src_bytes == bodies[fn]
        functions[fn].update(source_row=src, emitted_row=dst, source_text=src_bytes.hex(), emitted_text=generated.hex())
    return dict(shape=shape, policy=policy, allocation=allocation, reversed_layout=reverse, source_header=header.hex(),
                worker_entries=visits, modified_blocks=count, consumed=cursor, functions=list(functions.values()), file_sha256=digest)


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, _ = observe_instruction_ranges(path, image, GATE_RANGES)
    gate, = (g for g in discover_gates(code) if g.admitted <= 0x17641E < g.skipped)
    default = settings(image, code)[gate.slot]
    assert default["name"] == "Settings::DoRemovePrefetch" and default["value"] == 0
    choice = GateProbe(image)
    decoder, encoder, pass_probe = FunctionDiscoveryProbe(image), EmissionProbe(image), PrefetchProbe(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    for shape, policy, (allocation, reverse) in product(("before", "after", "both"), POLICIES, ((40, False), (72, True))):
        enabled = choice.admitted(gate, default["value"] if policy == "default" else 1)
        case = compare(image, decoder, encoder, pass_probe, regs, cs, shape, policy, allocation, reverse, enabled=enabled)
        cases.append(case)
        totals.update(images=1, functions=2, native_prefetch_runs=policy != "default", modified_blocks=case["modified_blocks"],
                      copied_source_records=2, changed_prologue_offsets=sum(case["source_header"] != f["remapped_header"] for f in case["functions"]))
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, setting=default, gate=gate._asdict(), totals=dict(totals), cases=cases,
                fixtures=["ordinary x64 frames, a single decoded block per function and supplied heat and physical function order",
                          "native prefetch pass on the lifted rows, native encoder, module writer and plain PE metadata writer",
                          "source and emitted code and copied unwind bytes read back from the final PE"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
