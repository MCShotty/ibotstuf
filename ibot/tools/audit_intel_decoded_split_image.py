"""Compare independently placed hot/cold sections with Intel's output and run their numerical entries."""

import argparse
from collections import Counter
import ctypes
from functools import cache
import gc
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile

from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.split_call_image import emit_split_call_image
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_competing_scalar_fragments import NAMES, padding
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_decoded_cold_split import decoded_input, fixed_instruction_size
from .audit_intel_decoded_split_order import executable_rows, profiled_module
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_region_image import emit_image
from .audit_intel_profiled_scalar_image import adopt_split, link_split_module
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .check_profiled_scalar_image import OPERANDS, compiled_entries, require_avx_host


def compare_section(image, encoder, cs, vm, raw, functions, tags, order, targets, native):
    block_symbols, alignments = {}, {}
    for fn, function in functions.items():
        current, _, block_symbols[fn], limits = decoded_input(vm, fn)
        assert current.layout == function.layout
        assert [executable_rows(b) for b in current.blocks] == [executable_rows(b) for b in function.blocks]
        alignments.update(((fn, label), pair) for label, pair in limits.items())

    @cache
    def encode(row):
        encoder.set_instruction(vm.opcodes[row.opcode], row.operands[:prime_operand_count(row.operands)])
        data, fixup = encoder.encode()
        assert fixup is None
        return data

    owned = vm.vector(vm.functions[CALLEE] + 0x3e0)
    interior, = (label for label, b in enumerate(owned) if vm.get(b + 0x80, "I")[0] == 6)
    secondary = {symbol: interior for symbol, target in targets.items() if target.entry_ordinal}
    result = emit_split_call_image(functions, order, targets, encode, fragments=tags, block_symbols=block_symbols,
                                   block_alignments=alignments, secondary_entries=secondary)
    expected_positions = {(fn, functions[fn].layout[i]): offset for (fn, i), offset in native.positions.items()}
    assert result.positions == expected_positions and result.extents == native.metadata
    assert result.unrelocated == native.code and not native.original_fixups
    assert result.relocations == tuple(native.fixups)
    pe, linked, digest, _ = emit_image(vm, StaticExceptionDirectoryProbe(image), native, raw, cs)
    assert result.code == linked
    for _, _, _, target, at, field, width in result.relocations:
        ins, = cs.disasm(result.code[at:field + width], at)
        assert ins.operands[0].imm == target and ins.encoding.imm_size == width
    source_text = pe.get_data(CALLEE - pe.OPTIONAL_HEADER.ImageBase, CALLER - CALLEE + len(raw[CALLER]))
    assert source_text[:len(raw[CALLEE])] == raw[CALLEE] and source_text[CALLER - CALLEE:] == raw[CALLER]
    return dict(pe_sha256=digest, order=[NAMES[a] for a in order], source_text=source_text.hex(),
                output_text=result.code.hex(), source_entry=CALLER - CALLEE,
                output_entry=result.positions[CALLER, functions[CALLER].entry], source_callee_entry=0,
                output_callee_entry=result.positions[CALLEE, functions[CALLEE].entry], source_secondary_entry=6,
                output_secondary_entry=result.positions[CALLEE, interior],
                extents=[(NAMES[fn], tag, *span) for (fn, tag), span in result.extents.items()],
                transfers=result.relocations, positions=[(NAMES[f], b, p) for (f, b), p in result.positions.items()])


def inlined(image, decoder, encoder, regs, cs, cond, misses, hot, cold):
    vm, info = counted_module(image, decoder, regs, cs, cond, 10_000, bytes.fromhex(PAIRS[0][0]), "default",
                              sampled_misses=misses, loop_code=padding(hot), exit_code=padding(cold))
    dependency_pass(vm)
    fixed_size = fixed_instruction_size(vm, encoder, cs)
    split = ProfiledSplitProbe(image)
    split.import_functions(vm, (CALLEE, CALLER))
    functions, tags = {}, {}
    for fn in (CALLEE, CALLER):
        source, allowed, symbols, _ = decoded_input(vm, fn)
        plan = plan_decoded_split(source, fixed_size, splittable=allowed, symbols=symbols)
        trial = split.run(fn)
        assert plan.retained and trial["retained"] and plan.fragments == trial["final_fragments"]
        tags[fn] = dict(zip(source.layout, plan.fragments, strict=True))
        functions[fn] = fix_guarded_branches(source, symbols, fragments=tags[fn])
    reconstructed = order_decoded_functions(functions, {}, lambda r: InlineInstruction(fixed_size(r)), block_fragments=tags)
    adopt_split(vm, split)
    writer = ModuleRelocationWriter(image, vm.opcodes["CALL64pcrel32"])
    native, _, _, order, _ = link_split_module(vm, encoder, writer, ())
    assert reconstructed.emission.emitted == order
    raw = {CALLEE: bytes.fromhex(info["callee_bytes"]), CALLER: bytes.fromhex(info["caller_bytes"])}
    return compare_section(image, encoder, cs, vm, raw, functions, tags, order, {}, native)


def on_host(cases):
    require_avx_host()
    counts = Counter()
    for callee, secondary in ((False, False), (True, False), (True, True)):
        with compiled_entries(cases, callee, secondary) as pairs:
            for case, pair in zip(cases, pairs, strict=True):
                for (rcx, rdx), equal, trips, rounding, sticky in product(
                        OPERANDS, (False, True), (1, 2, 7), range(4), (0, 0x21)):
                    r8 = 0xc87af52d604e13b9
                    r9 = r8 ^ int(not equal)
                    vector = bytes((j * 37 + rounding * 19 + 11) & 0xff for j in range(96))
                    mxcsr = 0x1f80 | (rounding << 13) | sticky
                    initial = vector + struct.pack("<5QI", rcx, rdx, r8, r9, trips, mxcsr)
                    states = []
                    for fn in pair:
                        out = ctypes.create_string_buffer(172 if callee else 164)
                        fn(initial, out)
                        states.append(out.raw)
                    assert states[0] == states[1]
                    accumulator, *rest = struct.unpack_from("<7Q", states[1], 96)
                    taken = equal if case["condition"] == 4 else not equal
                    preserve = secondary or (not callee and case["calls_secondary"]) or taken
                    assert accumulator == (rcx if preserve else rdx)
                    assert rest == [rcx, rdx, r8, r9, trips if callee else 0, 0]
                    counts["secondary" if secondary else "callee" if callee else "caller"] += 1
    return dict(counts)


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = []
    for cond, entry, prefix in product((4, 5), (0, 6), (b"", padding(6) + b"\x90")):
        for external in ((999_973, 999_974) if entry == 0 else (999_990, 999_991)):
            def record(vm, raw, functions, tags, order, targets, native):
                case = compare_section(image, encoder, cs, vm, raw, functions, tags, order, targets, native)
                cases.append(dict(condition=cond, calls_secondary=bool(entry), kind="direct", prefix=prefix.hex(),
                                  external_count=external, **case))

            profiled_module(image, decoder, encoder, regs, cs, cond, entry, prefix, external, on_image=record)
            gc.collect()
    shapes = [(0, 0, n) for n in (8, 84, 85, 92, 112)] + [(22_224, n, 8) for n in (0, 35, 39, 60)]
    for cond, (misses, hot, cold) in product((4, 5), shapes):
        case = inlined(image, decoder, encoder, regs, cs, cond, misses, hot, cold)
        cases.append(dict(condition=cond, calls_secondary=False, kind="inlined", misses=misses, hot=hot, cold=cold, **case))
        gc.collect()
    counts = on_host(cases)
    total = Counter(images=len(cases), extents=sum(len(c["extents"]) for c in cases))
    for c in cases:
        code = bytes.fromhex(c["output_text"])
        for _, _, _, _, at, _, width in c["transfers"]:
            total["calls" if code[at] == 0xe8 else "short_jumps" if width == 1 else "near_jumps"] += 1
    assert all(total[k] for k in ("calls", "short_jumps", "near_jumps"))
    return dict(sha256=REFERENCE_SHA256, totals=dict(total, paired_entries=counts), cases=cases,
                scope=["independent split decisions, HFSort order, fragment flattening, branch widths, padding and final local relocation fields",
                       "fixed opcode encodings and selected block alignment requests supplied by the pinned Intel backend",
                       "original Intel module writer and PE section compared before execution of source and portable bytes on an AVX host"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
