"""Trace Intel's separate x86 conversion builder and check rounding and signed conversion in linked loops."""

import argparse
from collections import Counter
import json
import math
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_allocation import ReadCallee, lower_allocated_float_read
from ibot.reference.vector_read_loop import read_loop_invariants
from ibot.reference.vector_special_recipes import CONVERT_SIGNED, ROUND_SCALAR, special_packed_operation
from .audit_intel_compiled_read_reconstruction import place, programs, source_function
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, check_hardware
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest, expected_value
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .audit_intel_vector_read_allocation import SourceAllocatedProbe, target_registers
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_integer_builders import install_methods
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import VTABLE
from .llvm19_mc import build_encoder, register_aliases


SPECIAL, CALL, AFTER = 0x3A6E00, 0x843434, 0x843437
NONMEMBER, CLASSIFIED, ALTERNATE = 0x842D86, 0x842D9A, 0x842EE3
RANGES = {"select_special_builder": (0x84341A, 0x843458), "round_opcode_and_width": (SPECIAL, 0x3A6E2F),
          "choose_round_source": (0x3A6E96, 0x3A6EA5), "choose_round_immediate": (0x3A6ED9, 0x3A6EEA),
          "convert_opcode_and_width": (0x3A6EEA, 0x3A6F06), "choose_integer_source": (0x3A6F6D, 0x3A6F77)}
ROUND_MODES = {"nearest_even": 0, "floor": 1, "quiet_ceil": 10, "truncate": 3, "split_round": 1, "doubled_control": 1}
CONVERSIONS = {"signed_integer": 0, "biased_integer": 7, "external_merge": 0}
UNMAPPED = {"reverse_integer_copy": (".byte 0x41, 0x8b, 0xdb", "MOV32rr_REV"), "implicit_one_shift": ("shrl $1, %r11d", "SHR32r1")}


def source_text(name):
    source = program("rsi", 0)
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    if name in ROUND_MODES:
        doubled = name in ("split_round", "doubled_control")
        body = ["vaddss %xmm0, %xmm0, %xmm1"] if doubled else []
        merge = 1 if name == "doubled_control" else 0
        body.append(f"vroundss ${ROUND_MODES[name]}, %xmm{int(doubled)}, %xmm{merge}, %xmm3")
    else:
        body = ["vmovd %xmm0, %r11d"]
        if name in CONVERSIONS:
            if CONVERSIONS[name]:
                body.append(f"addl ${CONVERSIONS[name]}, %r11d")
            merge = 5 if name == "external_merge" else 0
            body.append(f"vcvtsi2ssl %r11d, %xmm{merge}, %xmm3")
        else:
            op, _ = UNMAPPED[name]
            source_reg = "ebx" if name == "reverse_integer_copy" else "r11d"
            body.extend((op, f"vmovd %{source_reg}, %xmm3"))
    body.append("vmovaps %xmm3, %xmm4")
    return source.replace(load, "\n".join((load, *("    " + row for row in body)))).replace(store, "    vmovss %xmm4, 8(%r15)")


def inputs(alignment):
    xs = signed_inputs(alignment)
    for i, value in enumerate((0.5, -0.5, 0.75, -0.75, 1.5, -1.5, 2.5, -2.5)):
        xs[(i * 7 + alignment // 4) % len(xs)] = value
    return xs


def arithmetic_results(name, xs, *, intel_packed=False):
    if name in CONVERSIONS:
        words = [((bits(x) + CONVERSIONS[name] + (1 << 31)) % (1 << 32)) - (1 << 31) for x in xs]
        return [from_bits(bits(float(w))) for w in words]
    operation = (round, math.floor, math.ceil, math.trunc)[ROUND_MODES[name] & 3]
    doubled = name == "doubled_control" or (name == "split_round" and not intel_packed)
    out = []
    for x in xs:
        value = 2 * x if doubled else x
        rounded = operation(value)
        out.append(float(rounded) if rounded else math.copysign(0.0, value))
    return out


class BuilderTrace:
    def __init__(self, p):
        self.p = p
        self.calls = []
        self.current = None
        for pc in (NONMEMBER, CLASSIFIED, ALTERNATE, CALL, AFTER):
            p.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p, r = self.p, machine.reg_read
        if pc == NONMEMBER:
            original = p.instruction(r(reg.UC_X86_REG_RSI))
            assert self.current is None
            self.current = dict(scalar_opcode=original[0], scalar_location=original[2], scalar_operands=original[3],
                                classifier_returns=[r(reg.UC_X86_REG_AL)])
        elif pc in (CLASSIFIED, ALTERNATE):
            self.current["classifier_returns"].append(r(reg.UC_X86_REG_AL))
        elif pc == CALL:
            assert self.current["classifier_returns"] == [0, 0, 0] and r(reg.UC_X86_REG_R12) == SPECIAL
            op = p.opcode_name(r(reg.UC_X86_REG_R8))
            assert op == self.current["scalar_opcode"]
            first, end, limit = p.get(r(reg.UC_X86_REG_R9), "3Q")
            assert first < end <= limit and (end - first) in (8, 16, 24)
            args = p.get(first, f"{(end - first) // 8}Q")
            dest, width = p.get(r(reg.UC_X86_REG_RSP) + 0x20, "2Q")
            self.output = r(reg.UC_X86_REG_RDX)
            self.before = p.instruction(self.output)
            assert self.before == ("PHI", 0, 0, ())
            self.current.update(destination=dest, vector_width=width, resolved_arguments=args)
        else:
            event = self.current
            expected = special_packed_operation(event["scalar_opcode"], event["vector_width"], event["destination"],
                                                event["resolved_arguments"], replay_original_round_source=True)
            actual = p.instruction(self.output)
            assert actual == (self.before if expected is None else expected)
            event["emitted"] = None if actual == self.before else actual
            self.calls.append(event)
            self.current = None


class NumericProbe(SourceAllocatedProbe):
    def __init__(self, vendor, *args, **kwargs):
        super().__init__(vendor, *args, **kwargs)
        install_methods(self, vendor)
        self.builder = BuilderTrace(self)

    def plan_report(self):
        assert len(self.builder.calls) == 1 and self.builder.current is None
        setup, body = (self.read_block_code(b) for b in self.pointer_vector(self.function + 0x410)[-2:])
        broadcasts = [[self.names[r] for _, r in row.operands] for row in setup if row.opcode == "VBROADCASTSSYrr"]
        packed = [[row.opcode, [self.names[v] if k == 1 else v for k, v in row.operands]] for row in body[1:-4]]
        return dict(**super().plan_report(), special_builder=self.builder.calls[0], setup_broadcasts=broadcasts, packed_operations=packed)


def unmapped_case(vendor, tool, work, name):
    asm = work / "source.S"
    asm.write_text(source_text(name))
    raw, image, rvas, sizes = link(work, source=asm, modes=MODES)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[k], sizes[k]) for k in ("count_reads", "twice"))
    p = CompiledSiblings(vendor)
    install_methods(p, vendor)
    initialize_terminal_trap(p, vendor)
    trace = BuilderTrace(p)
    # End after the builder returns and before its output could be appended to the caller.
    p.run_linked(caller, helper, rvas, "count_reads", until=0x843440)
    event, = trace.calls
    assert event["scalar_opcode"] == UNMAPPED[name][1] and event["emitted"] is None
    return dict(source_pe_sha256=digest(raw), builder=event)


def corrected_graph(helper, caller, helper_rva, caller_rva, vendor, registers, tool):
    tables = llvm_lift_tables(tool)
    target = target_registers(vendor, tables, register_aliases(tool))
    hm, cm, _ = linked_models(tables, helper, caller, helper_rva, caller_rva)
    header, = (i for i, body in enumerate(caller.blocks) if any(row.instruction.opcode == ROUND_SCALAR for row in body))
    preheader, = (p for p in caller.predecessors[header] if p != header)
    source = source_function(caller, helper_rva)
    invariants = read_loop_invariants(header, cm.settled[header].entry, cm.decoded, registers, tables[0])
    graph, analysis = lower_allocated_float_read(source, preheader, header, registers, target, cm.rva, cm.settled,
                                                 dict(enumerate(cm.parents)), cm.calls,
                                                 {hm.rva: ReadCallee(hm.settled, hm.outputs, hm.decoded)},
                                                 invariant_sources=invariants)
    assert analysis.allocation is not None
    return graph


def check_corrected(work, result, graph, helper_rva, tool, oracle):
    memory = bytearray((work / "numeric-image.bin").read_bytes())
    corrected, entries = [], {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for output in result["cases"]["count_reads"]["outputs"]:
        start, length = output["placement"], output["matched_bytes"]
        original = bytes(memory[start:start + length])
        replacement = place(graph, start, helper_rva, tool)
        assert digest(original) == output["sha256"] and len(replacement) == length
        before = list(decoder.disasm(original, start))
        after = list(decoder.disasm(replacement, start))
        changed = [(a, b) for a, b in zip(before, after, strict=True) if a.bytes != b.bytes]
        assert all(a.address == b.address and a.mnemonic == b.mnemonic for a, b in changed)
        assert [a.mnemonic for a, _ in changed] == ["vroundps", "vmovaps"]
        (a, b), (copy_before, copy_after) = changed
        assert a.reg_name(a.operands[1].reg) == "ymm0" and b.reg_name(b.operands[1].reg) == "ymm1"
        assert a.operands[0].reg == copy_before.operands[1].reg and b.operands[0].reg == copy_after.operands[1].reg
        memory[start:start + length] = replacement
        entries[f"corrected_{start}"] = start, True
        corrected.append(dict(placement=start, bytes=length, sha256=digest(replacement),
                              changed_instructions=[dict(offset=a.address - start, opcode=a.mnemonic, original=a.op_str, corrected=b.op_str)
                                                    for a, b in changed]))
    scratch = work / "corrected"
    scratch.mkdir()
    checked = check_hardware(scratch, memory, entries, observed_vector=4, array_results=oracle, float_inputs=inputs)
    differences = packed_differences = 0
    for alignment in checked["alignments_mod_32"]:
        xs = inputs(alignment)
        flags = [bits(a) != bits(b) for a, b in zip(arithmetic_results("split_round", xs),
                                                    arithmetic_results("split_round", xs, intel_packed=True), strict=True)]
        differences += sum(flags)
        packed_differences += len(entries) * sum(sum(flags[n - 8:n]) for n in range(16, 65, 8))
    assert differences and packed_differences
    xs = inputs(0)
    position = 14
    before = arithmetic_results("split_round", xs, intel_packed=True)[position]
    after = arithmetic_results("split_round", xs)[position]
    assert (xs[position], before, after) == (0.75, 0.0, 1.0)
    example = dict(alignment=0, length=16, final_lane=6, input=xs[position], doubled=2 * xs[position],
                   original_packed=before, scalar_and_corrected=after)
    return dict(outputs=corrected, **checked, different_input_positions=differences,
                different_packed_lane_checks=packed_differences, example=example)


def run_image(name, dll, directory, tool):
    work = directory / name
    work.mkdir()
    if name in UNMAPPED:
        return name, unmapped_case(pefile.PE(str(dll), fast_load=True), tool, work, name)
    vendor, registers, factory, admit = arithmetic_target(dll, tool, NumericProbe)
    corrected = None
    helper_address = None

    def admission(hp, fp, hr, cr, image, cs):
        nonlocal corrected, helper_address
        if name == "split_round" and corrected is None:
            corrected, helper_address = corrected_graph(hp, fp, hr, cr, vendor, registers, tool), hr
        return admit(hp, fp, hr, cr, image, cs)

    def scalar_results(xs, _):
        return arithmetic_results(name, xs)

    tails = []

    def packed_lanes(xs, count, wide, values, fmaf):
        if name == "split_round" and wide:
            return arithmetic_results(name, xs[count - 8:count], intel_packed=True)
        if name == "external_merge" and not wide:
            previous = expected_value(xs[count - 1], 16, fmaf, arithmetic=True)
            tails.append(bits(previous))
            return [values[0], previous, previous, previous, 0.0, 0.0, 0.0, 0.0]
        return values

    result = programs(vendor, work, tool, "rsi", "r10", registers, source_text=source_text(name), admission=admission,
                      packed_probe=factory, observed_vector=4, array_results=scalar_results, float_inputs=inputs,
                      packed_exit_lanes=packed_lanes if name in ("split_round", "external_merge") else None)
    a = result["allocation"]
    event = a["special_builder"]
    assert event["scalar_opcode"] == (ROUND_SCALAR if name in ROUND_MODES else CONVERT_SIGNED)
    assert event["emitted"] is not None
    if name == "external_merge":
        assert a["setup_broadcasts"] == [["YMM5", "XMM5"]]
        assert event["resolved_arguments"][0] == registers["ZMM5"]
        assert len(tails) == 400
        result["scalar_tails_after_broadcast"] = dict(checked=len(tails), upper_lane_checks=3 * len(tails),
                                                      distinct_merge_words=len(set(tails)), first_merge_word=f"{tails[0]:08x}")
    assert result["cases"]["count_reads"]["lowered"] and not result["cases"]["keep_last_read"]["lowered"]
    assert sum(result["final_eight_lane_loads"].values()) == 56
    if corrected is not None:
        result["source_correct_round"] = check_corrected(work, result, corrected, helper_address, tool, scalar_results)
    return name, result


def audit(dll, directory, tool):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    assert image.get_qword_at_rva(VTABLE + 0x2B0) == image.OPTIONAL_HEADER.ImageBase + SPECIAL
    rows, spans = observe_instruction_ranges(dll, image, RANGES)
    assert rows[0x3A6E20].op_str == rows[0x3A6EF7].op_str == "qword ptr [rsp + 0x68], 0x100"
    names = (*ROUND_MODES, *CONVERSIONS, *UNMAPPED)
    with get_context("fork").Pool(1, maxtasksperchild=1) as worker:
        cases = dict(worker.starmap(run_image, [(n, dll, directory, tool) for n in names], chunksize=1))
    assert len({r["source_pe_sha256"] for r in cases.values()}) == len(names)
    totals = Counter(images=len(names), builder_returns=len(names), unchanged_builder_outputs=len(UNMAPPED))
    for name in (*ROUND_MODES, *CONVERSIONS):
        case = cases[name]
        outputs = [o for mode in case["cases"].values() for o in mode["outputs"]]
        totals.update(widened=1, scalar=1, placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs),
                      hardware_calls=case["hardware_calls"], eight_lane_results=sum(case["final_eight_lane_loads"].values()),
                      live_intervals=case["allocation"]["live_intervals"])
    fixed = cases["split_round"]["source_correct_round"]
    totals.update(corrected_placements=len(fixed["outputs"]), corrected_hardware_calls=fixed["hardware_calls"],
                  corrected_eight_lane_results=sum(fixed["final_eight_lane_loads"].values()))
    return dict(sha256=REFERENCE_SHA256, ranges=spans, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
