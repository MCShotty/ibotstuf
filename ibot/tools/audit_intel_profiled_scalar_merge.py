"""Replay Intel's scalar merge-source edit in a decoded, inlined and reordered loop."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.false_dependencies import replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.x86_shortening import Instruction
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_false_dep_scalar_merge import XMM15, register_class
from .audit_intel_icp_index_vector import MARKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


# The second multiply uses three-byte VEX to address XMM9 in the r/m field.
PAIRS = (("c5ea2ac8c5f259d1", 1, 2), ("c5422ac8c4c13259f9", 9, 7))
RANGES = {
    "empty_mispredict_region_list": (0x369F02, 0x369F45),
    "simulate_candidate_and_rescore": (0x36D052, 0x36D067),
    "call_selected_recovery_and_return": (0x36D0C7, 0x36D0D0),
    "recover_selected_scalar_lanes": (0x36D920, 0x36D92A),
    "replace_merge_operand": (0x36DAD9, 0x36DAE8),
    "insert_recovery_instruction": (0x36DB2D, 0x36DB32),
}


def read_join(probe):
    begin, end = probe.get(probe.owned[4], "2Q")
    return tuple(Instruction(*probe.instruction(row)) for row in range(begin, end, 32))


def encode_rows(rows, probe, encoder):
    output = []
    for row in rows:
        operands = row.operands
        if (MARKER, 0) in operands:
            operands = operands[:operands.index((MARKER, 0))]
        encoder.set_instruction(probe.opcodes[row.opcode], operands)
        code, fixup = encoder.encode()
        assert fixup is None
        output.append(code)
    return output


def compare(image, decoder, encoder, regs, xmm, cs, pair, condition, backedges, control, misses):
    raw, destination, merge = pair
    body = bytes.fromhex(raw)
    probe, info = counted_module(image, decoder, regs, cs, condition, backedges, body, control, sampled_misses=misses)
    d, m = regs[f"XMM{destination}"], regs[f"XMM{merge}"]
    source = read_join(probe)
    convert, multiply = source
    assert (convert.opcode, multiply.opcode) == ("VCVTSI2SSrr", "VMULSSrr")
    assert convert.operands[:3] == ((1, d), (1, m), (1, regs["EAX"]))
    assert multiply.operands[:3] == ((1, m), (1, d), (1, d))
    assert b"".join(encode_rows(source, probe, encoder)) == body

    def unaffected():
        blocks = [b for owner in probe.functions.values() for b in probe.vector(owner + 0x3E0)]
        edges = [(b, probe.pointer_vector(b + 0x18), probe.pointer_vector(b + 0x28), probe.get(b + 0x98, "Q"))
                 for b in blocks]
        return edges, [(b, probe.read_block_code(b)) for b in blocks if b != probe.owned[4]]

    original = unaffected()
    observed = dependency_pass(probe)
    assert unaffected() == original
    installed = control == "default" and misses != 0
    assert info["conversion_installed"] == installed and probe.constructions == int(misses != 0)
    active = backedges >= 10_000
    expected_rewrite = active and not installed
    assert observed["changed"] == (expected_rewrite if active else None)
    expected_scores = []
    expected = source
    if expected_rewrite:
        span = scalar_merge_source(convert.opcode)
        saved = restore_vector_lanes(m, d, span.begin, span.end, xmm)
        expected = (replace_scalar_merge_source(convert, span, XMM15), saved, multiply)
        assert saved.opcode == "VMOVSSrr" and "recover" in observed["stages"]
        expected_scores = [dict(stage="baseline", complete=True, path=[(4, 1, multiply.opcode), (4, 0, convert.opcode)]),
                           dict(stage="trial", complete=True, path=[])]
    assert observed["scores"] == expected_scores
    assert observed["rejected_stack_instruction"] == ((0, 3, "LEA64r") if active and installed else None)
    after = read_join(probe)
    assert after == expected
    encoded = encode_rows(after, probe, encoder)
    output = b"".join(encoded)
    ops = [(i.mnemonic, i.op_str) for i in cs.disasm(output, 0)]
    dest, src = f"xmm{destination}", f"xmm{merge}"
    expected_ops = [("vcvtsi2ss", f"{dest}, {src}, eax"), ("vmulss", f"{src}, {dest}, {dest}")]
    if expected_rewrite:
        expected_ops[:1] = [("vcvtsi2ss", f"{dest}, xmm15, eax"), ("vmovss", f"{dest}, {src}, {dest}")]
    assert ops == expected_ops and sum(i.size for i in cs.disasm(output, 0)) == len(output)
    return dict(condition=condition, loop_backedges=backedges, sampled_callee_mispredictions=misses, control=control,
                counted_header=info["head_count"], discovered_regions=probe.constructions, converted=installed,
                caller_layout=info["caller_layout"], destination=destination, merge=merge, source=raw,
                emitted=output.hex(), emitted_instructions=[row.hex() for row in encoded], disassembly=ops,
                dependency_stages=observed["stages"], scores=observed["scores"],
                indexed_count=len(observed["indexed"]), changed=observed["changed"],
                rejected_stack_instruction=observed["rejected_stack_instruction"])


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, target in ((0x369F3F, "0x36a15d"), (0x36D05B, "0x375f40"), (0x36D0C7, "0x36d110"),
                         (0x36D920, "r10"), (0x36DAD9, "qword ptr [rax + 0x788]"), (0x36DB2D, "0x11a7d0")):
        assert code[site].op_str == target
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    _, _, xmm = register_class(image)
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    cases = []
    modes = (("default", 0), ("default", 22_224), ("dry_run", 22_224))
    for pair, condition, edges, (control, misses) in product(PAIRS, (4, 5), (9_999, 10_000), modes):
        cases.append(compare(image, decoder, encoder, regs, xmm, cs, pair, condition, edges, control, misses))
        gc.collect()
    totals = Counter(cases=len(cases))
    for case in cases:
        totals.update(below_threshold=case["changed"] is None, converted=case["converted"],
                      rejected_stack_accesses=bool(case["rejected_stack_instruction"]), trials=len(case["scores"]) == 2,
                      rewritten=bool(case["changed"]), rewritten_at_defaults=case["control"] == "default" and bool(case["changed"]))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases,
                fixtures=["decoded scalar AVX register pairs supplied at the inlined return join",
                          "supplied x64 bodies, BTF0 samples, symbols, allocation and runtime services",
                          "original inliner, region driver, dependency pass and x86 emitter",
                          "source and post-pass bytes cover the two-instruction join and any generated recovery instruction"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
