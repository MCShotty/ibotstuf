"""Follow the cross-function dependency decision through splitting, PE placement and three code entries."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.function_order import CallSample
from .audit_intel_competing_scalar_fragments import NAMES
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_region_image import emit_image
from .audit_intel_profiled_scalar_image import adopt_split, check_branches, link_split_module
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_split_call_dependencies import score_case
from .audit_intel_split_direct_call_image import object_call
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def compare(image, decoder, encoder, regs, cs, condition, jump, convert_in, move, external):
    probe, source, case = score_case(image, decoder, regs, cs, condition, jump, convert_in, move, external=external)
    split = ProfiledSplitProbe(image)
    split.import_functions(probe, (CALLEE, CALLER))
    trials = {fn: split.run(fn) for fn in (CALLEE, CALLER)}
    assert all(t["retained"] for t in trials.values())
    call_at = case["source_call_offset"]
    # Branch repair drops the two-byte jump to the following block. A recovery in the caller adds four bytes.
    expected_offset = call_at - 2 * (jump == "before_call") + 4 * (case["changed"] and convert_in == "caller")
    measured_offsets = [object_call(t) for t in trials[CALLER]["measured"]]
    assert measured_offsets == [expected_offset, expected_offset]
    adopt_split(probe, split)
    writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    calls = (CallSample(1, 0, case["caller_head_count"], expected_offset),)
    output, sizes, tags, order, clusters = link_split_module(probe, encoder, writer, calls)
    arc, = probe.graph.arcs
    assert (arc.weight, arc.average_offset, arc.probability) == (100_000, expected_offset, 100_000 / case["callee_count"])
    merged = arc.probability >= 0.1
    assert merged == (len(clusters) == 1) and order == ((CALLER, CALLEE) if merged else (CALLEE, CALLER))
    owner = probe.functions[CALLEE]
    secondary = probe.resolve_call_entry(probe.labels[owner, 6][1])
    assert secondary[0] == CALLEE and secondary[1] != 0
    join = probe.vector(owner + 0x410)[secondary[1]]
    assert probe.get(join + 0x80, "I") == (6,)
    pe, code, digest, _ = emit_image(probe, StaticExceptionDirectoryProbe(image), output, source, cs)
    start = CALLEE - pe.OPTIONAL_HEADER.ImageBase
    source_entry = CALLER - CALLEE
    original = pe.get_data(start, source_entry + len(source[CALLER]))
    assert original[:len(source[CALLEE])] == source[CALLEE] and original[source_entry:] == source[CALLER]
    caller, callee, interior = (output.positions[key] for key in ((CALLER, 0), (CALLEE, 0), secondary))
    transfers = check_branches(pe, output, tags, code, cs)
    call, = [row for row in transfers if row["mnemonic"] == "call"]
    assert (call["offset"], call["target"]) == (caller + expected_offset, callee)
    displacement = int.from_bytes(code[call["offset"] + 1:call["offset"] + 5], "little", signed=True)
    assert displacement == callee - call["offset"] - 5 and (displacement > 0) == merged
    by_function = {fn: [] for fn in order}
    scalars = []
    for (fn, tag), (begin, end) in output.metadata.items():
        rows = list(cs.disasm(code[begin:end], begin))
        assert sum(i.size for i in rows) == end - begin
        for row in rows:
            if row.mnemonic.startswith("v"):
                assert tag == 0
                by_function[fn].append((row.mnemonic, row.op_str))
                scalars.append((NAMES[fn], row.address, row.mnemonic, row.op_str, row.bytes.hex()))
    conversion = [("vcvtsi2ss", "xmm1, xmm15, eax"), ("vmovss", "xmm1, xmm2, xmm1")] if case["changed"] else [
        ("vcvtsi2ss", "xmm1, xmm2, eax")]
    multiply = ("vmulss", "xmm2, xmm1, xmm1")
    expected = {CALLER: [], CALLEE: [multiply]}
    expected[CALLER if convert_in == "caller" else CALLEE][:0] = conversion
    assert by_function == expected
    first, = cs.disasm(code[interior:], interior, count=1)
    assert (first.mnemonic, first.op_str) == by_function[CALLEE][0]
    return dict(condition=condition, loop_jump=jump, convert_in=convert_in, caller_move=move, external=external,
                changed=case["changed"], scores=case["scores"], source_call_offset=call_at, object_call_offsets=measured_offsets,
                arc=arc._asdict(), graph_sizes={NAMES[fn]: sizes[fn] for fn in order}, function_order=[NAMES[fn] for fn in order],
                measured={NAMES[fn]: [(t["hot"], t["cold"]) for t in trials[fn]["measured"]] for fn in order}, retained=True,
                final_transfers=transfers, call_displacement=displacement, scalars=sorted(scalars, key=lambda row: row[1]),
                source_text=original.hex(), output_text=code.hex(), source_entry=source_entry, output_entry=caller,
                source_callee_entry=0, output_callee_entry=callee, source_secondary_entry=6, output_secondary_entry=interior,
                image_sha256=digest)


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    # With 17 sampled primary calls these cases place the total on either side of the HFSort boundary.
    matrix = list(product((4, 5), ("before_call",), ("caller", "callee"), ("R8", "R9"), (999_983, 999_984)))
    matrix.extend(product((4, 5), (None, "after_call"), ("caller", "callee"), ("R8",), (999_983,)))
    cases, totals = [], Counter()
    for condition, jump, owner, move, external in matrix:
        case = compare(image, decoder, encoder, regs, cs, condition, jump, owner, move, external)
        cases.append(case)
        totals.update(images=1, retained_functions=2, primary_calls=1, separately_resolved_secondary_entries=1,
                      forward_calls=case["call_displacement"] > 0, backward_calls=case["call_displacement"] < 0,
                      rewritten=case["changed"], rewrites_in_caller=case["changed"] and owner == "caller",
                      rewrites_in_callee=case["changed"] and owner == "callee", fixed_transfers=len(case["final_transfers"]))
        gc.collect()
    for condition, owner in product((4, 5), ("caller", "callee")):
        flat, after = [c for c in cases if c["condition"] == condition and c["convert_in"] == owner
                       and c["loop_jump"] in (None, "after_call")]
        assert flat["output_text"] == after["output_text"] and flat["source_text"] != after["source_text"]
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                fixtures=["two scalar instruction placements, three caller loop shapes, two function orders",
                          "original dependency worker, two native split trials per function, HFSort and PE fixups",
                          "original and emitted text with caller, primary callee and registered secondary entry offsets"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
