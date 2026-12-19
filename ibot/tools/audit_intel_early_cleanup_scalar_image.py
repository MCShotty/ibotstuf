"""Trace the enabled early NOP worker through inlining, split selection and final PE emission."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from .audit_intel_competing_scalar_fragments import finish_module, padding
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def compare(image, decoder, encoder, regs, cs, condition, misses, extra_move, loop_code, exit_code):
    join = bytes.fromhex(PAIRS[0][0]) + (padding(3) if extra_move else b"")
    probe, info = counted_module(image, decoder, regs, cs, condition, 10_000, join, "default", sampled_misses=misses,
                                 loop_code=loop_code, exit_code=exit_code, remove_nops=True)
    erased = info["early_nop_removal"]
    for fn in ("callee", "caller"):
        raw = bytes.fromhex(info[fn + "_bytes"])
        expected = [i.address for i in cs.disasm(raw, 0) if i.mnemonic == "nop"]
        assert erased[fn] == dict(changed_functions=int(bool(expected)), erased_offsets=expected)
    deps = dependency_pass(probe)
    assert info["conversion_installed"] == bool(misses) and deps["changed"] == (misses == 0)
    head = info["conversion_head"]
    assert "NOOP" not in head and head.count("CMOV64rr") == int(bool(misses))
    result = finish_module(image, probe, info, encoder, cs)
    code = bytes.fromhex(result["output_text"])
    emitted = list(cs.disasm(code, 0))
    assert sum(i.size for i in emitted) == len(code) and all(i.mnemonic != "nop" for i in emitted)
    assert sum(i.mnemonic == "vmovss" for i in emitted) == int(deps["changed"])
    assert sum(i.mnemonic.startswith("cmov") for i in emitted) == int(bool(misses))
    measured = result["split_measurements"]
    assert measured["callee"]["original_hot"] == 16 + 3 * extra_move
    assert (measured["callee"]["proposed_hot"], measured["callee"]["proposed_cold"]) == (15 + 3 * extra_move, 8)
    assert (1 in measured["callee"]["fragment_tags"]) == extra_move
    return dict(condition=condition, sampled_mispredictions=misses, extra_join_move=extra_move,
                loop_code=loop_code.hex(), exit_code=exit_code.hex(), early_nop_removal=erased, conversion_head=head,
                converted=info["conversion_installed"], scalar_rewritten=deps["changed"], **result)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    settings = [(misses, move, b"", exit_code) for misses, move, exit_code in
                product((0, 22_224), (False, True), (b"\x90" * 8, padding(8)))]
    settings.extend(((0, True, b"", padding(96)), (22_224, True, padding(48), padding(8))))
    cases = []
    totals = Counter()
    for condition, (misses, move, loop_code, exit_code) in product((4, 5), settings):
        case = compare(image, decoder, encoder, regs, cs, condition, misses, move, loop_code, exit_code)
        cases.append(case)
        retained = sum(1 in row["fragment_tags"] for row in case["split_measurements"].values())
        totals.update(images=1, retained_functions=retained, rolled_back_functions=2 - retained,
                      removed_nops=sum(len(v["erased_offsets"]) for v in case["early_nop_removal"].values()),
                      both_retained=retained == 2, both_rolled_back=retained == 0,
                      converted=case["converted"], scalar_rewritten=case["scalar_rewritten"],
                      branches=len(case["linked_branches"]), rel32=sum(b["displacement_width"] == 4 for b in case["linked_branches"]))
        gc.collect()
    assert 0 < totals["both_retained"] < len(cases) and 0 < totals["both_rolled_back"] < len(cases)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                fixtures=["original early NOP-removal and CFG-normalization workers on both post-profile functions before inlining",
                          "each removed source offset checked against disassembly and surviving profile edges and counts checked unchanged",
                          "source callee contains a one-byte NOP in its cold arm and an optional three-byte R9 self-copy in its hot join",
                          "branch-preserving and branch-converting profiles run through original dependency, split and final PE workers"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
