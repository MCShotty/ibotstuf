"""Recover the resource iteration order that breaks ties in Intel's scalar dependency scorer."""

import argparse
from collections import Counter
from dataclasses import replace
import gc
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
from random import Random

import capstone
import pefile
from unicorn import UC_HOOK_CODE, x86_const as x86

from ibot.reference.dependency_resource_order import dependency_resource_buckets, dependency_resource_hash
from ibot.reference.false_dependencies import (
    DEFAULT_OPTIONS, false_dependency_score_eligible, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source,
)
from . import audit_intel_converted_loop_dependencies as dep
from . import audit_intel_false_dep_chain_uses as uses
from . import audit_intel_false_dep_region_score as scoring
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_false_dep_scalar_merge import XMM15, register_class
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_scalar_merge import encode_rows
from .audit_intel_split_call_dependencies import MOVES, READ_RESULT, analyze, block_rows
from .audit_intel_split_direct_call_image import prepare_call
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT


VISIT_RESOURCE = 0x376187
HASH = uses.RANGES["hash_resource"][0]
RANGES = {k: uses.RANGES[k] for k in ("hash_resource", "hash_eight_byte_resource_components", "grow_resource_map", "move_resource_map")}
RANGES.update({
    "probe_resource_key_and_advance": (0x379109, 0x3791FE),
    "choose_resource_table_capacity": (0x378FDC, 0x37903B),
    "score_current_resource": (VISIT_RESOURCE, 0x3761F4),
    "advance_to_next_resource": (0x376362, 0x3763C7),
    "default_reduction_gate": (0x36D079, 0x36D093),
})


def key_at(probe, address):
    kind, = probe.get(address, "I")
    assert kind in (0, 1)
    value, = probe.get(address + 4, "i" if kind else "H")
    return kind, value


def read_buckets(probe, header):
    storage, used, deleted, capacity = probe.get(header, "Q3I")
    result = []
    for i in range(capacity):
        row = storage + 32 * i
        kind, = probe.get(row, "I")
        result.append(None if kind == 2 else key_at(probe, row))
    assert deleted == 0 and sum(k is not None for k in result) == used
    return tuple(result)


def check_tables(image):
    probe = uses.ChainUseProbe(image)
    rng = Random(474)
    stress = [(0, i) for i in range(121)] + [(1, -8 - 65536 * i) for i in range(80)]
    shuffled = stress.copy()
    rng.shuffle(shuffled)
    keys = [(0, i) for i in range(len(probe.names))] + [(1, n) for n in (0, 1, -1, -8, 65528, -65544, 2**31 - 1, -(2**31))]
    keys += [(kind, rng.randrange(2**32)) for kind in (0, 1) for _ in range(64)]
    probe.heap_cursor, probe.allocations = probe.heap_base, {}
    key = probe.reserve(8)
    digest = hashlib.sha256()
    for kind, value in keys:
        probe.put(key, "2I", kind, value & 0xFFFFFFFF)
        probe.call(HASH, ((x86.UC_X86_REG_RCX, key),))
        observed = probe.machine.reg_read(x86.UC_X86_REG_RAX)
        assert observed == dependency_resource_hash(kind, value), (kind, value, hex(observed))
        digest.update(observed.to_bytes(8, "little"))
    # These stack offsets hash identically while their signed 32-bit keys remain distinct.
    colliding = ((1, -8), (1, 65528), (1, -65544))
    assert len({dependency_resource_hash(*k) for k in colliding}) == 1
    sequences = [(), *permutations(colliding), *permutations(((0, 120), (0, 121), (0, 249))),
                 ((0, 119), (0, 249), (0, 119 + 65536), (0, 249)), stress, list(reversed(stress)), shuffled]
    # Duplicate insertions directly before the 48th, 96th and 192nd distinct keys.
    sequences.append([k for i, key in enumerate(stress) for k in ((stress[0], key) if i in (47, 95, 191) else (key,))])
    totals = Counter(hashes=len(keys), sequences=len(sequences))
    growths = Counter()
    for sequence in sequences:
        probe.heap_cursor, probe.allocations = probe.heap_base, {}
        probe.initialize_chain(DEFAULT_OPTIONS.max_iterations)
        probe.put(uses.READER, "2Q", 0x10000, 0x20000)
        assert read_buckets(probe, uses.CHAIN + 0x20) == dependency_resource_buckets(()) == ()
        history = []
        previous_capacity = 0
        for kind, value in sequence:
            packed = kind | ((value & 0xFFFFFFFF) << 32)
            probe.call(scoring.INSERT_USE, ((x86.UC_X86_REG_RCX, uses.CHAIN), (x86.UC_X86_REG_RDX, packed),
                                           (x86.UC_X86_REG_R8, uses.READER)), count=2_000_000)
            history.append((kind, value))
            actual = read_buckets(probe, uses.CHAIN + 0x20)
            assert actual == dependency_resource_buckets(history), (len(history), kind, value)
            if len(actual) != previous_capacity:
                distinct, = probe.get(uses.CHAIN + 0x28, "I")
                growths[distinct, previous_capacity, len(actual)] += 1
                previous_capacity = len(actual)
            digest.update(json.dumps(actual, separators=(",", ":")).encode())
            totals["insertions_checked"] += 1
    assert {step[2] for step in growths} == {64, 128, 256, 512}
    return dict(**totals, capacity_changes=[(*step, n) for step, n in sorted(growths.items())], result_sha256=digest.hexdigest())


def scalar_bytes(encoder, opcode, registers):
    encoder.set_instruction(opcode, tuple((1, reg) for reg in registers))
    code, fixup = encoder.encode()
    assert fixup is None
    return code


def run_tie(image, decoder, encoder, opcodes, regs, cs, condition, merge_reg, move, reduction):
    dest, merge = regs["XMM1"], regs[f"XMM{merge_reg}"]
    conversion = scalar_bytes(encoder, opcodes["VCVTSI2SSrr"], (dest, merge, regs["EAX"]))
    multiply = scalar_bytes(encoder, opcodes["VMULSSrr"], (merge, dest, dest))
    assert len(conversion) == len(multiply) == 4
    probe, _, _ = prepare_call(image, decoder, regs, cs, condition, conversion + MOVES[move], "sampled", 999_990,
                               backedges=10_000, callee_scalar=multiply, loop_jump="before_call")
    vm = probe.machine
    blocks = [b for fn in probe.functions.values() for b in probe.vector(fn + 0x3E0)]
    before = block_rows(probe, blocks)
    history, evaluated = [], []
    state, buckets = None, None
    option = dep.admission.OPTIONS["min_chain_reduction"]

    def trace(vm, site, _size, _data):
        nonlocal state, buckets
        if site == scoring.INSERT_USE:
            packed = vm.reg_read(x86.UC_X86_REG_RDX)
            assert packed & 0xFFFFFFFF == 0
            history.append((0, (packed >> 32) & 0xFFFF))
        elif site == dep.OPTIMIZE:
            state = vm.reg_read(x86.UC_X86_REG_RCX)
            assert probe.get(option.value, "I") == (DEFAULT_OPTIONS.min_chain_reduction,)
            if reduction != DEFAULT_OPTIONS.min_chain_reduction:
                probe.put(option.value, "I", reduction)
        elif site == READ_RESULT:
            assert vm.reg_read(x86.UC_X86_REG_RAX) & 255 == 1
            chain, = probe.get(state + 0x90, "Q")
            buckets = read_buckets(probe, chain + 0x20)
        elif site == VISIT_RESOURCE:
            evaluated[-1].append(key_at(probe, vm.reg_read(x86.UC_X86_REG_RDI)))
        else:
            evaluated.append([])

    sites = (dep.OPTIMIZE, scoring.INSERT_USE, READ_RESULT, 0x36CDE8, 0x36D05B, VISIT_RESOURCE)
    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=site, end=site) for site in sites]
    try:
        result = analyze(probe, 10_000)
    finally:
        for hook in hooks:
            vm.hook_del(hook)
    vector, counter, r9, r8 = ((0, regs[n]) for n in (f"ZMM{merge_reg}", "R10", "R9", "R8"))
    expected_history = [r9, vector, r9, counter] if move == "R9" else [r9, r8, vector, r8, r9, counter]
    predicted = dependency_resource_buckets(expected_history)
    assert history == expected_history and buckets == predicted
    order = [key for key in predicted if key is not None]
    assert evaluated == [order] * len(result["scores"])
    two_cycles = move == "R9"
    scalar_first = not two_cycles or order.index(vector) < order.index(r9)
    scalar_path = [("callee", 6, 6, "VMULSSrr"), ("caller", 0, 10, "VCVTSI2SSrr")]
    moves_path = [("callee", 6, 10, "MOV64rr"), ("caller", 0, 14, "MOV64rr")]
    first = scalar_path if scalar_first else moves_path
    scores = [dict(stage="baseline", complete=True, path=first)]
    if scalar_first:
        trial = moves_path if two_cycles else []
        scores.append(dict(stage="trial", complete=True, path=trial))
        expected_change = false_dependency_score_eligible(len(first), len(trial), replace(DEFAULT_OPTIONS, min_chain_reduction=reduction))
        assert result["score_gate"] == dict(baseline=len(first), trial=len(trial), bound=(100 - reduction) * len(first))
    else:
        expected_change = False
        assert result["score_gate"] is None
    assert result["scores"] == scores and result["changed"] == expected_change
    assert result["candidates"] == [(first[0], False), (first[1], scalar_first)]
    if expected_change:
        head = probe.vector(probe.functions[CALLER] + 0x3E0)[0]
        rows = before[head]
        i, = (i for i, row in enumerate(rows) if row.opcode == "VCVTSI2SSrr")
        lane = scalar_merge_source(rows[i].opcode)
        _, _, xmm = register_class(image)
        edit = replace_scalar_merge_source(rows[i], lane, XMM15)
        restore = restore_vector_lanes(merge, dest, lane.begin, lane.end, xmm)
        before[head] = (*rows[:i], edit, restore, *rows[i + 1:])
    final = block_rows(probe, blocks)
    assert final == before
    scalars = []
    for function in (CALLER, CALLEE):
        for block in probe.vector(probe.functions[function] + 0x3E0):
            rows = [row for row in final[block] if row.opcode in ("VCVTSI2SSrr", "VMOVSSrr", "VMULSSrr")]
            for code in encode_rows(rows, probe, encoder):
                inst, = cs.disasm(code, 0)
                assert inst.size == len(code)
                scalars.append((inst.mnemonic, inst.op_str, code.hex()))
    if expected_change:
        expected_scalars = [("vcvtsi2ss", "xmm1, xmm15, eax"), ("vmovss", f"xmm1, xmm{merge_reg}, xmm1")]
    else:
        expected_scalars = [("vcvtsi2ss", f"xmm1, xmm{merge_reg}, eax")]
    expected_scalars.append(("vmulss", f"xmm{merge_reg}, xmm1, xmm1"))
    assert [row[:2] for row in scalars] == expected_scalars
    return dict(condition=condition, merge_register=f"XMM{merge_reg}", caller_move=move, min_chain_reduction=reduction,
                source_scalar=[conversion.hex(), multiply.hex()], discovery=history,
                physical_buckets=[(i, *key) for i, key in enumerate(buckets) if key is not None],
                evaluations=evaluated, scores=scores, native_comparison=result["score_gate"], changed=result["changed"],
                final_scalar_instructions=scalars)


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    ins, ranges = observe_instruction_ranges(path, image, RANGES)
    for addr, operands in ((0x36AE50, "eax, word ptr [rcx + 4]"), (0x37916C, "dword ptr [rdi + 4], ecx"),
                           (0x37410F, "ecx, 0x40"), (0x376362, "rdi, 0x20"), (0x36D091, "0x36d0d0")):
        assert ins[addr].op_str == operands
    tables = check_tables(image)
    encoder, decoder = EmissionProbe(image), NativeX86Decoder(image)
    opcodes = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    matrix = list(product((4, 5), (2, 3, 4, 5, 6, 7), ("R9",), (15,)))
    matrix.extend((cc, 3, move, threshold) for cc, (move, threshold) in
                  product((4, 5), (("R9", 99), ("R9", 100), ("R8", 100))))
    cases, totals = [], Counter()
    for condition, merge, move, reduction in matrix:
        case = run_tie(image, decoder, encoder, opcodes, regs, cs, condition, merge, move, reduction)
        cases.append(case)
        gate = case["native_comparison"]
        tie = gate is not None and gate["trial"] == gate["baseline"]
        totals.update(cases=1, default_cases=reduction == 15, rewrites=case["changed"],
                      tied_scores_committed=tie and case["changed"], default_tied_scores_committed=tie and reduction == 15 and case["changed"],
                      tied_scores_rejected=tie and not case["changed"], move_cycles_first=gate is None,
                      equal_gate_accepted=gate is not None and gate["trial"] == gate["bound"] and case["changed"])
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, resource_tables=tables, totals=dict(totals), cases=cases,
                fixtures=["native resource hashing, insertion, growth and iteration on register and signed stack keys",
                          "same profiled caller and callee shapes with a competing R9 cycle and a scalar merge cycle",
                          "original scoring, recovery, and final instruction verification under default and explicit thresholds"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
