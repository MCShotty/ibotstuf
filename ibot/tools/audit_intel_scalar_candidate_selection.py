"""Compare the original loop worker with a portable scalar decision from reaching definitions."""

import argparse
from collections import Counter
from dataclasses import replace
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, x86_const as x86

from ibot.reference.dependency_resource_order import dependency_resource_buckets
from ibot.reference.false_dependencies import (
    DEFAULT_OPTIONS, DependencyDefinition, DependencyState, DependencyUse, collect_false_dependency_uses, scalar_merge_source,
)
from ibot.reference.scalar_dependency_rewrite import ScalarDependencyRegion, choose_scalar_rewrite
from ibot.reference.x86_shortening import prime_operand_count
from . import audit_intel_converted_loop_dependencies as dep
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_false_dep_chain_uses import ChainUseProbe
from .audit_intel_false_dep_register_reads import REGISTER_SET, RegisterReadProbe
from .audit_intel_false_dep_resource_order import read_buckets, scalar_bytes
from .audit_intel_false_dep_resource_writes import ResourceWriteProbe
from .audit_intel_false_dep_scalar_merge import XMM15, register_class
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_scalar_merge import encode_rows
from .audit_intel_split_call_admission import live_slots
from .audit_intel_split_call_dependencies import MOVES, READ_RESULT, analyze, block_rows
from .audit_intel_split_direct_call_image import prepare_call
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder, REG32, REG64


RANGES = {
    "classify_candidate_and_resolve_reaching_merge_writer": (0x36CE40, 0x36CF8D),
    "test_writer_in_baseline_path": (0x36CF8D, 0x36CFD9),
    "cut_only_the_selected_register_read": (0x36D022, 0x36D060),
    "copy_trial_choose_recovery_and_advance_candidate": (0x36D060, 0x36D100),
    "count_rewritten_regions": (0x36AAC2, 0x36AADE),
    "advance_to_next_owned_region": (0x36AC08, 0x36AC48),
}


def fixture(shape):
    a = ("VCVTSI2SSrr", "XMM1", "XMM2", "EAX")
    b = ("VCVTSI2SSrr", "XMM4", "XMM3", "EDX")
    c = ("VCVTSI2SSrr", "XMM6", "XMM5", "EAX")

    def mul(dest, source):
        return "VMULSSrr", dest, source, source

    if shape == "independent":
        return [a, b], [mul("XMM2", "XMM1"), mul("XMM3", "XMM4")]
    if shape == "ring":
        return [a, b], [mul("XMM2", "XMM4"), mul("XMM3", "XMM1")]
    if shape == "ring-and-pair":
        return [a, b, c], [mul("XMM2", "XMM4"), mul("XMM3", "XMM1"), mul("XMM5", "XMM6")]
    # The integer input carries the loop dependency of one conversion. Its upper lanes have a separate producer.
    trunc = ("VCVTTSS2SIrr", "R11D", "XMM3")
    from_integer = ("VCVTSI2SSrr", "XMM1", "XMM2", "R11D")
    off_path = mul("XMM2", "XMM7")
    if shape in ("off-path", "unwritten"):
        return [from_integer], [("VCVTTSS2SIrr", "R11D", "XMM1"), *([off_path] if shape == "off-path" else [])]
    if shape == "skip-then-recover":
        return [("VCVTSI2SSrr", "XMM4", "XMM1", "EAX"), mul("XMM3", "XMM4")], [trunc, off_path, from_integer]
    raise ValueError(shape)


def read_definitions(probe, header):
    result = {}
    for slot in live_slots(probe, header, 64):
        pc, marker = probe.get(slot, "2Q")
        maps = []
        for stack in (False, True):
            members = ResourceWriteProbe.resources(probe, slot + 8, stack=stack)
            maps.append({n: DependencyDefinition(probe.get(row + 8, "2Q")) for n, row in members.items()})
        result[pc] = DependencyState(marker, *maps)
    return result


class RegisterInputs:
    def __init__(self, image):
        self.reader = RegisterReadProbe(image)
        self.cache = {}

    def __call__(self, row):
        clean = row._replace(location=0, operands=row.operands[:prime_operand_count(row.operands)])
        if clean not in self.cache:
            _, observed = self.reader.collect(clean)
            data, _, _, capacity = self.reader.get(REGISTER_SET, "Q3I")
            keys = self.reader.get(data, f"{capacity}H") if capacity else ()
            ordered = tuple(r for r in keys if r < 0xFFFE)
            assert frozenset(ordered) == observed
            self.cache[clean] = ordered
        return self.cache[clean]


def check_truncations(decoder, encoder, reads, cs):
    registers = {name: i for i, name in enumerate(reads.reader.names)}
    counts = Counter()
    digest = hashlib.sha256()
    for width, dests, op in ((32, REG32, "VCVTTSS2SIrr"), (64, REG64, "VCVTTSS2SI64rr")):
        for number, src in product(range(16), range(16)):
            dest, source = dests[number], f"xmm{src}"
            operands = (registers[dest.upper()], registers[source.upper()])
            encoded = scalar_bytes(encoder, reads.reader.opcodes[op], operands)
            decoder.load(encoded)
            status, decoded = decoder.decode(0, len(encoded), 0x1000)
            assert status == 0 and decoded.operands == ((2, number, width), (4, src, 32))
            row = lift_instruction(decoded, registers)
            assert row.opcode == op and row.operands == tuple((1, reg) for reg in operands)
            encoder.set_instruction(reads.reader.opcodes[row.opcode], row.operands)
            assert encoder.encode() == (encoded, None)
            ins, = cs.disasm(encoded, 0x1000)
            assert (ins.mnemonic, ins.op_str) == ("vcvttss2si", f"{dest}, {source}")
            counts[width] += 1
            digest.update(encoded)
    return dict(gpr32=counts[32], gpr64=counts[64], encodings_sha256=digest.hexdigest())


def read_region(probe, state, blocks, rows, reads):
    # Read the original solver's output before Intel collects loop-crossing reads or calls either scorer.
    region, = probe.get(state, "Q")
    members, = probe.get(region + 0x20, "Q")
    entry, = probe.get(members, "Q")
    initial, = probe.get(dep.predecessors.INITIAL_BLOCK, "Q")
    stack, definitions = probe.get(state + 0x80, "2Q")
    incoming = read_definitions(probe, definitions + 0x48)
    outgoing = read_definitions(probe, definitions + 0x60)
    loads = {}
    for slot in live_slots(probe, stack + 0x18, 40):
        pc, store, offset = probe.get(slot, "QIi")
        if not store:
            loads[pc] = offset
    owned = [probe.get(slot, "Q")[0] for slot in live_slots(probe, state + 8, 8)]
    eligible = {probe.get(slot, "Q")[0] for slot in live_slots(probe, state + 0x20, 8)}
    counts = {b: probe.get(b + 0x98, "Q")[0] for b in owned}
    exits = {b: outgoing[blocks[b][-1]].block for b in owned if blocks[b] and blocks[b][-1] in outgoing}
    uses = {pc: DependencyUse((b, pc), reads(rows[pc]), loads.get(pc)) for b in owned for pc in blocks[b]}
    complete, iterations, crossing = collect_false_dependency_uses(
        uses.values(), incoming, counts, exits, eligible, entry_block=entry, initial_block=initial, anchor=dep.index.ANCHOR,
        max_iterations=DEFAULT_OPTIONS.max_iterations,
    )
    assert complete
    roots = tuple(u.position for u in uses.values() if counts[u.position[0]])
    return ScalarDependencyRegion(blocks[entry][0], dep.index.ANCHOR, blocks, rows, uses, incoming, roots, tuple(crossing)), crossing, iterations


def compare(image, decoder, encoder, reads, parents, xmm, cs, shape, condition, reverse_caller, reverse_callee, reduction):
    regs = {n: i for i, n in enumerate(reads.reader.names)}
    def encode(specs):
        return b"".join(scalar_bytes(encoder, reads.reader.opcodes[op], [regs[r] for r in operands]) for op, *operands in specs)

    caller, callee = fixture(shape)
    if reverse_caller:
        caller.reverse()
    if reverse_callee:
        callee.reverse()
    probe, raw, profile = prepare_call(image, decoder, regs, cs, condition, encode(caller) + MOVES["R8"], "sampled",
                                       999_983, backedges=10_000, callee_scalar=encode(callee), loop_jump="before_call")
    vm = probe.machine
    owners = {b: (fn, probe.get(b + 0x80, "I")[0]) for fn, header in probe.functions.items() for b in probe.vector(header + 0x3E0)}
    layout = {b: tuple(range(*probe.get(b, "2Q"), 32)) for b in owners}
    before = block_rows(probe, owners)
    rows = {pc: row for b in layout for pc, row in zip(layout[b], before[b], strict=True)}
    options = replace(DEFAULT_OPTIONS, min_chain_reduction=reduction)
    worker = None
    model = None
    crossing = None
    collection_steps = None
    native_scores, writer_checks, cuts, gates, events = [], [], [], [], []

    def label(pos):
        block, pc = pos
        fn, offset = owners[block]
        return ("caller" if fn == CALLER else "callee", offset, rows[pc].location - fn, rows[pc].opcode)

    def trace(vm, site, _size, _data):
        nonlocal worker, model, crossing, collection_steps
        if site == dep.OPTIMIZE:
            worker = vm.reg_read(x86.UC_X86_REG_RCX)
            option = dep.admission.OPTIONS["min_chain_reduction"].value
            assert probe.get(option, "I") == (DEFAULT_OPTIONS.min_chain_reduction,)
            if reduction != DEFAULT_OPTIONS.min_chain_reduction:
                probe.put(option, "I", reduction)
        elif site == 0x36CD74:
            model, crossing, collection_steps = read_region(probe, worker, layout, rows, reads)
        elif site == READ_RESULT:
            assert vm.reg_read(x86.UC_X86_REG_RAX) & 255
            chain, = probe.get(worker + 0x90, "Q")
            assert probe.get(chain + 0x18, "I") == (collection_steps,)
            buckets = read_buckets(probe, chain + 0x20)
            assert buckets == dependency_resource_buckets(model.crossing_reads)
            start, = probe.get(chain + 0x20, "Q")
            for i, key in enumerate(buckets):
                if key is not None:
                    assert ChainUseProbe.read_position_set(probe, start + i * 32 + 8) == crossing[key]
        elif site in (dep.pipeline.BASELINE, dep.pipeline.TRIAL):
            rbp = vm.reg_read(x86.UC_X86_REG_RBP)
            begin, count = probe.get(rbp - 0x40, "QI")
            native_scores.append((bool(vm.reg_read(x86.UC_X86_REG_RAX) & 255), probe.get(rbp + 0x70, "I")[0],
                                  tuple(probe.get(begin + 16 * i, "2Q") for i in range(count))))
        elif site == 0x36CF76:
            packed = vm.reg_read(x86.UC_X86_REG_XMM0)
            writer_checks.append((vm.reg_read(x86.UC_X86_REG_R13), (packed & ((1 << 64) - 1), packed >> 64)))
        elif site == 0x36D052:
            key = vm.reg_read(x86.UC_X86_REG_R8)
            reader, pc, kind, register = probe.get(key, "2QIH")
            assert kind == 0
            cuts.append(((reader, pc), register))
        elif site == 0x36D08B:
            gates.append((probe.get(worker + 0xA0, "I")[0], probe.get(worker + 0x148, "I")[0],
                          vm.reg_read(x86.UC_X86_REG_EAX)))
        else:
            events.append(site)

    sites = (dep.OPTIMIZE, 0x36CD74, READ_RESULT, dep.pipeline.BASELINE, dep.pipeline.TRIAL, 0x36CF76,
             0x36D052, 0x36D08B, 0x36D0F9, 0x36AC0D)
    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=i, end=i) for i in sites]
    try:
        native = analyze(probe, 10_000)
    finally:
        for hook in hooks:
            vm.hook_del(hook)
    selected = choose_scalar_rewrite(model, superregisters=parents, legacy_xmm=xmm, xmm15=XMM15, options=options)
    assert native_scores == [selected.baseline, *(score for _, score in selected.trials)], (shape, native_scores, selected)
    assert cuts == [(pos, parents[rows[pos[1]].operands[1][1]]) for pos, _ in selected.trials]
    length = len(selected.baseline.path)
    assert gates == [(length, len(trial.path), length * (100 - reduction) & 0xFFFFFFFF) for _, trial in selected.trials]
    edit = selected.edit
    assert native["changed"] == bool(edit) and vm.reg_read(x86.UC_X86_REG_R14) == int(bool(edit))
    assert events.count(0x36D0F9) == int(bool(edit)) and events.count(0x36AC0D) == 1
    path = selected.baseline.path
    examined = path if edit is None else path[:path.index(edit.position) + 1]
    assert native["candidates"] == [(label(pos), scalar_merge_source(rows[pos[1]].opcode) is not None) for pos in examined]
    writers = []
    for pc, producer in writer_checks:
        parent = parents[rows[pc].operands[1][1]]
        assert model.incoming[pc].registers[parent].position == producer
        writer = label(producer) if producer[0] in owners else ("anchor" if producer[1] == model.anchor else None)
        writers.append(dict(reader=label(model.uses[pc].position), writer=writer, on_baseline=producer in path))
    expected = before.copy()
    action = None
    if edit:
        b, pc = edit.position
        i = layout[b].index(pc)
        after = list(before[b])
        after[i] = edit.replacement
        assert edit.restore is not None
        after.insert(edit.restore_index, edit.restore)
        expected[b] = tuple(after)
        action = dict(selected=label(edit.position), delayed_over=[row.opcode for row in before[b][i + 1:edit.restore_index]],
                      restore=edit.restore.opcode)
    final = block_rows(probe, owners)
    assert final == expected
    scalars = []
    for b, (fn, _) in owners.items():
        scalar_rows = [row for row in final[b] if row.opcode.startswith("V")]
        for code in encode_rows(scalar_rows, probe, encoder):
            inst, = cs.disasm(code, 0)
            scalars.append(("caller" if fn == CALLER else "callee", inst.mnemonic, inst.op_str, code.hex()))
    scores = [dict(complete=ok, iterations=steps, path=[label(pos) for pos in path]) for ok, steps, path in native_scores]
    report = dict(shape=shape, condition=condition, reverse_caller=reverse_caller, reverse_callee=reverse_callee,
                  min_chain_reduction=reduction, collection_steps=collection_steps, scores=scores,
                  merge_writers=writers, cuts=[(label(pos), reads.reader.names[r]) for pos, r in cuts],
                  comparisons=[dict(baseline=b, trial=t, bound=limit) for b, t, limit in gates],
                  selected_edit=action, final_scalars=scalars, optimized_regions=vm.reg_read(x86.UC_X86_REG_R14))
    return probe, raw, profile, report


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for pc, mnemonic, operands in ((0x36CFD3, "je", "0x36d0d0"), (0x36D060, "lea", "rcx, [rdi + 0x140]"),
                                   (0x36D0CE, "jne", "0x36d0f9"), (0x36D0EE, "jb", "0x36ce40"),
                                   (0x36AC0D, "add", "rbx, 0x88")):
        assert (code[pc].mnemonic, code[pc].op_str) == (mnemonic, operands)
    decoder, encoder, reads = NativeX86Decoder(image), EmissionProbe(image), RegisterInputs(image)
    parents, xmm = dep.recovery.superregisters(image), register_class(image)[2]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    truncations = check_truncations(decoder, encoder, reads, cs)
    cases, totals = [], Counter()
    matrix = list(product(("independent", "ring"), (4, 5), (False, True), (False, True), (15,)))
    matrix.extend(product(("ring-and-pair",), (4, 5), (False, True), (False,), (15, 100)))
    matrix.extend(product(("off-path", "unwritten", "skip-then-recover"), (4, 5), (False,), (False,), (15,)))
    for args in matrix:
        probe, _, _, case = compare(image, decoder, encoder, reads, parents, xmm, cs, *args)
        action = case["selected_edit"]
        cases.append(case)
        totals.update(loops=1, rewrites=bool(action), delayed=bool(action and action["delayed_over"]),
                      trials=len(case["cuts"]), rejected_merge_writers=sum(not w["on_baseline"] for w in case["merge_writers"]),
                      multiple_trials=len(case["cuts"]) > 1, instructions_after_recovery=len(case["final_scalars"]))
        del probe
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, decoded_truncations=truncations, totals=dict(totals), cases=cases,
                fixtures=["profiled, decoded caller/callee with an independently registered callee entry",
                          "native reaching definitions, normalized register reads and block order as portable model inputs",
                          "independent crossing-use collection, baseline, trial scores, selection and every final instruction"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
