"""Follow multiple admitted loops through one Intel dependency pass and into a linked PE."""

import argparse
from collections import Counter
from contextlib import contextmanager
import gc
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, x86_const as x86

from ibot.reference.function_order import CallSample
from ibot.reference.scalar_dependency_rewrite import choose_scalar_rewrite
from . import audit_intel_converted_loop_dependencies as dep
from .audit_intel_competing_scalar_fragments import NAMES, padding
from .audit_intel_direct_call_profiles import CALLEE, CALLER, samples
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_false_dep_scalar_merge import XMM15, register_class
from .audit_intel_icp_jump_validation import BC
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_region_conversion import ProfiledConversionProbe
from .audit_intel_profiled_region_image import emit_image
from .audit_intel_profiled_scalar_image import adopt_split, check_branches, link_split_module
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_scalar_candidate_selection import RegisterInputs, read_region
from .audit_intel_secondary_entry_profiles import MODULE_BASES
from .audit_intel_split_call_admission import live_slots
from .audit_intel_split_call_dependencies import MOVES, block_rows, postdominator_services
from .audit_intel_split_direct_call_image import finish_surviving_call, object_call
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder


TABLE, SLOT, COUNTED, ADVANCE = 0x36A9D1, 0x36AA22, 0x36AADE, 0x36AC0D
RANGES = {"find_first_occupied_region": (TABLE, 0x36AA33),
          "count_worker_result": (dep.RETURNED, 0x36AAE2),
          "skip_empty_slots_and_advance_function": (0x36AC08, 0x36AC5A)}


def prepare(image, decoder, regs, cs, condition, backedges, move, self_merge, external):
    # First loop crosses a preserved call. The second loop has its own header, counter and vector pair.
    first_convert = bytes.fromhex("c5ea2ac8")  # vcvtsi2ss xmm1,xmm2,eax
    first_square = bytes.fromhex("c5f259d1")
    second_convert = bytes.fromhex("c5da2ae2" if self_merge else "c5e22ae2")
    second_square = bytes.fromhex("c5da59dc")
    raw, call_at, first_latch, bridge = dep.counted_source(
        condition, first_square + padding(3), b"", b"", call_prefix=first_convert + MOVES[move], loop_jump="before_call")
    prefix = raw[CALLER][:bridge] + MOVES["R8"] + b"\xeb\x00"
    second = len(prefix)
    body = second_convert + second_square + bytes.fromhex("4983eb01")  # sub r11,1
    latch = second + len(body)
    exit_pc = latch + 2
    raw[CALLER] = prefix + body + b"\x75" + struct.pack("b", second - exit_pc) + padding(12) + b"\xc3"
    probe = ProfiledConversionProbe(image)
    probe.build_module(decoder, regs, cs, raw, call_at, 0, (6,), caller_heads=(call_at, bridge, second, exit_pc))
    entries = 90_000
    first_count, second_count = (entries + n for n in backedges)
    records = samples(call_at, 0, "sampled", external, entries, (external, 0))
    arcs = ((call_at - 2, call_at, first_count), (first_latch, 0, backedges[0]),
            (second - 2, second, entries), (latch, second, backedges[1]))
    rva = CALLER - MODULE_BASES[0]
    records.extend((0, 0, rva + src, rva + dest, n, 0) for src, dest, n in arcs)
    states, call_count = probe.apply_profile(raw, call_at, records, False, remove_nops=True)
    counts = states[CALLER]["block_counts"]
    assert counts == [first_count, first_count, entries, second_count, 0]
    assert call_count == 17 and states[CALLEE]["function_count"] == external + call_count
    finish_surviving_call(probe, 0)
    return probe, raw, dict(call_offset=call_at, second_header=second, counts=counts, callee_count=external + call_count)


def optimize(probe, reads, parents, xmm):
    vm = probe.machine
    owners = {b: fn for fn, owner in probe.functions.items() for b in probe.vector(owner + 0x3E0)}
    actions, slots = [], []
    expected = block_rows(probe, owners)
    before = layout = rows = state = decision = None
    scores = []

    def source_header(region):
        members, = probe.get(region + 0x20, "Q")
        first, = probe.get(members, "Q")
        assert owners[first] == CALLER
        return probe.get(first + 0x80, "I")[0]

    def trace(vm, site, _size, _data):
        nonlocal expected, before, layout, rows, state, decision, scores
        if site == TABLE:
            table = vm.reg_read(x86.UC_X86_REG_RSP) + 0x38
            base, = probe.get(table, "Q")
            assert not slots
            for slot in live_slots(probe, table, 0x88):
                region, = probe.get(slot + 8, "Q")
                slots.append(((slot - base) // 0x88, slot, source_header(region)))
        elif site == SLOT:
            index, slot, header = slots[len(actions)]
            assert vm.reg_read(x86.UC_X86_REG_RBX) == slot
            before = block_rows(probe, owners)
            assert before == expected
            layout = {b: tuple(range(*probe.get(b, "2Q"), 32)) for b in owners}
            rows = {pc: row for b in layout for pc, row in zip(layout[b], before[b], strict=True)}
            actions.append(dict(table_slot=index, header=header, count_before=vm.reg_read(x86.UC_X86_REG_R14D)))
            scores = []
            decision = None
        elif site == dep.OPTIMIZE:
            state = vm.reg_read(x86.UC_X86_REG_RCX)
            region, = probe.get(state, "Q")
            assert source_header(region) == actions[-1]["header"]
        elif site == 0x36CD74:
            model, _, _ = read_region(probe, state, layout, rows, reads)
            decision = choose_scalar_rewrite(model, superregisters=parents, legacy_xmm=xmm, xmm15=XMM15)
        elif site in (dep.pipeline.BASELINE, dep.pipeline.TRIAL):
            rbp = vm.reg_read(x86.UC_X86_REG_RBP)
            begin, n = probe.get(rbp - 0x40, "QI")
            scores.append((bool(vm.reg_read(x86.UC_X86_REG_AL)), probe.get(rbp + 0x70, "I")[0],
                           tuple(probe.get(begin + i * 16, "2Q") for i in range(n))))
        elif site == dep.RETURNED:
            assert decision is not None and scores == [decision.baseline, *(score for _, score in decision.trials)]
            def label(pos):
                b, pc = pos
                return NAMES[owners[b]], rows[pc].location - owners[b], rows[pc].opcode
            edit = decision.edit
            action = actions[-1]
            action["scores"] = [dict(complete=ok, steps=steps, path=[label(pos) for pos in path]) for ok, steps, path in scores]
            action["edit"] = label(edit.position) if edit else None
            assert vm.reg_read(x86.UC_X86_REG_AL) == int(bool(edit))
            expected = before.copy()
            if edit:
                b, pc = edit.position
                updated = list(before[b])
                updated[layout[b].index(pc)] = edit.replacement
                assert edit.restore is not None
                updated.insert(edit.restore_index, edit.restore)
                expected[b] = tuple(updated)
        elif site == COUNTED:
            action = actions[-1]
            action["count_after"] = vm.reg_read(x86.UC_X86_REG_R14D)
            assert action["count_after"] == action["count_before"] + bool(action["edit"])
        else:
            assert site == ADVANCE and block_rows(probe, owners) == expected

    @contextmanager
    def worker_services(probe):
        dep.prepare_worker(probe)
        with postdominator_services(probe):
            sites = (TABLE, SLOT, dep.OPTIMIZE, 0x36CD74, dep.pipeline.BASELINE, dep.pipeline.TRIAL,
                     dep.RETURNED, COUNTED, ADVANCE)
            hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=pc, end=pc) for pc in sites]
            try:
                yield
            finally:
                for hook in hooks:
                    vm.hook_del(hook)

    report = run_dispatch(probe, probe.image, BC, probe.functions, process_regions=worker_services)
    assert block_rows(probe, owners) == expected and len(actions) == len(slots)
    rewritten = vm.reg_read(x86.UC_X86_REG_R14D)
    assert rewritten == sum(bool(a["edit"]) for a in actions)
    return report, actions, rewritten


def link_image(probe, image, encoder, cs, raw, profile, changed):
    split = ProfiledSplitProbe(image)
    split.import_functions(probe, (CALLEE, CALLER))
    trials = {fn: split.run(fn) for fn in (CALLEE, CALLER)}
    assert all(t["retained"] for t in trials.values())
    offset = profile["call_offset"] - 2 + 4 * (0 in changed)
    measured = [object_call(t) for t in trials[CALLER]["measured"]]
    assert measured == [offset, offset]
    adopt_split(probe, split)
    writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    weight = profile["counts"][0]
    output, sizes, tags, order, clusters = link_split_module(probe, encoder, writer, (CallSample(1, 0, weight, offset),))
    arc, = probe.graph.arcs
    assert (arc.weight, arc.probability, arc.average_offset) == (weight, weight / profile["callee_count"], offset)
    merged = arc.probability >= 0.1
    assert merged == (len(clusters) == 1) and order == ((CALLER, CALLEE) if merged else (CALLEE, CALLER))
    owner = probe.functions[CALLEE]
    secondary = probe.resolve_call_entry(probe.labels[owner, 6][1])
    assert secondary[0] == CALLEE and probe.get(probe.vector(owner + 0x410)[secondary[1]] + 0x80, "I") == (6,)
    pe, code, digest, _ = emit_image(probe, StaticExceptionDirectoryProbe(image), output, raw, cs)
    src_entry = CALLER - CALLEE
    source = pe.get_data(CALLEE - pe.OPTIONAL_HEADER.ImageBase, src_entry + len(raw[CALLER]))
    assert source[:len(raw[CALLEE])] == raw[CALLEE] and source[src_entry:] == raw[CALLER]
    caller, callee, interior = (output.positions[key] for key in ((CALLER, 0), (CALLEE, 0), secondary))
    transfers = check_branches(pe, output, tags, code, cs)
    call, = (r for r in transfers if r["mnemonic"] == "call")
    assert (call["offset"], call["target"]) == (caller + offset, callee) and (callee > call["offset"]) == merged
    back = [r for r in transfers if r["owner"] == "caller" and r["mnemonic"] == "jne" and r["target"] < r["offset"]]
    assert len(back) == 2 and back[0]["target"] == caller
    moves = []
    for (fn, tag), (start, end) in output.metadata.items():
        instructions = list(cs.disasm(code[start:end], start))
        assert sum(i.size for i in instructions) == end - start
        for ins in instructions:
            if ins.mnemonic == "vmovss":
                assert fn == CALLER and tag == 0
                moves.append((ins.address, ins.op_str, ins.bytes.hex()))
    assert sorted((m[1] for m in moves)) == sorted(args for address, args in (
        (0, "xmm1, xmm2, xmm1"), (profile["second_header"], "xmm4, xmm3, xmm4")) if address in changed)
    first, = cs.disasm(code[interior:], interior, count=1)
    assert (first.mnemonic, first.op_str) == ("vmulss", "xmm2, xmm1, xmm1")
    return dict(object_call_offsets=measured, arc=arc._asdict(), function_order=[NAMES[fn] for fn in order],
                hot_sizes={NAMES[fn]: sizes[fn] for fn in order}, transfers=transfers, restores=moves,
                source_text=source.hex(), output_text=code.hex(), source_entry=src_entry, output_entry=caller,
                source_callee_entry=0, output_callee_entry=callee, source_secondary_entry=6, output_secondary_entry=interior,
                image_sha256=digest)


def compare(image, decoder, encoder, reads, parents, xmm, cs, condition, backedges, move, self_merge, external):
    regs = {n: i for i, n in enumerate(reads.reader.names)}
    probe, raw, profile = prepare(image, decoder, regs, cs, condition, backedges, move, self_merge, external)
    report, actions, rewritten = optimize(probe, reads, parents, xmm)
    second = profile["second_header"]
    assert report["forests"] == [(CALLEE, []), (CALLER, [
        dict(header=3, members=[3], counts=(backedges[1], 90_000, 0), children=[]),
        dict(header=0, members=[0, 1], counts=(backedges[0], 90_000, 0), children=[])])]
    admitted = [h for h, n in ((3, backedges[1]), (0, backedges[0])) if n >= 10_000]
    assert report["reached_graph"] == [(CALLER, h) for h in admitted]
    admitted_headers = [second if h == 3 else 0 for h in admitted]
    assert sorted(a["header"] for a in actions) == sorted(admitted_headers)
    changed = [a["header"] for a in actions if a["edit"]]
    assert set(changed) == {h for h, ok in ((0, move == "R8"), (second, not self_merge)) if h in admitted_headers and ok}
    linked = link_image(probe, image, encoder, cs, raw, profile, changed)
    return dict(condition=condition, backedges=backedges, first_move=move, second_self_merge=self_merge,
                external_callee_entries=external, profile=profile, discovery=[second, 0], admitted=admitted_headers,
                workers=actions, rewritten=rewritten, **linked)


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in ((0x36A9DE, "imul", "r12, r8, 0x88"), (0x36AAC8, "inc", "r14d"),
                                     (0x36AADA, "cmove", "r14d, edi"), (ADVANCE, "add", "rbx, 0x88")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands)
    decoder, encoder, reads = NativeX86Decoder(image), EmissionProbe(image), RegisterInputs(image)
    parents, xmm = dep.recovery.superregisters(image), register_class(image)[2]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    for condition in (4, 5):
        matrix = [(a, b, "R8", False, 999_983) for a in (9_999, 10_000) for b in (9_999, 10_000)]
        matrix.extend((10_000, 10_000, move, self_merge, 999_984)
                      for move in ("R8", "R9") for self_merge in (False, True))
        for a, b, move, self_merge, external in matrix:
            case = compare(image, decoder, encoder, reads, parents, xmm, cs, condition, (a, b), move, self_merge, external)
            cases.append(case)
            totals.update(images=1, discovered=2, admitted=len(case["workers"]), rewritten=case["rewritten"],
                          two_rewrites=case["rewritten"] == 2, one_rewrite=case["rewritten"] == 1,
                          zero_rewrites=case["rewritten"] == 0, forward_calls=case["function_order"][0] == "caller",
                          backward_calls=case["function_order"][0] == "callee", fixups=len(case["transfers"]))
            gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
