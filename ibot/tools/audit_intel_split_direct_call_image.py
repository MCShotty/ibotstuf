"""Follow a surviving weighted call through native hot/cold measurement, HFSort and PE resolution."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.function_order import CallSample
from . import audit_intel_profiled_region_image as image_writer
from .audit_intel_competing_scalar_fragments import NAMES, padding
from .audit_intel_converted_loop_dependencies import counted_source, dependency_pass
from .audit_intel_direct_call_profiles import CALLEE, CALLER, samples
from .audit_intel_inlined_call_emission import place_blocks
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_mispredict_regions import FINISHED
from .audit_intel_profiled_region_conversion import DEFAULT_OPTIONS, ProfiledConversionProbe
from .audit_intel_profiled_scalar_image import adopt_split, check_branches, link_split_module
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_secondary_entry_profiles import MODULE_BASES
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def object_call(trial):
    matches = []
    for relocation in trial["branch_relocations"]:
        data = bytes.fromhex(relocation["encoding"])
        field = relocation["field"]
        if data[field - 1:field + 4] == bytes.fromhex("e8fcffffff"):
            assert relocation["kind"] == 136 and relocation["section"] == 0
            matches.append(relocation["instruction_offset"] + field - 1)
    offset, = matches
    return offset


def finish_surviving_call(probe, entry):
    probe.inline(False)
    assert probe.clone_count == 0 and probe.entry_ordinals == [int(entry != 0)] and CALLEE not in probe.candidates
    assert probe.stats == (0, 0, 0, 0, 0)
    for fn, owner in probe.functions.items():
        region = probe.regions(owner, 10, 2)
        assert region["regions"] == 0
        if fn == CALLEE:
            probe.setup_conversion(dry_run=False, stack_limit=DEFAULT_OPTIONS.max_stack_instructions)
        else:
            callback = probe.machine.reg_read(x86.UC_X86_REG_R14)
            probe.put(callback + 0x18, "Q", probe.pipeline)
        cleanup = image_writer.finish_driver(probe, dict(selected_for_rewrite=False, installed=False), start=FINISHED)
        assert not cleanup["retired"] and cleanup["region_and_function_counters"] == (0, 0)
    for owner in probe.functions.values():
        place_blocks(probe, owner)


def prepare_call(image, decoder, regs, cs, condition, prefix, variant, external, *, entry=0, backedges=9_999,
                 callee_scalar=None, loop_jump=None):
    join = (bytes.fromhex(PAIRS[0][0]) if callee_scalar is None else callee_scalar) + padding(3)
    raw, call_at, branch_pc, exit_pc = counted_source(condition, join, b"", padding(12), call_prefix=prefix,
                                                     call_entry=entry, loop_jump=loop_jump)
    jump_pc = {"before_call": call_at - 2, "after_call": call_at + 5, None: None}[loop_jump]
    heads = (exit_pc,) if jump_pc is None else (jump_pc + 2, exit_pc)
    probe = ProfiledConversionProbe(image)
    # The independently registered entry at +6 keeps the callee out of the inliner.
    probe.build_module(decoder, regs, cs, raw, call_at, entry, (6,), caller_heads=heads)
    before = probe.call_instruction
    block, = (b for b in probe.vector(probe.functions[CALLER] + 0x3E0) if before in range(*probe.get(b, "2Q"), 32))
    block_offset, = probe.get(block + 0x80, "I")
    records = samples(call_at, entry, variant, external, 90_000, (external, 0))
    rva = CALLER - MODULE_BASES[0]
    records.append((0, 0, rva + branch_pc, rva, backedges, 0))
    head_count = 90_000 + backedges
    if jump_pc is not None:
        assert raw[CALLER][jump_pc:jump_pc + 2] == b"\xeb\x00"
        records.append((0, 0, rva + jump_pc, rva + jump_pc + 2, head_count, 0))
    states, count = probe.apply_profile(raw, call_at, records, False, remove_nops=True)
    erased = states[CALLER]["early_nop_removal"]["erased_offsets"]
    assert erased == [i.address for i in cs.disasm(raw[CALLER], 0) if i.mnemonic == "nop"]
    removed_slots = sum(block_offset <= offset < call_at for offset in erased)
    assert before - probe.call_instruction == 32 * removed_slots and probe.read_count() == count
    callee_count = states[CALLEE]["function_count"]
    assert states[CALLER]["block_counts"] == [head_count] * len(heads) + [0]
    assert callee_count == external + ((count or 0) if entry == 0 else 0)
    finish_surviving_call(probe, entry)
    return probe, raw, dict(source_call_offset=call_at, erased_caller_offsets=erased, removed_slots_before_call=removed_slots,
                            call_annotation=count, inlined=False, registered_secondary_offset=6,
                            callee_count=callee_count, caller_head_count=head_count)


def compare(image, decoder, encoder, regs, cs, condition, prefix, variant, external):
    probe, raw, profile = prepare_call(image, decoder, regs, cs, condition, prefix, variant, external)
    call_at = profile["source_call_offset"]
    removed_offsets = set(profile["erased_caller_offsets"])
    removed_bytes = sum(i.size for i in cs.disasm(raw[CALLER][:call_at], 0) if i.address in removed_offsets)
    compact_offset = call_at - removed_bytes
    head_count, callee_count = profile["caller_head_count"], profile["callee_count"]
    dependencies = dependency_pass(probe)
    assert dependencies["loop_counts"] == (9_999, 90_000, 0) and not dependencies["passed_backedge_gate"]
    split = ProfiledSplitProbe(image)
    split.import_functions(probe, (CALLEE, CALLER))
    trials = {fn: split.run(fn) for fn in (CALLEE, CALLER)}
    assert all(t["retained"] for t in trials.values())
    object_offsets = [object_call(t) for t in trials[CALLER]["measured"]]
    assert object_offsets == [compact_offset, compact_offset]
    adopt_split(probe, split)
    writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    calls = (CallSample(1, 0, head_count, compact_offset),)
    output, sizes, tags, order, clusters = link_split_module(probe, encoder, writer, calls)
    arc, = probe.graph.arcs
    assert (arc.weight, arc.probability, arc.average_offset) == (head_count, head_count / callee_count, compact_offset)
    merged = len(clusters) == 1
    assert merged == (arc.probability >= 0.1) and order == ((CALLER, CALLEE) if merged else (CALLEE, CALLER))
    extents = [(NAMES[fn], tag, start, end) for (fn, tag), (start, end) in
               sorted(output.metadata.items(), key=lambda item: item[1][0])]
    assert [row[:2] for row in extents] == [(NAMES[fn], tag) for tag in (0, 1) for fn in order]
    pe, code, digest, _ = image_writer.emit_image(probe, StaticExceptionDirectoryProbe(image), output, raw, cs)
    src_entry = CALLER - CALLEE
    original = pe.get_data(CALLEE - pe.OPTIONAL_HEADER.ImageBase, src_entry + len(raw[CALLER]))
    assert original[:len(raw[CALLEE])] == raw[CALLEE] and original[src_entry:] == raw[CALLER]
    transfers = check_branches(pe, output, tags, code, cs)
    call, = [t for t in transfers if t["mnemonic"] == "call"]
    entry, target = output.positions[CALLER, 0], output.positions[CALLEE, 0]
    assert (call["offset"], call["target"], call["fragments"]) == (entry + compact_offset, target, (0, 0))
    site = call["offset"]
    displacement = int.from_bytes(code[site + 1:site + 5], "little", signed=True)
    assert code[site] == 0xE8 and displacement == target - site - 5 and (displacement > 0) == merged
    return dict(condition=condition, call_prefix=prefix.hex(), other_callee_entries=external, profile=variant,
                **profile,
                graph_arc=arc._asdict(), graph_hot_sizes={NAMES[fn]: sizes[fn] for fn in order},
                clusters=clusters, function_order=[NAMES[fn] for fn in order], retained=True, extents=extents,
                split_measurements={NAMES[fn]: [dict(hot=t["hot"], cold=t["cold"], relocations=t["branch_relocations"])
                                                 for t in trials[fn]["measured"]] for fn in trials},
                object_call_offsets=object_offsets, linked_transfers=transfers, call_encoding=code[site:site + 5].hex(),
                call_displacement=displacement, source_text=original.hex(), output_text=code.hex(), source_entry=src_entry,
                output_entry=entry, source_callee_entry=0, output_callee_entry=target, image_sha256=digest)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    profiles = (("missing", 999_990), ("missing", 999_991), ("zero", 999_990),
                ("sampled", 999_973), ("sampled", 999_974), ("sampled", 999_990))
    cases, totals, code_by_layout = [], Counter(), {}
    for cc, prefix, (variant, entries) in product((4, 5), (b"", b"\x90" * 3, padding(3)), profiles):
        case = compare(image, decoder, encoder, regs, cs, cc, prefix, variant, entries)
        cases.append(case)
        forward = case["call_displacement"] > 0
        assert code_by_layout.setdefault((cc, prefix, forward), case["output_text"]) == case["output_text"]
        totals.update(images=1, retained_functions=2, forward_calls=forward, backward_calls=not forward,
                      merged_clusters=forward, separate_clusters=not forward, equality=case["graph_arc"]["probability"] == 0.1,
                      calls_moved_by_cleanup=bool(case["removed_slots_before_call"]), split_call_relocations=2,
                      final_transfers=len(case["linked_transfers"]))
        gc.collect()
    for cc, forward in product((4, 5), (False, True)):
        assert code_by_layout[cc, b"", forward] == code_by_layout[cc, b"\x90" * 3, forward]
        assert code_by_layout[cc, padding(3), forward] != code_by_layout[cc, b"", forward]
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                fixtures=["independent secondary entry at callee+6 and direct calls to the primary entry",
                          "original early cleanup, inliner, empty-region driver on both functions, 9999 profiled backedges",
                          "native split measurements with external call fixups, HFSort, final local PE call and branch fixups",
                          "synthetic BTF0 counts and constructed source PE with executable caller and callee bytes"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
