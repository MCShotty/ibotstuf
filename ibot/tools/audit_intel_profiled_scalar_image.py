"""Link the retained and rolled-back native split layouts into a PE and resolve their branches."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from . import audit_intel_profiled_region_image as image_writer
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_direct_call_layout import block_padding_limits, encode_module
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inlined_call_emission import repair_blocks
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import REFERENCE_ARENA, ProfiledSplitProbe, copy_data, instructions, weighted_edges
from .audit_intel_split_branch_sizing import EXPRESSIONS
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


def adopt_split(probe, split):
    def state(vm, owner):
        start, count = vm.get(owner + 0x410, "QI")
        return [(b, vm.get(b + 0x70, "Q"), vm.get(b + 0x98, "Q"), vm.get(b + 0xBC, "I"),
                 instructions(vm, b), weighted_edges(vm, b)) for b in vm.get(start, f"{count}Q")]

    expected = {fn: state(split if fn in split.owners else probe, owner) for fn, owner in probe.functions.items()}
    for base, size in ((type(probe).heap_base, type(probe).heap_size), (probe.heap_base, probe.heap_cursor - probe.heap_base),
                       (split.heap_base, split.heap_cursor - split.heap_base), (REFERENCE_ARENA, 0x2000), (EXPRESSIONS, 0x2000)):
        copy_data(probe, split, base, size)
    for fn, owner in split.owners.items():
        assert owner == probe.functions[fn] and probe.get(owner + 0xA0, "Q") == (BC,)
        copy_data(probe, split, owner, 0x490)
        probe.put(owner + 0xA0, "Q", BC)
    probe.allocations = dict(split.allocations)
    assert {fn: state(probe, owner) for fn, owner in probe.functions.items()} == expected


def fragment_ids(probe):
    return {fn: tuple(probe.get(b + 0xBC, "I")[0] for b in probe.vector(owner + 0x410))
            for fn, owner in probe.functions.items()}


def link(probe, image, encoder, *, writer=None, wait_enabled=True):
    if writer is None:
        writer = ModuleRelocationWriter(image, probe.opcodes["CALL64pcrel32"])
    output, sizes, tags, order, _ = link_split_module(probe, encoder, writer, (), wait_enabled=wait_enabled)
    assert order == (CALLEE, CALLER) and not probe.graph.arcs
    return output, sizes, tags


def link_split_module(probe, encoder, writer, calls, *, wait_enabled=True):
    writer.put(FRAGMENT_MODE, "I", 1)
    bodies, _, _ = encode_module(probe, encoder)
    tags = fragment_ids(probe)
    # HFSort's default graph builder measures only hot blocks at this point in the original pipeline.
    sizes = {fn: sum(len(data) for (owner, i), (_, rows) in bodies.items() if owner == fn and tags[fn][i] == 0
                     for _, data in rows) for fn in probe.functions}
    order, clusters = probe.order_functions(sizes, calls, writer)
    for fn, owner in probe.functions.items():
        blocks = probe.vector(owner + 0x410)
        before = sum(row.opcode.startswith("JMP_") for b in blocks for row in probe.read_block_code(b))
        repair_blocks(probe, owner)
        if fn == CALLER and not calls:
            after = sum(row.opcode.startswith("JMP_") for b in blocks for row in probe.read_block_code(b))
            assert before - after == int(all(tag == 0 for tag in tags[CALLER]))
        assert probe.normalize_native(owner, False) == (0, 0, 0)
    image_writer.finish_function_passes(probe, wait_enabled=wait_enabled)
    assert fragment_ids(probe) == tags
    bodies, transfers, _ = encode_module(probe, encoder)
    layout, warnings = writer.flatten(tags)
    assert not warnings
    output = writer.write_with_fixups(layout, tags, bodies, transfers, optional_alignments=block_padding_limits(probe))
    assert len(output.fixups) == len(transfers) and not output.original_fixups
    return output, sizes, tags, order, clusters


def check_branches(pe, output, tags, code, cs):
    static, = (s for s in pe.sections if s.Name.rstrip(b"\0") == b".static")
    by_offset = {offset: key for key, offset in output.positions.items()}
    assert len(by_offset) == len(output.positions)
    branches = []
    for kind, _, _, target, start, field, width in output.fixups:
        assert (kind, width) in ((3, 1), (1, 4)) and target in by_offset
        row, = cs.disasm(code[start:field + width], static.VirtualAddress + start)
        assert row.mnemonic in ("je", "jne", "jmp", "call") and row.operands[0].imm == static.VirtualAddress + target
        assert row.size == field + width - start and row.encoding.imm_size == width
        assert int.from_bytes(code[field:field + width], "little", signed=True) == target - field - width
        source_fn, source_index = by_offset[max(o for o in by_offset if o <= start)]
        dest_fn, dest_index = by_offset[target]
        if row.mnemonic == "call":
            assert (source_fn, dest_fn, kind, width) == (CALLER, CALLEE, 1, 4)
        else:
            assert dest_fn == source_fn
        branches.append(dict(owner="caller" if source_fn == CALLER else "callee", offset=start, target=target,
                             mnemonic=row.mnemonic, displacement_width=width,
                             fragments=(tags[source_fn][source_index], tags[dest_fn][dest_index])))
    return branches


def compare(image, decoder, encoder, regs, cs, condition, padding, control, misses):
    source, info = counted_module(image, decoder, regs, cs, condition, 10_000, bytes.fromhex(PAIRS[0][0]), control,
                                  sampled_misses=misses, exit_nops=padding)
    dependencies = dependency_pass(source)
    split = ProfiledSplitProbe(image)
    split.import_functions(source)
    trial = split.run()
    adopt_split(source, split)
    output, sizes, tags = link(source, image, encoder)
    raw = {CALLEE: bytes.fromhex(info["callee_bytes"]), CALLER: bytes.fromhex(info["caller_bytes"])}
    pe, emitted, digest, _ = image_writer.emit_image(source, StaticExceptionDirectoryProbe(image), output, raw, cs)
    source_start = CALLEE - pe.OPTIONAL_HEADER.ImageBase
    original = pe.get_data(source_start, CALLER - CALLEE + len(raw[CALLER]))
    assert original[:len(raw[CALLEE])] == raw[CALLEE] and original[CALLER - CALLEE:] == raw[CALLER]
    branches = check_branches(pe, output, tags, emitted, cs)
    assert all(b["displacement_width"] == 1 for b in branches)
    entry = output.positions[CALLER, 0]
    opcodes = [i.mnemonic for i in cs.disasm(emitted[entry:], entry)]
    assert opcodes.count("vmovss") == int(dependencies["changed"])
    assert sum(m.startswith("cmov") for m in opcodes) == int(info["conversion_installed"])
    assert sum(b["owner"] == "caller" and b["mnemonic"] == "jne" and b["target"] == entry for b in branches) == 1
    crossing = [b for b in branches if b["fragments"][0] != b["fragments"][1]]
    assert len(crossing) == (len(trial["measured"][1]["branch_relocations"]) if trial["retained"] else 0)
    return dict(condition=condition, exit_nops=padding, control=control, sampled_callee_mispredictions=misses,
                scalar_rewritten=dependencies["changed"], converted=info["conversion_installed"], retained=trial["retained"],
                call_graph_hot_size=sizes[CALLER], caller_fragments=tags[CALLER], source_text=original.hex(),
                source_entry=CALLER - CALLEE, output_text=emitted.hex(), output_entry=entry, image_sha256=digest,
                proposed_fragment_fixups=len(trial["measured"][1]["branch_relocations"]), linked_branches=branches)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    regs = {n: i for i, n in enumerate(decode_aliases(image)[0])}
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = []
    for condition, padding, (control, misses) in product((4, 5), (0, 8), (("default", 0), ("default", 22_224), ("dry_run", 22_224))):
        cases.append(compare(image, decoder, encoder, regs, cs, condition, padding, control, misses))
        gc.collect()
    totals = Counter(images=len(cases))
    for c in cases:
        totals.update(retained=c["retained"], rolled_back=not c["retained"], scalar_rewritten=c["scalar_rewritten"],
                      linked_branches=len(c["linked_branches"]),
                      cross_fragment_branches=sum(b["fragments"][0] != b["fragments"][1] for b in c["linked_branches"]))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                fixtures=["original post-split caller and a single-fragment callee used to anchor module placement",
                          "original branch repair, hot-size call graph, writer fragment ordering, relaxation and PE fixups",
                          "constructed PE with source text, appended translated section and supplied object/allocator services",
                          "code entries in the receipt are offsets into the two byte strings for independent execution"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
