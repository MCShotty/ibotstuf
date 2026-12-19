"""Execute the hot and fallback paths after Intel's promotion, split, late passes and output drivers."""

import argparse
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from . import audit_intel_pass_sequence as sequence
from .audit_intel_block_alignment_selection import WORKER as ALIGN
from .audit_intel_decoded_call_promotion import call_operands
from .audit_intel_early_cfg import NORMALIZE, NativeEarlyCFG
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_inline_late_cfg import REPAIR
from .audit_intel_module_writer_relocations import write_linked_image
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe as observe_dispatch
from .audit_intel_profiled_region_image import WAIT_WORKER, finish_function_passes
from .audit_intel_profiled_scalar_split import copy_data, instructions, weighted_edges
from .audit_intel_promoted_fallback_split import visit_cases
from .audit_intel_promoted_inline_execution import InlineGuardExecution
from .audit_intel_promotion_guard_execution import MODULE_RVA, STATIC_RVA, TARGETS, execute, source_fixture
from .audit_intel_split_branch_sizing import EXPRESSIONS


def dispatcher_modes(dll, image):
    _, sites, defaults = sequence.observe(dll, image, observe_dispatch(dll))
    probe = sequence.SequenceProbe(image, sites, sequence.RANGES.values())
    options = {slot: row["value"] for slot, row in defaults.items()}
    modes = {}
    for static in (0, 1):
        timeline, errors, relative = probe.dispatch({**options, sequence.STATIC_BT: static}, (), 0, False)
        setting = timeline.index(("set_icp_relativizer", relative))
        assert not errors and timeline[setting + 1] == ("run", sequence.ICP)
        assert relative == static
        modes[bool(relative)] = "static_pe" if static else "runtime"
    return modes


def resume_after_split(probe, split):
    def snapshot(vm, owner):
        start, size = vm.get(owner + 0x410, "QI")
        return [(block, vm.get(block + 0x70, "Q"), vm.get(block + 0x98, "Q"), vm.get(block + 0xBC, "I2B"),
                 instructions(vm, block), weighted_edges(vm, block)) for block in vm.get(start, f"{size}Q")]

    states = {owner: snapshot(split, owner) for owner in split.owners.values()}
    if probe.heap_base != type(probe).heap_base:
        copy_data(probe, split, type(probe).heap_base, type(probe).heap_size)
    for base, size in ((probe.heap_base, probe.heap_cursor - probe.heap_base),
                       (split.heap_base, split.heap_size), (EXPRESSIONS, 0x2000)):
        copy_data(probe, split, base, size)
    for owner in split.owners.values():
        probe.put(owner + 0xA0, "Q", probe.context)
    probe.allocations = dict(split.allocations)
    probe.heap_base, probe.heap_size, probe.heap_cursor = split.heap_base, split.heap_size, split.heap_cursor
    assert {owner: snapshot(probe, owner) for owner in split.owners.values()} == states


def finish_caller(probe, split, source_symbols):
    resume_after_split(probe, split)
    caller = split.owners[FUNCTION_ADDRESS]
    workers = []
    symbols = tuple(source_symbols)
    labels = {owner: fn for fn, owner in split.owners.items()}

    def visit(vm, site, _size, _data):
        register = x86.UC_X86_REG_RCX if site == REPAIR else x86.UC_X86_REG_RDX
        workers.append((labels[vm.reg_read(register)], site))

    hooks = [probe.machine.hook_add(UC_HOOK_CODE, visit, begin=site, end=site)
             for site in (REPAIR, NORMALIZE, WAIT_WORKER, ALIGN)]
    initial = probe.vector(caller + 0x410)
    before = {b: weighted_edges(probe, b) for b in initial}
    # The promotion pass used a tuple of function owners. The late module callbacks use the same address-keyed registry.
    probe.functions = split.owners
    try:
        for owner in probe.functions.values():
            empty_tables = probe.reserve(0x40)
            put_address_tree(probe, empty_tables, ())
            probe.put(owner + 0x3A8, "2Q", empty_tables, 0)
            probe.call(REPAIR, ((x86.UC_X86_REG_RCX, owner),), count=240_000)
        for owner in probe.functions.values():
            assert NativeEarlyCFG.normalize_native(probe, owner, False) == (0, 0, 0)
        finish_function_passes(probe)
    finally:
        for hook in hooks:
            probe.machine.hook_del(hook)
    assert workers == [(fn, site) for site in (REPAIR, NORMALIZE, WAIT_WORKER, ALIGN) for fn in split.owners]
    stored = probe.vector(caller + 0x410)
    assert stored == initial and {b: weighted_edges(probe, b) for b in stored} == before
    graph = probe.describe_graph(stored, symbols)
    assert sum(row.opcode in ("CALL64r", "CALL64m") for _, rows, _, _ in graph for row in rows) == 1
    return stored, workers


def linked_branches(cs, code, translated, function, tags):
    by_offset = {offset: index for (owner, index), offset in translated.positions.items() if owner == function}
    assert len(by_offset) == len(tags)
    result = []
    for kind, _, _, dst, start, field, width in translated.fixups:
        row, = cs.disasm(code[start:field + width], start)
        assert row.mnemonic.startswith("j") and row.operands[0].imm == dst and dst in by_offset
        assert row.encoding.imm_size == width and (kind, width) in ((3, 1), (1, 4))
        index = by_offset[max(off for off in by_offset if off <= start)]
        result.append(dict(offset=start, opcode=row.mnemonic, target=dst, width=width,
                           fragments=[tags[index], tags[by_offset[dst]]]))
    return result


class FallbackImages(InlineGuardExecution):
    def __init__(self, image, modes):
        super().__init__(image)
        self.modes = modes
        self.cases = []

    def verify(self, decoded, probe, split, source_symbols, case):
        stored, workers = finish_caller(probe, split, source_symbols)
        caller = split.owners[FUNCTION_ADDRESS]
        blocks = tuple((probe.get(b + 0x70, "Q")[0], tuple((self.opcodes[r.opcode], r.location, r.operands)
                       for r in probe.read_block_code(b))) for b in stored)
        tags = tuple(probe.get(b + 0xBC, "I")[0] for b in stored)
        requests = tuple(probe.get(b + 0x90, "2I") for b in stored)
        assert tags == case["caller_split"]["final_fragments"] and not any(budget for _, budget in requests)
        translated = self.write_blocks(probe, blocks, source_symbols, fragment_ids=tags, alignments=requests,
                                       function_count=probe.get(caller + 0x1A8, "Q")[0])
        assert translated.positions[FUNCTION_ADDRESS, 0] == 0
        relative = case["relative"]
        targets = set(source_symbols.values())
        assert sorted((r[0], r[3]) for r in translated.original_fixups) == sorted((int(relative), t) for t in targets)
        self.encoder.set_instruction(*call_operands(decoded, self.registers))
        raw, fixup = self.encoder.encode()
        assert fixup is None and raw.hex() == case["source_bytes"]
        source, caller_size, fixture = source_fixture(raw, decoded)
        route = self.modes[relative]
        image_hash = None
        if route == "static_pe":
            output, entry, rva, image_hash = write_linked_image(
                self.pe_writer, self.disassembly, translated, source, ((0, caller_size),), source_layout=fixture)
            assert entry == MODULE_RVA and rva == STATIC_RVA
        executions, encodings = [], []
        for base in BASES:
            if route == "runtime":
                ok, output = self.relocator.apply(translated.fixups, translated.original_fixups, base,
                                                  base + STATIC_RVA, body=translated.code)
                expected = bytearray(translated.code)
                assert apply_runtime_relocations(expected, translated.fixups, translated.original_fixups, base, base + STATIC_RVA)
                assert ok and expected == output
            branches = linked_branches(self.disassembly, output, translated, FUNCTION_ADDRESS, tags)
            calls, sites = self.paths(output, raw, base, targets, relative)
            cross = [b for b in branches if b["fragments"][0] != b["fragments"][1]]
            assert bool(cross) == bool(case["fallback_fragment"])
            if cross:
                assert [b["fragments"] for b in cross] == [[0, 1], [1, 0]]
            encodings.append(dict(base=base, bytes=output.hex(), indirect_call=next(iter(calls)), inline_sites=sites))
            for mark, target in enumerate(TARGETS.values(), 1):
                before, original = execute(base, source, b"", decoded, target, {decoded.address - BASES[0]: "indirect"})
                after, actual = execute(base, source, output, decoded, target, calls, inline_sites=sites)
                assert original == "indirect" and actual == ("inline" if target in targets else "fallback")
                assert before == after and after[2:4] == (mark, 0)
                executions.append(dict(base=base, target=target, path=actual))
        self.cases.append(dict(route=route, source_call=raw.hex(), source_rva=MODULE_RVA, translated_rva=STATIC_RVA,
                               selected=sorted(targets), source_section=source.hex(), workers=workers,
                               fallback_count=case["fallback_count"], fragments=tags, split_kept=bool(case["fallback_fragment"]),
                               split_sizes=[(trial["hot"], trial["cold"]) for trial in case["caller_split"]["measured"]],
                               guard_fixups=translated.original_fixups, branches=branches, image_sha256=image_hash,
                               encodings=encodings, executions=executions))
        self.totals.update(cases=1, static_images=route == "static_pe", runtime_translations=route == "runtime",
                           cross_fragment_branches=len(cross), checked_branches_at_both_bases=2 * len(branches),
                           inline_paths=sum(row["path"] == "inline" for row in executions),
                           fallback_paths=sum(row["path"] == "fallback" for row in executions))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    modes = dispatcher_modes(dll, image)
    check = FallbackImages(image, modes)
    visit_cases(image, check.verify, controls=False)
    assert {row["route"] for row in check.cases if row["split_kept"]} == set(modes.values())
    return dict(sha256=REFERENCE_SHA256, fixtures=[
        "one translated caller, with private original leaf targets retained at their decoded image addresses",
        "actual dispatcher controls guard addressing, using the corresponding PE or runtime relocation driver",
        "source and translated entry points invoked directly at two emulated bases; the PE source entry is preserved",
    ], totals=dict(check.totals), cases=check.cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
