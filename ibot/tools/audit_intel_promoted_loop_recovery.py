"""Carry Intel's one-sample loop admission decision through scalar recovery and the final writers."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.false_dependencies import replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source
from ibot.reference.translation_metadata import apply_runtime_relocations
from . import audit_intel_converted_loop_dependencies as dependency, audit_intel_false_dep_loop_dispatch as dispatch
from . import audit_intel_profiled_region_conversion as conversion, audit_intel_x86_register_aliases as aliases
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_module_writer_relocations import write_linked_image
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_profiled_mispredict_regions import ProfiledRegionProbe
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe, weighted_edges
from .audit_intel_promoted_fallback_image import dispatcher_modes, finish_caller, linked_branches
from .audit_intel_promoted_inline_execution import InlineGuardExecution
from .audit_intel_promoted_loop_admission import replay
from .audit_intel_promotion_guard_execution import MODULE_RVA, STATIC_RVA, source_pe, with_leaf_targets
from .audit_intel_split_call_dependencies import block_rows
from .audit_intel_x86_shortening import BUILDER, MC_INFO, VTABLE, map_ranges


def install_registers(probe):
    image, vm = probe.image, probe.machine
    ProfiledRegionProbe.install_register_metadata(probe, image)
    map_ranges(vm, image, (*aliases.DATA.values(), *dependency.offsets.REGISTER_DATA, conversion.transfer.IMPLICIT_REGISTERS),
               UC_PROT_READ, reuse_pages=True)
    table = read_rva(image, VTABLE, 0x948)
    for offset in range(0, len(table), 8):
        address, = struct.unpack_from("<Q", table, offset)
        rva = address - image.OPTIONAL_HEADER.ImageBase
        section = image.get_section_by_rva(rva) if rva >= 0 else None
        if section and section.Characteristics & 0x20000000:
            probe.put(VTABLE + offset, "Q", rva)
    probe.put(probe.context + 0x3C8, "Q", MC_INFO)
    probe.put(probe.context + 0x3F0, "Q", probe.register_info)
    probe.put(BUILDER + 0x60, "Q", probe.register_info)
    probe.put(probe.register_info, "Q", aliases.REGISTER_DESCS)
    probe.put(probe.register_info + 0x18, "Q", conversion.REG_CLASS_TABLE)
    probe.put(probe.register_info + 0x28, "2Q", aliases.REG_UNIT_ROOTS, aliases.SUPER_REGISTERS)
    probe.put(probe.register_info + 0x40, "Q", aliases.REGISTER_TEXT)


def finish_dependency(probe, owner, admitted):
    vm = probe.machine
    blocks = probe.vector(owner + 0x3E0)
    before = block_rows(probe, blocks)
    edges = [(b, weighted_edges(probe, b)) for b in blocks]
    stages, scores, edits = [], [], []
    sites = (*dependency.STAGES, dependency.pipeline.BASELINE, dependency.pipeline.TRIAL, dependency.RETURNED)
    positions = {pc: (i, j) for i, b in enumerate(blocks) for j, pc in enumerate(range(*probe.get(b, "2Q"), 32))}

    def trace(vm, pc, _size, _data):
        if pc in dependency.STAGES:
            stages.append(dependency.STAGES[pc])
        elif pc == dependency.RETURNED:
            edits.append(bool(vm.reg_read(x86.UC_X86_REG_AL)))
        else:
            rbp = vm.reg_read(x86.UC_X86_REG_RBP)
            begin, length = probe.get(rbp - 0x40, "QI")
            path = []
            for j in range(length):
                b, inst = probe.get(begin + 16 * j, "2Q")
                i, ordinal = positions[inst]
                assert b == blocks[i]
                path.append((i, ordinal, before[b][ordinal].opcode))
            scores.append(dict(stage="baseline" if pc == dependency.pipeline.BASELINE else "trial",
                               complete=bool(vm.reg_read(x86.UC_X86_REG_AL)), path=path))

    if admitted:
        assert vm.reg_read(x86.UC_X86_REG_RIP) == dependency.GRAPH
        install_registers(probe)
        dependency.prepare_worker(probe)
        probe.max_allocation_size = 0x100000
        hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=pc, end=pc) for pc in sites]
        try:
            vm.ctl_flush_tb()
            vm.emu_start(dependency.GRAPH, dispatch.DONE, count=24_000_000)
        finally:
            for hook in hooks:
                vm.hook_del(hook)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == dispatch.DONE and edits == ([True] if admitted else [])
    assert edges == [(b, weighted_edges(probe, b)) for b in blocks]
    after = block_rows(probe, blocks)
    containing, = [b for b in blocks if any(r.opcode == "VCVTSI2SSrr" for r in before[b])]
    revised = dict(before)
    if admitted:
        conv, multiply, *rest = before[containing]
        assert conv.opcode == "VCVTSI2SSrr" and multiply.opcode == "VMULSSrr"
        merge = scalar_merge_source(conv.opcode)
        register = probe.register_ids["XMM15"]
        replacement = replace_scalar_merge_source(conv, merge, register)
        _, _, xmm = dependency.scalar.register_class(probe.image)
        recovery = restore_vector_lanes(conv.operands[1][1], conv.operands[0][1], merge.begin, merge.end, xmm)
        revised[containing] = (replacement, recovery, multiply, *rest)
        i = blocks.index(containing)
        assert scores == [dict(stage="baseline", complete=True, path=[(i, 1, multiply.opcode), (i, 0, conv.opcode)]),
                          dict(stage="trial", complete=True, path=[])]
    assert after == revised
    return dict(stages=stages, scores=scores, inserted_recovery=admitted)


class RecoveryImages(InlineGuardExecution):
    def __init__(self, image, modes):
        super().__init__(image)
        self.modes = modes

    def finish(self, p, owners, source_symbols, case):
        caller = owners[FUNCTION_ADDRESS]
        evidence = finish_dependency(p, caller, case["reached_dependency_graph"])
        split = ProfiledSplitProbe(p.image)
        split.import_functions(p, owners, extra_regions=())
        trials = {fn: split.run(fn) for fn in owners}
        stored, workers = finish_caller(p, split, source_symbols)
        blocks = tuple((p.get(b + 0x70, "Q")[0], tuple((self.opcodes[r.opcode], r.location, r.operands)
                       for r in p.read_block_code(b))) for b in stored)
        tags = tuple(p.get(b + 0xBC, "I")[0] for b in stored)
        requests = tuple(p.get(b + 0x90, "2I") for b in stored)
        output = self.write_blocks(p, blocks, source_symbols, fragment_ids=tags, alignments=requests,
                                   function_count=p.get(caller + 0x1A8, "Q")[0])
        route = self.modes[case["relative"]]
        program = bytes.fromhex(case["source_bytes"])
        text = with_leaf_targets(program)
        image_hash = None
        if route == "static_pe":
            body, entry_rva, static, image_hash = write_linked_image(self.pe_writer, self.disassembly, output,
                                                                    text, ((0, len(program)),), source_layout=source_pe(text))
            assert entry_rva == MODULE_RVA and static == STATIC_RVA
        encodings = []
        for base in BASES:
            if route == "runtime":
                ok, body = self.relocator.apply(output.fixups, output.original_fixups, base, base + STATIC_RVA, body=output.code)
                expected = bytearray(output.code)
                assert ok and apply_runtime_relocations(expected, output.fixups, output.original_fixups, base, base + STATIC_RVA)
                assert expected == body
            insns = tuple(self.disassembly.disasm(body, base + STATIC_RVA))
            assert sum(i.size for i in insns) == len(body)
            assert [i.bytes for i in insns if i.mnemonic == "call"] == [bytes.fromhex(case["call"])]
            vector = [(i.mnemonic, i.op_str) for i in insns if i.mnemonic.startswith("v")]
            assert [op for op, _ in vector] == (["vcvtsi2ss", "vmovss", "vmulss"] if evidence["inserted_recovery"]
                                                else ["vcvtsi2ss", "vmulss"])
            encodings.append(dict(base=base, bytes=body.hex()))
            branches = linked_branches(self.disassembly, body, output, FUNCTION_ADDRESS, tags)
        case.update(route=route, source_rva=MODULE_RVA, translated_rva=STATIC_RVA, source_section=text.hex(),
                    selected=sorted(source_symbols.values()), scalar=evidence, final_vector_instructions=vector,
                    fragments=tags, split_sizes=[(m["hot"], m["cold"]) for m in trials[FUNCTION_ADDRESS]["measured"]],
                    linked_branches=branches, workers=workers, encodings=encodings, pe_sha256=image_hash)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    writer = RecoveryImages(image, dispatcher_modes(dll, image))
    cases, totals = [], Counter()
    for form in ("ffd0", "ff5020"):
        for relative in (False, True):
            for raw, _, _ in PAIRS:
                pair = []
                for extra in (0, 1):
                    row = replay(image, form, 10_000, extra, relative, loop_code=bytes.fromhex(raw), after_admission=writer.finish)
                    pair.append(row)
                    gc.collect()
                accepted, rejected = pair
                for key in ("source_bytes", "source_section", "selected", "ordered_blocks", "fragments", "original_loop"):
                    assert accepted[key] == rejected[key]
                assert accepted["scalar"]["inserted_recovery"] and not rejected["scalar"]["inserted_recovery"]
                assert accepted["encodings"] != rejected["encodings"]
                cases.extend(pair)
                totals.update(pairs=1, scalar_recoveries=1, one_sample_rejections=1,
                              static_images=2 * int(relative), runtime_translations=2 * int(not relative))
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
