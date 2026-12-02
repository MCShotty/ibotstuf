"""Trace a raw loop profile through the Aligner, initial placement, branch relaxation and final PE."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.alignment import AlignmentBlock, select_block_alignments
from .audit_intel_block_alignment_selection import WORKER as ALIGN_WORKER
from .audit_intel_competing_scalar_fragments import DistanceWriter, NAMES, finish_module
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_inline_late_cfg import encode_rows
from .audit_intel_module_writer_extents import INITIAL_PLACEMENT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_wait_image import MOVE, TPAUSE, emitted_waits
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


class ProfiledAlignmentWriter(DistanceWriter):
    def __init__(self, image, call_opcode):
        super().__init__(image, call_opcode)
        self.machine.hook_add(UC_HOOK_CODE, self.check_prior_offset, begin=0x1556AB, end=0x1556AB)

    def check_prior_offset(self, vm, _site, _size, _data):
        key = self.block_keys[vm.reg_read(x86.UC_X86_REG_RDI)]
        record = vm.reg_read(x86.UC_X86_REG_R12)
        running = vm.reg_read(x86.UC_X86_REG_RSI)
        prior = vm.reg_read(x86.UC_X86_REG_RCX)
        gap, size, saved = self.get(record + 8, "I4x2Q")
        assert gap > size and prior == saved and self.placement[key]["request"][1]
        self.placement[key]["oversize_checks"].append(dict(iteration=self.iterations, running=running,
                                                         prior=prior, gap=gap, size=size, retained=running < prior))

    def prepare_output(self, layout, bodies, rebase, capacity, *, optional_alignments=()):
        blocks, descriptors, labels = super().prepare_output(
            layout, bodies, rebase, capacity, optional_alignments=optional_alignments)
        self.placement = {}
        self.block_keys = dict(zip(blocks, layout, strict=True))
        previous_end = 0
        for key, block, label in zip(layout, blocks, labels, strict=True):
            request = self.get(block + 0x90, "2I")
            gap, size, position = self.get(descriptors[block] + 8, "I4x2Q")
            expected_gap = -previous_end % request[0] if request[0] else 0
            assert gap == expected_gap and position == previous_end + gap
            assert size == sum(len(code) for _, code in bodies[key][1])
            assert self.get(label + 8, "I12xQ") == (0x1000, LAYOUT_BASE + position)
            self.placement[key] = dict(request=request, initial_offset=position, initial_gap=gap, initial_size=size,
                                       oversize_checks=[])
            previous_end = position + size
        return blocks, descriptors, labels

    def verify_output(self, layout, fragments, bodies, rebase, records, *, positions=None):
        result = super().verify_output(layout, fragments, bodies, rebase, records, positions=positions)
        code, _, _ = result
        blocks, descriptors, _ = records
        previous_end = 0
        for key, block in zip(layout, blocks, strict=True):
            gap, size, position = self.get(descriptors[block] + 8, "I4x2Q")
            boundary, budget = self.get(block + 0x90, "2I")
            row = self.placement[key]
            assert position == previous_end + gap and budget == row["request"][1]
            if budget and gap > size:
                assert any(check["retained"] and check["prior"] == position for check in row["oversize_checks"])
            row.update(offset=position, size=size, gap=gap, effective_boundary=boundary,
                       padding=code[previous_end:position].hex(), fragment=fragments[key[0]][key[1]])
            previous_end = position + size
        assert len(code) == previous_end
        return result


def read_alignment_inputs(probe, encoder, owner):
    count, quality = probe.get(owner + 0x1A8, "Qf")
    has_cfg, = probe.get(owner + 0xF8, "B")
    rows, model = [], []
    previous = None
    for block in probe.vector(owner + 0x410):
        incoming = None
        if previous is not None:
            successors = probe.vector(previous + 0x28)
            if block in successors:
                profiles, = probe.get(previous + 0x38, "Q")
                incoming, = probe.get(profiles + 16 * successors.index(block), "Q")
        instructions = probe.read_block_code(block)
        sizes = tuple(len(code) for _, _, code, _ in encode_rows(instructions, encoder, probe.opcodes))
        freq, = probe.get(block + 0x98, "Q")
        rows.append(dict(count=freq, encoded_size=sum(sizes), preceding_edge=incoming,
                         prior=probe.get(block + 0x90, "2I")))
        model.append(AlignmentBlock(freq, sizes, incoming))
        previous = block
    choices = select_block_alignments(model, count, quality, has_cfg)
    return dict(function_count=count, quality=quality, has_cfg=bool(has_cfg), blocks=rows), choices


def replay(image, decoder, encoder, registers, cs, backedges, head_wait, wait_enabled):
    probe, info = counted_module(image, decoder, registers, cs, 4, backedges, bytes.fromhex(PAIRS[0][0]) + TPAUSE,
                                 "default", sampled_misses=0, exit_code=TPAUSE + MOVE * 28, remove_nops=True,
                                 caller_entries=5_000, call_prefix=TPAUSE if head_wait else b"")
    dependency = dependency_pass(probe)
    assert dependency["changed"] and probe.clone_count == 1
    observed = {}

    def record(vm, _site, _size, _data):
        owner = vm.reg_read(x86.UC_X86_REG_RDX)
        observed[owner] = (*read_alignment_inputs(probe, encoder, owner), vm.reg_read(x86.UC_X86_REG_RCX))

    hook = probe.machine.hook_add(UC_HOOK_CODE, record, begin=ALIGN_WORKER, end=ALIGN_WORKER)
    writer = ProfiledAlignmentWriter(image, probe.opcodes["CALL64pcrel32"])
    result = finish_module(image, probe, info, encoder, cs, wait_enabled=wait_enabled, writer=writer)
    probe.machine.hook_del(hook)
    waits = emitted_waits(probe, result, cs)
    assert len(waits) == 3 + head_wait and all(row["opcode"] == ("pause" if wait_enabled else "tpause") for row in waits)
    image_code = bytes.fromhex(result["output_text"])
    functions = {}
    for address, owner in probe.functions.items():
        inputs, choices, stats = observed[owner]
        assert probe.get(stats + 0x40, "Q") == (int(any(choices)),)
        functions[NAMES[address]] = inputs
        for index, (block, row, choice) in enumerate(zip(probe.vector(owner + 0x410), inputs["blocks"], choices, strict=True)):
            placement = writer.placement[address, index]
            expected = choice or row["prior"]
            assert probe.get(block + 0x90, "2I") == placement["request"] == expected
            assert image_code[placement["offset"] - placement["gap"]:placement["offset"]].hex() == placement["padding"]
            row.update(selected=choice is not None, **placement)
    selected = [(fn, i) for fn, profile in functions.items() for i, block in enumerate(profile["blocks"]) if block["selected"]]
    assert selected == ([("caller", 0)] if backedges > 45_000 else [])
    head = functions["caller"]["blocks"][0]
    assert head["count"] == 5_000 + backedges and head["offset"] == result["output_entry"]
    return dict(backedge_samples=backedges, head_contains_wait=head_wait, wait_pass=wait_enabled, functions=functions,
                emitted_waits=waits, branches=result["linked_branches"], source_text=result["source_text"],
                code=result["output_text"], pe_sha256=result["image_sha256"])


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    instructions, ranges = observe_instruction_ranges(dll, image, {
        "initial_block_placement": INITIAL_PLACEMENT, "retain_prior_block_offset": (0x155686, 0x1556B1),
    })
    for site, mnemonic, operands in (
        (0x15546A, "mov", "r8d, dword ptr [r15 + 4]"), (0x1554AB, "mov", "dword ptr [r15 + 8], ecx"),
        (0x1554B4, "mov", "qword ptr [r15 + 0x18], rbx"), (0x1554DD, "mov", "qword ptr [rax + 0x18], rdx"),
        (0x155688, "cmp", "rax, qword ptr [r12 + 0x10]"), (0x15568F, "cmp", "dword ptr [rdi + 0x94], 0"),
        (0x1556AB, "jb", "0x155753"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands)
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    for head_wait, backedges in ((False, 44_999), (False, 45_000), (False, 45_001), (True, 45_000),
                                 (True, 45_001), (True, 45_010)):
        controls = []
        for wait_enabled in (False, True):
            case = replay(image, decoder, encoder, registers, cs, backedges, head_wait, wait_enabled)
            controls.append(case)
            blocks = [b for function in case["functions"].values() for b in function["blocks"]]
            selected = [b for b in blocks if b["selected"]]
            totals.update(pe_images=1, blocks_placed=len(blocks), selected_heads=len(selected),
                          selected_head_padding=sum(b["gap"] for b in selected), branches=len(case["branches"]),
                          retained_initial_gap_above_budget=sum(b["gap"] > b["request"][1] and
                                                               b["gap"] == b["initial_gap"] for b in selected))
            gc.collect()
        assert controls[0]["source_text"] == controls[1]["source_text"]
        cases.extend(controls)
    assert totals["selected_heads"] and totals["retained_initial_gap_above_budget"]
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases, fixtures=[
        "two original primary functions in a constructed Windows PE, 5,000 sampled caller entries and supplied backedges",
        "constructor-default alignment with the native encoder, separately checked block lengths and incoming edge counts",
        "native initial placement begins with encoded block lengths, requested boundaries and zeroed offsets and padding",
        "native branch relaxation, byte writer and PE fixups with the exact post-pass alignment budget on each block",
    ])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
