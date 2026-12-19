"""Follow two native hot/cold splits into the final writer's branch distance comparisons."""

import argparse
from collections import Counter, defaultdict
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from . import audit_intel_profiled_region_image as image_writer
from .audit_intel_branch_layout import JCC, JMP
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_image import adopt_split, check_branches, link
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


SELECT_DIRECTION, FORWARD, BACKWARD = 0x1561BF, 0x1561CE, 0x1561EB
NAMES = {CALLEE: "callee", CALLER: "caller"}


class DistanceWriter(ModuleRelocationWriter):
    def __init__(self, image, call_opcode):
        super().__init__(image, call_opcode)
        self.distances = defaultdict(list)
        self.machine.hook_add(UC_HOOK_CODE, self.block_bounds, begin=SELECT_DIRECTION, end=SELECT_DIRECTION)
        for site in (FORWARD, BACKWARD):
            self.machine.hook_add(UC_HOOK_CODE, self.compare_span, begin=site, end=site)

    def block_bounds(self, vm, _site, _size, _data):
        self.block_start = vm.reg_read(x86.UC_X86_REG_RDI)
        self.block_size = vm.reg_read(x86.UC_X86_REG_RBX)

    def compare_span(self, vm, site, _size, _data):
        frame = vm.reg_read(x86.UC_X86_REG_RBP)
        instruction, = self.get(frame + 0x1E8, "Q")
        target, = self.get(frame + 0x3C8, "Q")
        kind, = self.get(frame + 0x208, "I")
        assert kind in (6, 0x88)
        forward = site == FORWARD
        distance = vm.reg_read(x86.UC_X86_REG_RAX if forward else x86.UC_X86_REG_RDI)
        assert forward == (target > self.block_start)
        assert distance == (target - self.block_start if forward else self.block_start + self.block_size - target)
        self.distances[self.coordinates[instruction]].append(
            (self.iterations, distance if forward else -distance, kind == 6))


def padding(length):
    # Register self-copies preserve flags, R9 and every vector lane. Single NOPs fill the remainder.
    copies, single = divmod(length, 3)
    return bytes.fromhex("4d89c9") * copies + b"\x90" * single


def finish_module(image, probe, info, encoder, cs, *, wait_enabled=True, writer=None):
    splitter = ProfiledSplitProbe(image)
    splitter.import_functions(probe, (CALLEE, CALLER))
    trials = {fn: splitter.run(fn) for fn in (CALLEE, CALLER)}
    adopt_split(probe, splitter)
    if writer is None:
        writer = DistanceWriter(image, probe.opcodes["CALL64pcrel32"])
    output, sizes, tags = link(probe, image, encoder, writer=writer, wait_enabled=wait_enabled)
    extents = [(NAMES[fn], tag, start, stop) for (fn, tag), (start, stop) in
               sorted(output.metadata.items(), key=lambda item: item[1][0])]
    assert [row[:2] for row in extents] == [(NAMES[fn], tag) for tag in (0, 1) for fn in (CALLEE, CALLER) if tag in tags[fn]]
    assert extents[0][2] == 0 and extents[-1][3] == len(output.code)
    assert all(a[3] == b[2] for a, b in zip(extents, extents[1:]))
    raw = {CALLEE: bytes.fromhex(info["callee_bytes"]), CALLER: bytes.fromhex(info["caller_bytes"])}
    pe, code, digest, _ = image_writer.emit_image(probe, StaticExceptionDirectoryProbe(image), output, raw, cs)
    source_rva = CALLEE - pe.OPTIONAL_HEADER.ImageBase
    original = pe.get_data(source_rva, CALLER - CALLEE + len(raw[CALLER]))
    assert original[:len(raw[CALLEE])] == raw[CALLEE] and original[CALLER - CALLEE:] == raw[CALLER]
    branches = check_branches(pe, output, tags, code, cs)
    starts = sorted(output.positions.values())
    ordinals = Counter()
    expected_changes = Counter()
    for branch, (_, _, _, target, offset, field, width) in zip(branches, output.fixups, strict=True):
        block = max(i for i, start in enumerate(starts) if start <= offset)
        key = block, ordinals[block]
        ordinals[block] += 1
        history = writer.distances[key]
        assert len(history) == writer.iterations and [i for i, _, _ in history] == list(range(1, writer.iterations + 1))
        for (_, span, short), following in zip(history, history[1:] + [(None, None, width == 1)], strict=True):
            chosen = -128 <= span <= 127
            assert following[2] == chosen
            if chosen != short:
                family = JMP if branch["mnemonic"] == "jmp" else JCC
                expected_changes[(*key, family[not chosen])] += 1
        branch.update(block_start=starts[block], displacement=target - field - width,
                      encoding=code[offset:field + width].hex(), writer_comparisons=history)
    assert set(writer.distances) == {(block, ordinal) for block, count in ordinals.items() for ordinal in range(count)}
    assert Counter(writer.changes) == expected_changes and output.branch_changes == sum(expected_changes.values())
    measured = {}
    for fn, trial in trials.items():
        before, proposed = trial["measured"]
        crossings = [b for b in branches if b["owner"] == NAMES[fn] and b["fragments"][0] != b["fragments"][1]]
        proposals = len(proposed["branch_relocations"])
        assert len(crossings) == (proposals if trial["retained"] else 0) and not before["branch_relocations"]
        assert all(r["kind"] == 136 for r in proposed["branch_relocations"])
        measured[NAMES[fn]] = dict(original_hot=before["hot"], proposed_hot=proposed["hot"], proposed_cold=proposed["cold"],
                                   proposed_crossings=proposals, graph_hot_size=sizes[fn], fragment_tags=tags[fn])
    return dict(retained=trials[CALLER]["retained"], split_measurements=measured, extents=extents,
                iterations=writer.iterations, reencodings=output.branch_changes,
                source_text=original.hex(), output_text=code.hex(), source_entry=CALLER - CALLEE,
                output_entry=output.positions[CALLER, 0], source_callee_entry=0, output_callee_entry=output.positions[CALLEE, 0],
                linked_branches=branches, image_sha256=digest)


def compare(image, decoder, encoder, regs, cs, condition, hot, cold, misses):
    probe, info = counted_module(image, decoder, regs, cs, condition, 10_000, bytes.fromhex(PAIRS[0][0]), "default",
                                 sampled_misses=misses, loop_code=padding(hot), exit_code=padding(cold))
    dependencies = dependency_pass(probe)
    assert info["conversion_installed"] == bool(misses) and dependencies["changed"] == (misses == 0)
    result = finish_module(image, probe, info, encoder, cs)
    assert all(1 in row["fragment_tags"] for row in result["split_measurements"].values())
    return dict(condition=condition, loop_padding=hot, exit_padding=cold, sampled_mispredictions=misses,
                converted=info["conversion_installed"], scalar_rewritten=dependencies["changed"], **result)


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
    for site, expected in ((FORWARD, "rax, 0x7f"), (BACKWARD, "rdi, 0x81")):
        row, = cs.disasm(image.get_data(site, 12), site, count=1)
        assert row.mnemonic == "cmp" and row.op_str == expected
    settings = [(0, n, 0) for n in (8, 84, 85, 91, 92, 112)]
    settings.extend((n, 8, 22_224) for n in (0, 35, 36, 38, 39, 60))
    cases = []
    totals = Counter()
    for condition, (hot, cold, misses) in product((4, 5), settings):
        case = compare(image, decoder, encoder, regs, cs, condition, hot, cold, misses)
        cases.append(case)
        branches = case["linked_branches"]
        totals.update(images=1, retained_functions=2, split_measurements=4, branches=len(branches),
                      cross_fragment=sum(b["fragments"][0] != b["fragments"][1] for b in branches),
                      rel8=sum(b["displacement_width"] == 1 for b in branches), rel32=sum(b["displacement_width"] == 4 for b in branches),
                      reencodings=case["reencodings"], scalar_rewritten=case["scalar_rewritten"], converted=case["converted"])
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases,
                fixtures=["two profiled x64 functions in one measurement VM with native default profile2 splitting",
                          "the earlier NOP-removal worker is disabled in these branch-distance controls",
                          "R9 self-copies and single-byte NOPs vary caller hot or cold length",
                          "native branch span comparisons and re-encoding followed through final constructed PE bytes",
                          "callee inlined into the caller before splitting, each still has a separate executable entry"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
