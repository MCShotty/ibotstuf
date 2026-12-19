"""Follow a decoded wait through inlining, late rewriting and final PE branch relaxation."""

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

from ibot.reference.wait_instructions import replace_first_tpause
from ibot.reference.x86_shortening import Instruction
from .audit_intel_block_alignment_selection import WORKER as ALIGN_WORKER
from .audit_intel_competing_scalar_fragments import NAMES, finish_module
from .audit_intel_converted_loop_dependencies import counted_module, dependency_pass
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_tpause import OPCODES, WORKER as WAIT_WORKER
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder, REG32
from .audit_intel_x86_register_aliases import decode_aliases

TPAUSE = bytes.fromhex("660faef1")
PAUSE = bytes.fromhex("f390")
MOVE = bytes.fromhex("4d89c9")
WAIT_NAMES = {"PAUSE", "TPAUSE"}
RECORD_REWRITE = 0x397848


def check_encodings(decoder, encoder, registers):
    encoded = [("pause", PAUSE)]
    for index, name in enumerate(REG32):
        rex = b"\x41" if index >= 8 else b""
        encoded.append((name, b"\x66" + rex + bytes((0x0F, 0xAE, 0xF0 + index % 8))))
    checked = {}
    for name, source in encoded:
        decoder.load(source)
        status, decoded = decoder.decode(0, len(source), CALLEE)
        assert status == 0 and decoded.size == len(source)
        row = lift_instruction(decoded, registers)
        assert row.opcode == ("PAUSE" if name == "pause" else "TPAUSE")
        if name != "pause":
            assert row.operands == ((REGISTER, registers[name.upper()]),)
        encoder.set_instruction(OPCODES[row.opcode], row.operands)
        code, fixup = encoder.encode()
        assert code == source and fixup is None
        checked[name] = code.hex()
    return checked


def observe_workers(probe, wait_enabled):
    owners = {p: NAMES[address] for address, p in probe.functions.items()}
    snapshots, order, rewrites = {}, [], []

    def visit(vm, site, _size, _data):
        if site == RECORD_REWRITE:
            block = vm.reg_read(x86.UC_X86_REG_R15)
            owner, = probe.get(block + 0x68, "Q")
            row = Instruction(*probe.instruction(vm.reg_read(x86.UC_X86_REG_RBX)))
            first = next(r for r in snapshots[owner][block] if r.opcode == "TPAUSE")
            assert row == first
            layout = probe.vector(owner + 0x410)
            rewrites.append(dict(function=owners[owner], block=layout.index(block), fragment=probe.get(block + 0xBC, "I")[0],
                                 source_location=row.location))
            return
        owner = vm.reg_read(x86.UC_X86_REG_RDX)
        blocks = probe.vector(owner + 0x3E0)
        current = {block: tuple(Instruction(*probe.instruction(i)) for i in range(*probe.get(block, "2Q"), 32))
                   for block in blocks}
        if site == WAIT_WORKER:
            assert owner not in snapshots
            snapshots[owner] = current
            order.append(("wait", owners[owner]))
        else:
            assert site == ALIGN_WORKER
            order.append(("align", owners[owner]))
            if wait_enabled:
                assert current == {b: replace_first_tpause(rows) for b, rows in snapshots[owner].items()}

    hooks = [probe.machine.hook_add(UC_HOOK_CODE, visit, begin=site, end=site)
             for site in (WAIT_WORKER, RECORD_REWRITE, ALIGN_WORKER)]
    return hooks, order, rewrites


def emitted_waits(probe, result, disasm):
    code = bytes.fromhex(result["output_text"])
    by_fragment = {}
    for owner, tag, start, stop in result["extents"]:
        rows = list(disasm.disasm(code[start:stop], start))
        assert sum(r.size for r in rows) == stop - start
        by_fragment[owner, tag] = [(r.address, r.mnemonic, r.op_str) for r in rows if r.mnemonic.upper() in WAIT_NAMES]

    for address, owner in probe.functions.items():
        groups = {}
        for block in probe.vector(owner + 0x410):
            tag, = probe.get(block + 0xBC, "I")
            rows = groups.setdefault((NAMES[address], tag), [])
            rows.extend(row.opcode.lower() for row in probe.read_block_code(block) if row.opcode in WAIT_NAMES)
        assert {key: [name for _, name, _ in by_fragment[key]] for key in groups} == groups
    return [dict(function=fn, fragment=tag, offset=offset, opcode=mnemonic, operand=operand)
            for (fn, tag), rows in by_fragment.items() for offset, mnemonic, operand in rows]


def replay(image, decoder, encoder, registers, cs, condition, misses, callee_waits, exit_waits, moves, pause_prefix, enabled):
    join = bytes.fromhex(PAIRS[0][0]) + TPAUSE * callee_waits
    exit_code = (PAUSE if pause_prefix else b"") + TPAUSE * exit_waits + MOVE * moves
    probe, info = counted_module(image, decoder, registers, cs, condition, 10_000, join, "default",
                                 sampled_misses=misses, exit_code=exit_code, remove_nops=True)
    dependency = dependency_pass(probe)
    assert probe.clone_count == 1 and info["conversion_installed"] == bool(misses) and dependency["changed"] == (misses == 0)
    hooks, order, rewrites = observe_workers(probe, enabled)
    result = finish_module(image, probe, info, encoder, cs, wait_enabled=enabled)
    for hook in hooks:
        probe.machine.hook_del(hook)
    ordered_names = [NAMES[address] for address in probe.functions]
    assert order == [(stage, fn) for stage in (("wait", "align") if enabled else ("align",)) for fn in ordered_names]
    expected_sites = Counter()
    for address, source_name in ((CALLEE, "callee"), (CALLER, "caller")):
        source = bytes.fromhex(info[source_name + "_bytes"])
        first = next((row.address for row in cs.disasm(source, address) if row.mnemonic == "tpause"), None)
        if enabled and first is not None:
            expected_sites[source_name, first] += 1
            if address == CALLEE:
                expected_sites["caller", first] += 1
    assert Counter((row["function"], row["source_location"]) for row in rewrites) == expected_sites
    waits = emitted_waits(probe, result, cs)
    counts = Counter(r["opcode"] for r in waits)
    assert counts["tpause"] == 2 * callee_waits + exit_waits - len(rewrites)
    assert counts["pause"] == len(rewrites) + pause_prefix
    return dict(wait_enabled=enabled, inlined_calls=probe.clone_count, conversion_installed=info["conversion_installed"],
                scalar_rewritten=dependency["changed"], worker_order=order, rewrites=rewrites, emitted_waits=waits,
                **{key: result[key] for key in ("extents", "split_measurements", "source_text", "source_entry",
                                                 "output_text", "output_entry", "linked_branches", "image_sha256")})


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    registers = {name: index for index, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    forms = check_encodings(decoder, encoder, registers)
    cases, totals = [], Counter()
    settings = ((4, 0, 1, 1, 24, False), (4, 0, 1, 1, 28, False), (5, 0, 1, 1, 30, False),
                (5, 22_224, 2, 2, 0, True), (4, 22_224, 0, 1, 0, True))
    for condition, misses, callee_waits, exit_waits, moves, prefix in settings:
        pair = []
        for enabled in (False, True):
            pair.append(replay(image, decoder, encoder, registers, cs, condition, misses, callee_waits,
                               exit_waits, moves, prefix, enabled))
            gc.collect()
        control, default = pair
        for key in ("source_text", "source_entry", "inlined_calls", "split_measurements", "scalar_rewritten", "conversion_installed"):
            assert control[key] == default[key]
        narrowed = []
        for i, (before, after) in enumerate(zip(control["linked_branches"], default["linked_branches"], strict=True)):
            for key in ("owner", "mnemonic", "fragments"):
                assert before[key] == after[key]
            if before["displacement_width"] != after["displacement_width"]:
                assert (before["displacement_width"], after["displacement_width"]) == (4, 1)
                narrowed.append(i)
        sizes = [len(bytes.fromhex(row["output_text"])) for row in pair]
        assert sizes[0] - sizes[1] == 2 * len(default["rewrites"]) + sum(
            len(bytes.fromhex(control["linked_branches"][i]["encoding"])) -
            len(bytes.fromhex(default["linked_branches"][i]["encoding"])) for i in narrowed)
        cases.append(dict(branch_condition=condition, sampled_misses=misses, callee_source_waits=callee_waits,
                          exit_source_waits=exit_waits, exit_self_moves=moves, exit_starts_with_pause=prefix,
                          output_sizes=sizes, narrowed_branch_indices=narrowed, images=pair))
        totals.update(compared_source_pairs=1, pe_images=2, inlined_calls=2, wait_replacements=len(default["rewrites"]),
                      linked_branches=sum(len(row["linked_branches"]) for row in pair),
                      narrowed_branches=len(narrowed), emitted_bytes_saved=sizes[0] - sizes[1])
    assert totals["narrowed_branches"] > 0
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), decoder_to_encoder=forms, cases=cases, fixtures=[
        "constructed x64 caller and callee, supplied branch counts and registered primary entries",
        "Intel native decoder, checked mapping into machine instructions, original inliner, conversion and dependency workers",
        "split and function ordering measured before late wait rewriting, with original branch fixups and static PE writer",
        "paired images differ only by enabling the late wait worker, and both use the same alignment settings",
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
