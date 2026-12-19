"""Execute copied callee branches, backedges and nested calls in the complete caller image."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as reg

from .audit_intel_default_guard_execution import DefaultGuardExecution
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import (
    HOST_SECTION, HOST_STRIDE, IDENTITY_RVA, MASK, MODULE_RVA, RVA, STATIC_RVA, HostRuns, encodings,
    expected_paths, gas, lea, runtime_copies, write_caller_image,
)
from .audit_intel_inlined_call_image import assemble
from .audit_intel_promoted_multiblock_inlining import Case, MultiblockModule
from .audit_intel_selected_call_rewrites import TARGETS


def assemble_source(vm, directory):
    """Build the original caller and helpers together so the assembler resolves every source transfer."""
    lines, order = [".text"], []
    root, helpers = vm.owners[0], vm.owners[2:]
    owners = (root, *helpers)
    block_name = {b.label: f".Lsource_{i}_{j}" for i, owner in enumerate(owners)
                  for j, b in enumerate(vm.source[owner].blocks)}
    for i, (owner, offset) in enumerate(zip(owners, (0, *(v - MODULE_RVA for v in RVA[:3])), strict=True)):
        lines.extend((f".org {offset},0xcc", f"begin_{i}:", f".Lfunction_{i}:"))
        function = vm.source[owner]
        blocks = {b.label: b for b in function.blocks}
        for label in function.layout:
            lines.append(block_name[label] + ":")
            for row in blocks[label].code:
                if row.opcode in ("JMP_1", "JCC_1"):
                    mnemonic = "jmp" if row.opcode == "JMP_1" else {2: "jc"}[row.operands[1][1]]
                    lines.append(f"{mnemonic} {block_name[row.operands[0][1]]}")
                elif row.opcode == "CALL64pcrel32":
                    lines.append(f"call .Lfunction_{1 + TARGETS.index(row.operands[0][1])}")
                else:
                    lines.append(gas(row))
                if owner == root and row.opcode == "CALL64m":
                    order.append(row.operands[3][1] // 8)
        lines.append(f"end_{i}:")
    lines.extend((f".org {RVA[3] - MODULE_RVA},0xcc", "begin_4:", gas(lea(4)), "ret", "end_4:",
                  f".org {IDENTITY_RVA - MODULE_RVA},0xcc", "begin_5:", "ret", "end_5:", ".org 0x700,0xcc"))
    data, names, obj = assemble(directory, "multiblock_source", lines)
    assert sorted(order) == [0, 1, 2] and len(data) == 0x700
    assert not any("R_X86_64_" in line for line in subprocess.check_output(["objdump", "-r", obj], text=True).splitlines())
    return data, [(names[f"begin_{i}"], names[f"end_{i}"]) for i in range(6)], order


def expected_execution(choices, seed, order, predicted, shape, nested):
    value, events, routes = seed, [], []
    for slot in order:
        target = choices[slot]
        route = predicted.get((slot, target), "indirect")
        routes.append(route)
        domain = "copy" if route == "inline" else "source"
        if route != "inline":
            events.append(("copy", route))
        if target:
            events.append((domain, "lea", target + 1))
            value = (5 * value + target + 1) & MASK
            continue
        while True:
            bit = value & 1
            marker = 5 if bit else 1
            events.extend(((domain, "bt", bit), (domain, "lea", marker)))
            value = (5 * value + marker) & MASK
            if bit and nested:
                if route != "inline":
                    events.append(("source", "direct"))
                events.append((domain, "lea", 2))
                value = (5 * value + 2) & MASK
            if not bit or shape != "backedge":
                break
    return value, events, routes


def trace_branches(source, output, base, entry, order, predicted, case, encode):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    stack, pointers, stop = 0x61000000, 0x61002000, 0x61004000
    machine.mem_map(stack, 0x5000)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    markers = {encode(lea(n)): n for n in range(1, 7)}
    observed, interesting = [], {}
    for domain, offset, data in (("source", MODULE_RVA, source), ("copy", entry, output)):
        machine.mem_map(base + offset, 0x1000)
        machine.mem_write(base + offset, data)
        for ins in decoder.disasm(data, base + offset):
            raw = bytes(ins.bytes)
            if raw in markers:
                interesting[ins.address] = (domain, "lea", markers[raw])
            elif ins.mnemonic == "bt":
                interesting[ins.address] = (domain, "bt")
            elif ins.mnemonic == "call":
                interesting[ins.address] = (domain, "direct" if raw[0] == 0xe8 else "indirect")

    def observe(vm, address, size, data):
        event = interesting.get(address)
        if event:
            if event[1] == "bt":
                event = (*event, vm.reg_read(reg.UC_X86_REG_RAX) & 1)
            observed.append(event)

    machine.hook_add(UC_HOOK_CODE, observe)
    sp = stack + 0xf98
    machine.mem_write(sp, struct.pack("<Q", stop))
    totals, example = Counter(), {}
    for choices in product(range(4), repeat=3):
        table = struct.pack("<4Q", *(base + RVA[i] for i in choices), base + IDENTITY_RVA)
        machine.mem_write(pointers, table)
        for seed in (0, MASK):
            observed.clear()
            machine.reg_write(reg.UC_X86_REG_RSP, sp)
            machine.reg_write(reg.UC_X86_REG_RCX, pointers)
            machine.reg_write(reg.UC_X86_REG_RAX, seed)
            machine.emu_start(base + entry, stop, count=1024)
            want, steps, routes = expected_execution(choices, seed, order, predicted, case.shape, case.nested)
            assert observed == steps, (choices, seed, routes, observed, steps)
            assert machine.reg_read(reg.UC_X86_REG_RIP) == stop and machine.reg_read(reg.UC_X86_REG_RSP) == sp + 8
            assert machine.reg_read(reg.UC_X86_REG_RAX) == want and machine.mem_read(pointers, len(table)) == table
            totals.update(routes)
            totals["executions"] += 1
            for domain, op, *arg in observed:
                if op == "bt":
                    totals[f"{domain}_bit_{arg[0]}"] += 1
            if (not example and case.shape == "backedge" and ("copy", "bt", 1) in observed and
                    ("copy", "bt", 0) in observed and "indirect" in routes):
                example = dict(choices=choices, seed=seed, routes=routes, events=observed.copy(), returned=want)
    return totals, example


def configurations():
    for shape, relative, joined in product(("returns", "join", "backedge", "detached", "island"), (False, True), (False, True)):
        yield Case(shape, swapped=True, joined=joined, top_down=joined, prefix_call=True), relative
    for shape, relative, top in product(("returns", "backedge"), (False, True), (False, True)):
        yield Case(shape, swapped=True, joined=True, top_down=top, nested=True, prefix_call=True), relative
    for disabled in ("DoICP", "DoInline", "DoReorder"):
        yield Case("backedge", joined=True, disabled=disabled), True
    for pct in (0, 60, 100):
        yield Case("join", swapped=True, percentage=pct), False


def audit(dll):
    sha, dispatch = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=MultiblockModule)
    writer = DefaultGuardExecution(pefile.PE(str(dll), fast_load=True))
    totals, paths, examples, digest = Counter(), Counter(), {}, hashlib.sha256()
    vm = dispatch.module
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        encode, describe = encodings(directory)
        host = HostRuns(directory)
        for i, (case, relative) in enumerate(configurations()):
            settings = {"StaticBT": int(relative)}
            if case.disabled:
                settings[case.disabled] = 0
            vm.shape, vm.swapped, vm.nested, vm.prefix_call = case.shape, case.swapped, case.nested, case.prefix_call
            try:
                stats, _, final = compare_setting(dispatch, "balanced", case.percentage, False, settings, True,
                                                  case.joined, False, case.top_down, with_block_layout=True,
                                                  describe=describe, cascade=case.cascade, verify_schedule=vm.verify_schedule)
                source, extents, order = assemble_source(vm, directory)
                native, portable, static, pe_hash = write_caller_image(vm, writer, encode, final[vm.owners[0]], source, extents)
                base = HOST_SECTION + i * HOST_STRIDE - MODULE_RVA
                intel, reconstructed = runtime_copies(writer, native, portable, base)
                hot = expected_paths(dispatch)
                trace, example = trace_branches(source, intel, base, MODULE_RVA + 0x2000, order, hot, case, encode)
                paths.update(trace)
                absolute = any(r[0] == 0 for r in native.original_fixups)
                if not absolute:
                    second_trace, _ = trace_branches(source, static, base, STATIC_RVA, order, hot, case, encode)
                    assert trace == second_trace
                    totals["static_traces"] += trace["executions"]
                host.add(i, source, intel, reconstructed, None if absolute else static, order, branching=True,
                         backedge=case.shape == "backedge", nested=case.nested)
                root = vm.owners[0]
                cloned = sum(graph[0][0].entry == vm.source[root].entry for graph in vm.multiblock_clones)
                totals.update(images=1, pass_boundaries=stats["compared_boundaries"], caller_multiblock_clones=cloned,
                              runtime_bindings=2, static_pe_sections=1, local_fixups=len(native.fixups),
                              original_fixups=len(native.original_fixups), hardware_inputs=64 * 4)
                if example:
                    name = "nested backedge" if case.nested else "entry backedge"
                    examples.setdefault(name, dict(case=case._asdict(), relative=relative, original_order=order,
                                                   source_sha256=hashlib.sha256(source).hexdigest(), pe_sha256=pe_hash,
                                                   section=static.hex(), trace=example))
                digest.update(repr((case, relative, pe_hash, native.fixups, native.original_fixups, trace)).encode("ascii"))
            except Exception as exc:
                exc.add_note(f"multiblock caller {case}, relative={relative}")
                raise
        totals["hardware_entry_executions"] = host.run()
    assert set(examples) == {"entry backedge", "nested backedge"}
    assert all(paths[key] for key in ("inline", "direct", "indirect", "copy_bit_0", "copy_bit_1", "source_bit_0", "source_bit_1"))
    return dict(sha256=sha, totals=totals, runtime_paths=paths, results_sha256=digest.hexdigest(), examples=examples,
                scope=["complete caller with three independent runtime pointer choices and four original target entries",
                       "branching helpers with two returns, a common return, entry backedges and nested calls",
                       "Intel and portable output bytes and fixups, Intel static PE sections and two runtime placements",
                       "Linux x86-64 executes the source, both runtime outputs, and static sections with PC-relative references"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
