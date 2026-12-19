"""Bind public callee entries and original-address aliases in one native guarded module."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.direct_call_image import emit_guarded_call_image
from .audit_intel_branch_fixup import FRAGMENT
from .audit_intel_default_guard_execution import AbsoluteGuardModuleWriter, DefaultGuardExecution
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import CONTROLLER
from .audit_intel_guard_writer_symbols import WriterSymbolModule
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import (
    HOST_SECTION, HOST_STRIDE, IDENTITY_RVA, MASK, MODULE_RVA, RVA, STATIC_RVA, SYMBOL_RVAS,
    HostRuns, encodings, expected_paths, runtime_copies, write_static_section,
)
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_multiblock_caller_image import assemble_source, expected_execution
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_selected_call_rewrites import ADDRESS_TAG


class PublicEntryWriter(AbsoluteGuardModuleWriter):
    """Expose both a public symbol and a distinct block label to Intel's resolver."""

    def __init__(self, image, call_opcode, *, extra_opcodes=()):
        super().__init__(image, call_opcode, extra_opcodes=extra_opcodes)
        self.direct_opcode = call_opcode

    def index(self, offset, rows):
        head = self.reserve((1 + len(rows)) * NODE_SIZE)
        put_address_tree(self, head, rows)
        self.put(CONTROLLER + offset, "2Q", head, len(rows))

    def stage_fixups(self, layout, records, transfers, original_targets, original_base, relative_operands):
        queue = super().stage_fixups(layout, records, transfers, original_targets, original_base, relative_operands)
        blocks, _, labels = records
        by_key = dict(zip(layout, blocks, strict=True))
        block_labels = dict(zip(layout, labels, strict=True))
        self.public = {}
        entries, names = [], []
        for address in self.emission.emitted:
            record = self.function_records[address]
            symbol, vector = self.reserve(0x40) + 8, self.reserve(8)
            self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, original_base + address - BASES[0])
            self.put(vector, "Q", symbol)
            self.put(record + 0x30, "Q2I", vector, 1, 1)
            entries.append((by_key[address, 0], record))
            names.append((symbol, record))
            self.public[address] = symbol
        self.index(0x248, entries)
        self.index(0x318, ())
        self.index(0x328, names)
        # Preserve the primary identity recorded by Intel's instruction scan.
        # Local branches still reference their separate basic-block labels.
        self.public_calls = 0
        for (source, ordinal), (target, opcode, *_) in transfers.items():
            if opcode == self.direct_opcode and target in by_key:
                assert target[1] == 0
                vector, = self.get(by_key[source], "Q")
                operands, = self.get(vector + 32 * ordinal + 0x10, "Q")
                expr, = self.get(operands + 8, "Q")
                assert self.get(expr + 0x10, "Q") == (block_labels[target],)
                self.put(expr + 0x10, "Q", self.public[target[0]])
                self.public_calls += 1
        return queue


class ModuleExecution(DefaultGuardExecution):
    writer_class = PublicEntryWriter


def call_trace(source, output, base, entry, translated, order, predicted, shape, nested, nested_survives, *, caller_offset=0):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    stack, table, stop = 0x61000000, 0x61002000, 0x61004000
    machine.mem_map(stack, 0x5000)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    targets = {base + rva: ("original", n) for n, rva in enumerate(RVA)}
    targets.update((base + entry + a, ("translated", n)) for n, (a, _) in translated.items())
    calls = {}
    for rva, body in ((MODULE_RVA, source), (entry, output)):
        machine.mem_map(base + rva, 0x1000)
        machine.mem_write(base + rva, body)
        for ins in decoder.disasm(body, base + rva):
            if ins.mnemonic != "call":
                continue
            if rva == entry:
                offset = ins.address - base - entry
                origin = next((f"translated_{n}" for n, (a, b) in translated.items() if a <= offset < b), "caller")
            elif ins.address < base + RVA[0]:
                origin = "original_caller"
            else:
                assert ins.address < base + RVA[1]
                origin = "original_0"
            calls[ins.address] = origin, "direct" if ins.bytes[0] == 0xe8 else "indirect"
    events, pending = [], None

    def visit(vm, pc, size, data):
        nonlocal pending
        if pending:
            events.append((*pending, *targets[pc]))
        pending = calls.get(pc)

    machine.hook_add(UC_HOOK_CODE, visit)
    sp = stack + 0xf98
    machine.mem_write(sp, struct.pack("<Q", stop))
    totals, witness = Counter(), None
    for choices in product(range(4), repeat=3):
        pointers = struct.pack("<4Q", *(base + RVA[i] for i in choices), base + IDENTITY_RVA)
        machine.mem_write(table, pointers)
        for seed in (0, MASK):
            events.clear()
            machine.reg_write(reg.UC_X86_REG_RAX, seed)
            machine.reg_write(reg.UC_X86_REG_RCX, table)
            machine.reg_write(reg.UC_X86_REG_RSP, sp)
            machine.emu_start(base + entry + caller_offset, stop, count=1024)
            assert pending is None and machine.reg_read(reg.UC_X86_REG_RIP) == stop
            assert machine.reg_read(reg.UC_X86_REG_RSP) == sp + 8 and machine.mem_read(table, len(pointers)) == pointers
            want, expected = seed, []
            for site in order:
                selected = choices[site]
                route = predicted.get((site, selected), "indirect")
                in_translation = route == "direct" and selected in translated
                where = "translated" if in_translation else "original"
                if route != "inline":
                    expected.append(("caller", route, where, selected))
                if nested and not selected and want & 1 and route != "inline":
                    if not in_translation:
                        expected.append(("original_0", "direct", "original", 1))
                    elif nested_survives:
                        expected.append(("translated_0", "direct", "translated" if 1 in translated else "original", 1))
                want, _, _ = expected_execution(choices, want, (site,), predicted, shape, nested)
            assert events == expected, (choices, seed, events, expected)
            assert machine.reg_read(reg.UC_X86_REG_RAX) == want
            totals["executions"] += 1
            for origin, kind, destination, _ in events:
                totals[f"{origin}_{kind}_to_{destination}"] += 1
            if (witness is None and ("translated_0", "direct", "translated", 1) in events and
                    any(e[:3] == ("caller", "indirect", "original") for e in events)):
                witness = dict(choices=choices, seed=seed, events=events.copy(), result=want)
    return totals, witness


def emit_module(engine, vm, encode, final, selected, source, extents, *, indices=None):
    """Bind the selected public functions and check the section against both Intel writers."""
    vm.prepare_symbols(BASES[0], selected)
    symbol_stats, _ = vm.rewrite_operands()
    addresses = {f: BASES[0] + rva for f, rva in vm.rvas.items()}
    native = engine.write_functions(vm, {addresses[f]: vm.writer_blocks(f) for f in selected}, vm.source_symbols,
                                    primary_symbols={s: addresses[f] for s, f in vm.primary.items()},
                                    function_indices=None if indices is None else {addresses[f]: i for f, i in indices.items()},
                                    function_counts={addresses[f]: final[f].count for f in final})
    assert engine.writer.emission.emitted == tuple(addresses[f] for f in selected)
    portable = emit_guarded_call_image({f: final[f] for f in selected}, selected, vm.symbols, encode, alignment=1,
                                       block_symbols={f: {b.label: b.label for b in final[f].blocks} for f in selected},
                                       source_rvas=SYMBOL_RVAS, original_address_tag=ADDRESS_TAG)
    assert native.code == portable.image.unrelocated and native.fixups == portable.image.relocations
    assert native.original_fixups == portable.original_relocations
    for f in selected:
        address = addresses[f]
        assert native.metadata[address, 0] == portable.image.extents[f]
        assert engine.writer.get(engine.writer.public[address] + 0x18, "Q") == (LAYOUT_BASE + native.positions[address, 0],)
    static, pe_hash = write_static_section(engine, native, portable, source, extents)
    return symbol_stats, native, portable, static, pe_hash


def audit(dll):
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=WriterSymbolModule)
    engine = ModuleExecution(pefile.PE(str(dll), fast_load=True))
    vm = dispatcher.module
    totals, paths, examples, digest = Counter(), Counter(), {}, hashlib.sha256()
    cases = product((False, True), (False, True), (0, 1, 2, 3, 7), (False, True))
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        encode, describe = encodings(directory)
        host = HostRuns(directory)
        for index, (relative, inline, mask, nested) in enumerate(cases):
            vm.shape, vm.nested, vm.swapped, vm.prefix_call = "backedge", nested, True, True
            settings = {"StaticBT": relative, "DoInline": inline}
            try:
                stats, _, final = compare_setting(dispatcher, "balanced", 99, False, settings, True, True, False, inline,
                                                  with_block_layout=True, describe=describe, verify_schedule=vm.verify_schedule)
                source, extents, order = assemble_source(vm, directory)
                root = vm.owners[0]
                selected = [root, *(f for n, f in enumerate(vm.owners[2:]) if mask & (1 << n))]
                symbol_stats, native, portable, static, pe_hash = emit_module(engine, vm, encode, final, selected, source, extents)
                base = HOST_SECTION + index * HOST_STRIDE - MODULE_RVA
                intel, reconstructed = runtime_copies(engine, native, portable, base)
                hot = expected_paths(dispatcher)
                translated = {n: portable.image.extents[f] for n, f in enumerate(vm.owners[2:]) if f in selected}
                nested_survives = any(r.location == 0x5870 and r.opcode == "CALL64pcrel32"
                                      for b in final[vm.owners[2]].blocks for r in b.code)
                def trace(body, entry):
                    return call_trace(source, body, base, entry, translated, order, hot, vm.shape, nested, nested_survives)
                visits, example = trace(intel, MODULE_RVA + 0x2000)
                paths.update(visits)
                absolute = any(r[0] == 0 for r in native.original_fixups)
                if not absolute:
                    assert trace(static, STATIC_RVA)[0] == visits
                    totals["static_invocations_traced"] += visits["executions"]
                host.add(index, source, intel, reconstructed, None if absolute else static, order,
                         branching=True, backedge=True, nested=nested)
                totals.update(modules=1, emitted_functions=len(selected), pass_boundaries=stats["compared_boundaries"],
                              original_address_aliases=symbol_stats["source_aliases"], public_direct_calls=engine.writer.public_calls,
                              static_sections=1, runtime_bindings=2, local_fixups=len(native.fixups),
                              original_fixups=len(native.original_fixups))
                if example:
                    examples.setdefault("relative" if relative else "absolute",
                                        dict(mask=mask, inline=inline, source_order=order, entries=translated,
                                             source_sha256=hashlib.sha256(source).hexdigest(), pe_sha256=pe_hash,
                                             section=static.hex(), trace=example))
                digest.update(repr((relative, inline, mask, nested, native.fixups, native.original_fixups,
                                    pe_hash, visits)).encode("ascii"))
            except Exception as exc:
                exc.add_note(f"guarded module relative={relative} inline={inline} included={mask} nested={nested}")
                raise
        totals["hardware_entry_executions"] = host.run()
    assert set(examples) == {"absolute", "relative"}
    assert paths["translated_0_direct_to_translated"] and paths["translated_0_direct_to_original"]
    return dict(sha256=sha, totals=totals, runtime_transfers=paths, results_sha256=digest.hexdigest(), examples=examples,
                scope=["one guarded caller and zero through three additional original functions selected for translation",
                       "native symbol registration, guard retargeting, branch relaxation, public entry binding and fixup queues",
                       "source, native and reconstructed code executed with original function pointers on Linux x86-64",
                       "ordinary primary entries in single-fragment functions with unit alignment"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
