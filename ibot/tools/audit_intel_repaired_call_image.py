"""Bind repaired local jumps and surviving calls together, then execute the emitted PE section."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory

import capstone
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RBX, UC_X86_REG_RDX

from ibot.reference.direct_call_image import DirectCallImage, emit_direct_call_image
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_branch_fixup import ASSEMBLER, BIND, BOUND, CHECK_QUEUE, FRAGMENT, BranchFixupProbe
from .audit_intel_branch_layout import Block, Branch
from .audit_intel_dispatched_inlining import ADDRESSES, LAYOUTS, SYMBOLS, Case, prepare_dispatcher
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import LAYOUT_BASE, RESOLVED, WRITER
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_inline_pipeline import ADD
from .audit_intel_inlined_call_image import (
    BlockAlignmentProbe, EmissionProbe, FunctionEmissionOrderProbe, StaticEmissionProbe, execute_host, fixed_encodings,
    gas_instruction, host_rows, native_image, place_functions, write_and_read,
)
from .audit_intel_inlined_function_placement import ENTRIES, compare_case
from .audit_intel_module_static_execution import ModuleCallFixupProbe
from .audit_intel_profiled_block_placement import FIXUP, REORDER, BlockDispatcher, BlockPlacementProbe, describe, symbol_map


class ArithmeticModule(BlockPlacementProbe):
    def prepare_profile(self, case, entries, states):
        super().prepare_profile(case, entries, states)
        block = self.pointer_vector(self.functions[0] + 0x3E0)[2]
        self.write_block_code(block, (ADD,) * self.extra_adds + self.read_block_code(block), 0)


class MixedResolver(ModuleCallFixupProbe):
    def resolve(self, body, requests):
        self.cursor, self.allocations = HEAP, {}
        self.diagnostics, self.local_resolutions = [], 0
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x2B0, "2Q", LAYOUT_BASE, LAYOUT_BASE)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        targets, descriptors = {}, []
        for source, dest, opcode, code, fixup in requests:
            if dest not in targets:
                targets[dest] = self.reserve(32)
            inst, desc = self.prepare_relative_instruction(opcode, targets[dest], code, fixup.offset, fixup.kind, fixup.addend)
            descriptors.append((inst, desc))
        for dest, symbol in targets.items():
            self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, LAYOUT_BASE + dest)
        primary = self.reserve(NODE_SIZE)
        secondary = self.reserve((1 + len(targets)) * NODE_SIZE)
        put_address_tree(self, primary, ())
        put_address_tree(self, secondary, ((symbol, 0) for symbol in targets.values()))
        self.put(CONTROLLER + 0x328, "4Q", primary, 0, secondary, len(targets))
        tree = self.reserve((1 + len(descriptors)) * NODE_SIZE)
        put_address_tree(self, tree, descriptors)
        self.put(CONTROLLER + 0x358, "2Q", tree, len(descriptors))
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        pending = self.reserve(8 * len(requests)) if requests else 0
        for i, ((source, *_), (inst, desc)) in enumerate(zip(requests, descriptors, strict=True)):
            self.run_span(BIND, BOUND, ((UC_X86_REG_R12, desc), (UC_X86_REG_R13, source)))
            self.put(pending + 8 * i, "Q", inst)
        end = pending + 8 * len(requests)
        self.put(CONTROLLER + 0x300, "3Q", pending, end, end)
        self.run_span(CHECK_QUEUE, RESOLVED, ((UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert self.local_resolutions == len(requests) and not self.diagnostics and not self.data_rows(WRITER + 0xD8), (
            self.local_resolutions, len(requests), self.diagnostics, self.data_rows(WRITER + 0xF0), self.data_rows(WRITER + 0xD8))
        result = bytearray(body)
        for (source, *_), (_, desc) in zip(requests, descriptors, strict=True):
            address, size = self.get(desc + 0x10, "2Q")
            result[source:source + size] = self.machine.mem_read(address, size)
        return bytes(result), tuple(self.data_rows(WRITER + 0xF0))


def measure_function(module, encoder, solver, function, symbols):
    blocks = {b.label: b for b in function.blocks}
    positions = {symbols[label]: i for i, label in enumerate(function.layout)}
    prefixes, blocks_for_solver, requests = [], [], []
    for i, label in enumerate(function.layout):
        raw, branches = bytearray(), []
        for row in blocks[label].code:
            operands = row.operands[:prime_operand_count(row.operands)]
            opcode = module.opcodes[row.opcode]
            encoder.set_instruction(opcode, tuple((k, EXPRESSION if k == SYMBOL else v) for k, v in operands))
            data, fixup = encoder.encode()
            if fixup is not None:
                (kind, target), = operands
                assert kind == SYMBOL
                if row.opcode in ("JMP_1", "JMP_4"):
                    branches.append(Branch(1, positions[target], fixup.kind == 6))
                    continue
                assert row.opcode == "CALL64pcrel32"
                requests.append((i, len(raw), target, opcode, data, fixup))
            assert not branches
            raw.extend(data)
        prefixes.append(raw)
        blocks_for_solver.append(Block(len(raw), tuple(branches)))
    layout, _, _ = solver.layout(blocks_for_solver)
    pending = [(layout[i][1] + at, target, op, raw, fixup) for i, at, target, op, raw, fixup in requests]
    output, widths = bytearray(), {}
    for i, ((size, start, forms), prefix, block) in enumerate(zip(layout, prefixes, blocks_for_solver, strict=True)):
        assert start == len(output)
        output.extend(prefix)
        for b, short in zip(block.branches, forms, strict=True):
            opcode = module.opcodes["JMP_1" if short else "JMP_4"]
            encoder.set_instruction(opcode, ((SYMBOL, EXPRESSION),))
            raw, fixup = encoder.encode()
            assert fixup.offset == 1 and -fixup.addend == (1 if short else 4)
            widths[function.layout[i]] = -fixup.addend
            pending.append((len(output), symbols[function.layout[b.target]], opcode, raw, fixup))
            output.extend(raw)
        assert len(output) == start + size
    return output, sorted(pending), {symbols[label]: row[1] for label, row in zip(function.layout, layout, strict=True)}, widths


def native_module(module, encoder, solver, pad, resolver, functions, order, symbols):
    contents, pending, labels, widths = {}, {}, {}, {}
    for owner in order:
        contents[owner], pending[owner], labels[owner], local = measure_function(module, encoder, solver, functions[owner], symbols[owner])
        widths.update({(owner, block): width for block, width in local.items()})
    original, starts = place_functions(order, contents, pad)
    addresses = {symbol: starts[owner] + offset for owner in order for symbol, offset in labels[owner].items()}
    assert all(starts[a] == addresses[a] for a in order)
    queue = [(starts[a] + site, addresses[target], op, raw, fixup)
             for a in order for site, target, op, raw, fixup in pending[a]]
    code, records = resolver.resolve(original, queue)
    extents = {a: (starts[a], starts[a] + len(contents[a])) for a in order}
    return DirectCallImage(bytes(original), code, extents, records), widths


def configurations():
    for layout, added, inline in product(LAYOUTS[:2], (0, 8, 36, 37, 38, 39, 40, 41, 42, 43, 46, 64), (0, 1)):
        yield Case(layout, (0, 0, 99, 0, 0), "nops", True, True), ENTRIES[1], {"DoInline": inline}, added
    for n, padding, added, inline in product((10, 11, 12), ("nops", "preserve"), (0, 42), (0, 1)):
        layout = (0, 3, 1, *range(5, n), 2, 4)
        counts = tuple(70 if i == 2 else (17 if i % 3 == 1 else 0) for i in range(n))
        yield Case(layout, counts, padding, True, True), ENTRIES[1], {"DoInline": inline}, added


def audit(dll):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("This hardware comparison uses the Linux x86-64 host")
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=BlockDispatcher, module_type=ArithmeticModule)
    module = dispatcher.module
    pe = module.image
    writer, encoder, solver = FunctionEmissionOrderProbe(pe), EmissionProbe(pe), BranchFixupProbe(pe)
    pad, resolver, pe_writer = BlockAlignmentProbe(pe), MixedResolver(pe), StaticEmissionProbe(pe)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    counts, witnesses, digest = Counter(), {}, hashlib.sha256()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        module.prepare(Case())
        fixed = fixed_encodings(directory, module.snapshot())
        lines, images, extras = [".text"], [], []
        for idx, (case, entries, settings, added) in enumerate(configurations()):
            module.extra_adds = added
            symbols = symbol_map(case)
            source, run = compare_case(dispatcher, writer, case, entries, (2, 2, 2), settings, block_symbols=symbols,
                                       describe=describe, extra_sites=(REORDER, FIXUP))
            baseline = native_image(module, source, ADDRESSES, encoder, resolver, pad)
            native, widths = native_module(module, encoder, solver, pad, resolver, module.snapshot(), run.emit_order, symbols)
            portable = emit_direct_call_image(run.module.functions, run.emit_order, SYMBOLS, lambda row: fixed[gas_instruction(row)],
                                              block_symbols=symbols)
            assert native == portable, (idx, native, portable)
            sections, val, fal = (8, 0x1000, 0x200) if idx % 2 else (7, 0x2000, 0x400)
            output, _, rva, pe_hash = write_and_read(pe_writer, native.unrelocated, native.relocations, baseline.code,
                                                     baseline.extents.values(), sections, val, fal)
            assert output == portable.code
            forms, conservative = Counter(), []
            for kind, _, _, target, pc, field, width in native.relocations:
                instruction, = decoder.disasm(output[pc:field + width], rva + pc)
                assert instruction.operands[0].imm == rva + target and kind == (3 if width == 1 else 1)
                if instruction.mnemonic == "call":
                    forms["call_rel32"] += 1
                    continue
                assert instruction.mnemonic == "jmp"
                forms["jump_rel8" if width == 1 else "jump_rel32"] += 1
                if width == 4:
                    # Shrinking this instruction moves forward destinations three bytes earlier.
                    short_delta = target - (3 if target > pc else 0) - pc - 2
                    if -128 <= short_delta <= 127:
                        conservative.append(dict(offset=pc, target=target, single_jump_short_delta=short_delta))
            tag = "short displacement fits but Intel retained near form" if conservative else (
                "calls and both local jump widths" if len(forms) == 3 else None)
            if tag and tag not in witnesses:
                witnesses[tag] = dict(case=case._asdict(), added=added, settings=settings, extents=native.extents,
                                      order=run.emit_order, widths={"%d/%d" % k: v for k, v in widths.items()}, relocations=native.relocations,
                                      pe_sha256=pe_hash, section_bytes=output.hex(), conservative=conservative)
            counts.update(forms)
            counts.update(images=1, simultaneous_call_and_jump_images="call_rel32" in forms and len(forms) > 1,
                          individually_short_reachable_near_jumps=len(conservative))
            digest.update(json.dumps((case, added, entries, settings, pe_hash, output.hex(), native.relocations),
                                     separators=(",", ":")).encode() + b"\n")
            host_rows(lines, idx, baseline, output, portable, run.module.functions, run.emit_order,
                      block_symbols=symbols, local_widths=widths)
            images.append((case, portable))
            extras.append(added + len(case.layout) - 5)
        host = execute_host(directory, lines, images, extra_root_adds=extras)
    assert counts["jump_rel8"] and counts["jump_rel32"] and counts["simultaneous_call_and_jump_images"]
    return dict(sha256=sha, comparison=dict(counts), host=host, result_sha256=digest.hexdigest(), witnesses=witnesses,
                fixtures=["seven native pass sites on a shared profiled module, other pass bodies supplied success",
                          "native branch relaxation followed by one native relocation queue for local jumps and direct calls",
                          "assembly check uses the selected width for local jumps and resolves symbolic destinations independently"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
