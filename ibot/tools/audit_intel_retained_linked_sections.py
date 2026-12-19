"""Compare Intel's complete linked code sections for all five retained profiles."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.decoded_call_promotion import SYMBOL
from ibot.reference.decoded_module import normalize_decoded_function
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.guarded_block_layout import JCC, JMP, fix_guarded_branches
from ibot.reference.inline_module import DirectTarget
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.rip_relative import rip_displacement_operand
from ibot.reference.split_call_image import emit_guarded_split_call_image
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.wait_instructions import replace_first_tpause
from ibot.reference.x86_shortening import IMMEDIATE
from .audit_intel_branch_layout import MC_CONTEXT
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import CONTROLLER, ORIGINAL_BASE, WRITER
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_final_layout import compare as finish_region
from .audit_intel_x86_emission import EXPRESSION, INST, EmissionProbe
from .llvm19_mc import build_encoder


class RegionWriter(ModuleRelocationWriter):
    """Give the existing native writer enough scratch space for the largest retained module."""

    arena = 0x1B000000
    arena_size = 0x800000

    def __init__(self, image, opcodes, data_opcodes):
        super().__init__(image, opcodes['CALL64pcrel32'], extra_opcodes=tuple(opcodes[n] for n in sorted(data_opcodes)))
        self.machine.mem_map(self.arena, self.arena_size, UC_PROT_READ | UC_PROT_WRITE)
        self.cursor, self.allocations = self.arena, {}

    def reserve(self, length):
        if self.cursor < self.arena:
            return super().reserve(length)
        pointer = self.cursor
        self.cursor = (pointer + max(1, length) + 15) & -16
        assert length >= 0 and self.cursor <= self.arena + self.arena_size
        self.allocations[pointer] = length
        if length:
            self.machine.mem_write(pointer, bytes(length))
        return pointer

    def run_span(self, entry, exit_address, registers=(), *, instruction_limit=400_000):
        return super().run_span(entry, exit_address, registers, instruction_limit=max(20_000_000, instruction_limit))


def load_sites(image):
    prior = json.loads((EVIDENCE / 'retained-data-references.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    base = image.OPTIONAL_HEADER.ImageBase
    sites = {}
    for site in prior['sites']:
        if site['group'] == 'retained':
            rva = site['source_rva']
            raw = bytes.fromhex(site['source_hex'])
            assert image.get_data(rva, len(raw)) == raw
            sites[base + rva] = site
    return sites


def bound_operand(row, index, kind, value):
    return row._replace(operands=(*row.operands[:index], (kind, value), *row.operands[index + 1:]))


def portable_input(ordered, fragments, sites, tool):
    functions, numeric = {}, []
    for rva, source in ordered.items():
        repaired = fix_guarded_branches(source, fragments=fragments[rva])
        repaired = normalize_decoded_function(repaired, fragments=fragments[rva])
        blocks = []
        for block in repaired.blocks:
            rows = []
            for row in replace_first_tpause(block.code):
                index = rip_displacement_operand(row.operands)
                assert (index is not None) == (row.location in sites)
                if index is None:
                    numeric.append(row)
                    rows.append(row)
                else:
                    numeric.append(bound_operand(row, index, IMMEDIATE, 0))
                    rows.append(bound_operand(row, index, SYMBOL, sites[row.location]['target_rva']))
            blocks.append(replace(block, code=tuple(rows)))
        functions[rva] = replace(repaired, blocks=tuple(blocks))
    return functions, encode_fixed_rows(numeric, tool)


def native_bodies(image, probe, owners, symbols, sites):
    base = image.OPTIONAL_HEADER.ImageBase
    encoder = EmissionProbe(image)
    bodies, limits, transfers, operands, roles = {}, {}, {}, {}, {}
    entry_block = {}
    for rva, owner in owners.items():
        entry = probe.vector(owner + 0x3E0)[0]
        entry_block[rva] = (ORIGINAL_BASE + rva, probe.vector(owner + 0x410).index(entry))
    for rva, owner in owners.items():
        physical = probe.vector(owner + 0x410)
        for index, (block, graph) in enumerate(zip(physical, probe.describe_graph(physical, ()), strict=True)):
            address = ORIGINAL_BASE + rva
            key = address, index
            boundary, limit = probe.get(block + 0x90, '2I')
            limits[key] = limit
            encoded = []
            for j, inst in enumerate(graph[1]):
                opcode, ops = probe.opcodes[inst.opcode], inst.operands
                target = condition = None
                if inst.opcode in JCC | JMP or inst.opcode == 'CALL64pcrel32':
                    assert ops[0][0] == SYMBOL
                    label = ops[0][1]
                    if isinstance(label, tuple):
                        kind, i = label
                        assert kind == 'source'
                        dest = symbols[i]
                        target = entry_block.get(dest, dest)
                    else:
                        target = address, label
                    if inst.opcode in JCC:
                        condition = ops[1][1]
                    roles[key, j] = 'call' if inst.opcode == 'CALL64pcrel32' else 'branch'
                    ops = ((SYMBOL, EXPRESSION), *ops[1:])
                elif inst.location in sites:
                    site = sites[inst.location]
                    field = site['operand']
                    assert inst.opcode == site['opcode'] and ops[field][0] == IMMEDIATE
                    target = inst.location - base + len(bytes.fromhex(site['source_hex'])) + ops[field][1]
                    assert target == site['target_rva']
                    ops = (*ops[:field], (SYMBOL, EXPRESSION), *ops[field + 1:])
                    roles[key, j] = 'data'
                encoder.set_instruction(opcode, ops)
                encoder.put(INST + 4, 'I', inst.flags)
                raw, fixup = encoder.encode()
                assert (fixup is None) == (target is None)
                encoded.append((opcode, raw))
                if fixup is not None:
                    transfers[key, j] = (target, opcode, raw, fixup, condition)
                    operands[key, j] = ops
            bodies[key] = (boundary, tuple(encoded))
    return bodies, limits, transfers, operands, roles


def compare_placement(writer, built, functions, order, fragments, original_targets, native, placement, md):
    bodies, limits, transfers, operands, roles = native
    records = [ProfiledFunction(ORIGINAL_BASE + rva, i, functions[rva].count, functions[rva].profile_quality)
               for i, rva in enumerate(order)]
    writer.put(FRAGMENT_MODE, 'I', 1)
    writer.emit(writer.seed_functions(records), (), True)
    physical, warnings = writer.flatten({ORIGINAL_BASE + r: tuple(fragments[r][label] for label in f.layout)
                                        for r, f in functions.items()})
    assert not warnings and set(physical) == set(bodies)
    capacity = sum(16 + 15 * len(rows) for _, rows in bodies.values())
    records = writer.prepare_output(physical, bodies, rebase=0, capacity=capacity, optional_alignments=limits)
    source_base = LAYOUT_BASE - placement
    queue = writer.stage_fixups(physical, records, transfers, original_targets, source_base, operands)
    arena = writer.reserve(0x40000)
    writer.put(MC_CONTEXT + 0xE8, '2Q', arena, arena + 0x40000)
    writer.append_output()
    lo, hi = writer.get(WRITER + 0x20, '2Q')
    raw = bytes(writer.machine.mem_read(lo, hi - lo))
    assert raw == built.image.unrelocated
    local, original = writer.resolve_written_fixups(queue, built.image.relocations, built.original_relocations, source_base)
    descriptors = writer.read_tree(writer.get(CONTROLLER + 0x358, 'Q')[0])
    native_code, blocks, fields = bytearray(raw), [], Counter()
    positions = {key: writer.get(records[1][b] + 0x18, 'Q')[0] for key, b in zip(physical, records[0], strict=True)}
    last = 0
    for key, block in zip(physical, records[0], strict=True):
        address, ordinal = key
        rva = address - ORIGINAL_BASE
        label = functions[rva].layout[ordinal]
        pos = positions[key]
        assert pos == built.image.positions[rva, label] and pos >= last
        gap, at = pos - last, pos
        start, end = writer.get(block, '2Q')
        for j, inst in enumerate(range(start, end, 32)):
            pointer, size = writer.get(descriptors[inst] + 0x10, '2Q')
            code = bytes(writer.machine.mem_read(pointer, size))
            native_code[at:at + size] = code
            if (key, j) in transfers:
                dest = transfers[key, j][0]
                external = isinstance(dest, int)
                target = source_base + dest if external else LAYOUT_BASE + positions[dest]
                role = roles[key, j]
                asm, = md.disasm(code, LAYOUT_BASE + at)
                assert asm.size == size
                effective = asm.address + asm.size + asm.disp if role == 'data' else asm.operands[0].imm
                assert effective == target
                fields[('original_' if external else 'local_') + role] += 1
            at += size
        last = at
        blocks.append(dict(function=rva, label=label, fragment=fragments[rva][label], offset=pos, size=at - pos,
                           padding=gap, boundary=bodies[key][0], padding_limit=limits[key]))
    portable = bytearray(built.image.code)
    assert apply_runtime_relocations(portable, (), built.original_relocations, source_base, LAYOUT_BASE)
    assert len(portable) == last == len(native_code) and portable == native_code
    assert sum(fields.values()) == len(local) + len(original)
    layout = dict(blocks=blocks, local_fixups=local, original_fixups=original, targets=fields,
                  branch_width_changes=len(writer.changes), layout_iterations=writer.iterations,
                  unrelocated_sha256=hashlib.sha256(raw).hexdigest())
    linked = dict(placement_rva=placement, size=last, linked_sha256=hashlib.sha256(native_code).hexdigest())
    return layout, linked, bytes(native_code)


def compare(image, tool, *, after_section=None, profiles=None):
    """Link each retained module using its native block counts and successor weights.

    The default input replays the archived three-routine interval experiment.
    A supplied sequence uses the same optimization passes and native/portable
    byte comparisons with the function records for that input.
    """
    sites = load_sites(image)
    data_opcodes = {s['opcode'] for s in sites.values()}
    prior = json.loads((EVIDENCE / 'retained-final-layout.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    cases = []

    def link(probe, owners, ordered, fragments, symbols, case):
        functions, fixed = portable_input(ordered, fragments, sites, tool)
        order = tuple(f['rva'] for f in case['functions'])
        alignments = {(f['rva'], r['block']): (r['boundary'], r['padding_limit'])
                      for f in case['functions'] for r in f['alignment_requests']}
        labels = {rva: {label: label for label in f.layout} for rva, f in functions.items()}
        originals = {rva: rva for rva in symbols if rva not in functions}
        originals.update({s['target_rva']: s['target_rva'] for f in functions.values() for b in f.blocks
                          for row in b.code if (s := sites.get(row.location)) is not None})
        native = native_bodies(image, probe, owners, symbols, sites)
        shared, placements = None, []
        for placement in (0x700000, 0x3000000):
            built = emit_guarded_split_call_image(functions, order, {r: DirectTarget(r) for r in order},
                                                  lambda inst: fixed[encoding_key(inst)], fragments=fragments,
                                                  block_symbols=labels, block_alignments=alignments,
                                                  source_rvas=originals, translated_rva=placement)
            writer = RegionWriter(image, probe.opcodes, data_opcodes)
            layout, linked, code = compare_placement(writer, built, functions, order, fragments, originals, native, placement, md)
            if shared is None:
                shared = layout
            else:
                assert layout == shared
            placements.append(linked)
            if after_section is not None:
                after_section(case['eighths'], placement, code, functions, layout['blocks'])
        cases.append(dict(eighths=case['eighths'], function_order=order, **shared, placements=placements))

    observed = finish_region(image, tool, after_layout=link, profiles=profiles)
    if profiles is None:
        assert json.loads(json.dumps(observed)) == prior
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['Original post-alignment MC instructions in the five retained modules; source data symbols from checkpoint 606',
                       'Native encoder, module writer, iterative branch sizing, padding, original-image and local fixups',
                       'Complete code section bytes and disassembled effective branch, call and data targets at two supplied placements',
                       'Code sections only; PE container, unwind tables and execution of the complete translated modules are separate'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as tmp:
        result = compare(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
