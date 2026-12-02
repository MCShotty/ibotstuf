"""Link both packaged ExtTSP scoring functions in measured layouts and execute the complete pair."""

import argparse
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_call_promotion import RIP
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, normalize_decoded_function
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, jump_score
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_module import DirectTarget
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_ext_tsp_score import OPTIONS
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import CONTROLLER, ORIGINAL_BASE, WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_packaged_profiled_scopes import PackagedLayout, read_source
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, MASK, ScoreTrace, bind_load, bits, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END, CallerTrace
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_shortening import INST
from .llvm19_mc import build_encoder


def read_literals(image, blocks_by_rva, solver, parameters):
    base = image.OPTIONAL_HEADER.ImageBase
    sites, contents = {}, {}
    options = {opt.address: (name, 'I' if opt.initializer == opt.store else 'd') for name, opt in OPTIONS.items()}
    for blocks in blocks_by_rva.values():
        for block in blocks:
            for row in block.rows:
                inst = row.instruction
                if (REGISTER, RIP) not in inst.operands:
                    continue
                assert inst.opcode in ('LEA64r', 'MOV32rm', 'MOVSDrm') and inst.operands[1] == (REGISTER, RIP)
                assert inst.operands[4][0] == IMMEDIATE
                target = row.address - base + row.size + inst.operands[4][1]
                sites[row.address] = (target, row.size - 4)
                if target in options:
                    name, fmt = options[target]
                    expected = struct.pack('<' + fmt, getattr(parameters, name))
                    contents[target] = bytes(solver.machine.mem_read(target, len(expected)))
                    assert contents[target] == expected
                else:
                    contents[target] = image.get_data(target, 8)
                    assert contents[target] == struct.pack('<d', 1.0)
    assert len(sites) == len(contents) == 9
    return sites, contents


def decoded_function(blocks, rva, base, order, visits, arcs, sites):
    decoded, fixed = [], []
    for block in blocks:
        code = []
        for row in block.rows:
            inst = row.instruction
            target = row.direct_target()
            if target is not None:
                ops = ((SYMBOL, target - base), *inst.operands[1:])
                if target == block.tail_target:
                    ops += ((MARKER, 0), (IMMEDIATE, TAIL_CALL))
                inst = inst._replace(operands=ops)
            elif row.address in sites:
                fixed.append(bind_load(inst, (IMMEDIATE, 0)))
                inst = bind_load(inst, (SYMBOL, sites[row.address][0]))
            else:
                fixed.append(inst)
            code.append(inst)
        if len(block.successors) == 2:
            kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)
        elif block.successors:
            kinds = (EdgeKind.JUMP if code[-1].opcode.startswith('JMP_') else EdgeKind.FALLTHROUGH,)
        else:
            kinds = ()
        edges = tuple(Edge(rva + dst, kind, arcs[block.offset, dst], 0)
                      for dst, kind in zip(block.successors, kinds, strict=True))
        decoded.append(DecodedBlock(rva + block.offset, tuple(code), visits[block.offset], edges))
    return DecodedFunction(rva, tuple(decoded), tuple(rva + n for n in order), visits[0]), fixed


def prepare_function(layout, blocks, rva, base, visits, edges, sites):
    order = layout.choose(blocks, base + rva, visits, edges, 1.0)
    owned = layout.pointer_vector(layout.caller + 0x3e0)
    graph, survivors, alignments, removed = layout.repair_and_align(layout.describe_graph(owned, ()))
    assert not removed and tuple(blocks[i].offset for i in survivors) == order
    assert all(a == (1, 0) for a in alignments)
    fn, fixed = decoded_function(blocks, rva, base, order, visits, edges, sites)
    fn = normalize_decoded_function(fix_guarded_branches(fn))
    assert tuple(label - rva for label in fn.layout) == order
    return fn, graph, fixed


def native_section(writer, encoder, opcodes, graphs, order, sites, source_rvas, placement, built, *,
                   fragment_tags=None, expected_tails=2):
    writer.cursor, writer.allocations = HEAP, {}
    writer.put(FRAGMENT_MODE, 'I', 1)
    functions = [ProfiledFunction(ORIGINAL_BASE + addr, index, 100, 1.0) for index, addr in enumerate(order)]
    writer.emit(writer.seed_functions(functions), (), True)
    tags = fragment_tags if fragment_tags is not None else {addr: (0,) * len(graphs[addr]) for addr in order}
    layout, warnings = writer.flatten({ORIGINAL_BASE + addr: tags[addr] for addr in order})
    assert not warnings
    if fragment_tags is None:
        assert layout == tuple((ORIGINAL_BASE + addr, b) for addr in order for b in range(len(graphs[addr])))
    bodies, transfers, operands, tails = {}, {}, {}, []
    for key in layout:
        address, index = key
        encoded_rows = []
        for j, row in enumerate(graphs[address - ORIGINAL_BASE][index][1]):
            opcode, ops = opcodes[row.opcode], row.operands
            key_row = key, j
            target = condition = None
            if row.opcode.startswith(('JMP_', 'JCC_')):
                symbol = ops[0][1]
                if isinstance(symbol, tuple):
                    assert symbol == ('source', 0) and (IMMEDIATE, TAIL_CALL) in ops
                    target = (ORIGINAL_BASE + CHILD, 0)
                    tails.append(key_row)
                else:
                    target = (address, symbol)
                if row.opcode.startswith('JCC_'):
                    condition = ops[1][1]
                ops = ((SYMBOL, EXPRESSION), *ops[1:])
            elif row.location in sites:
                target = sites[row.location][0]
                ops = (*ops[:4], (SYMBOL, EXPRESSION), *ops[5:])
            encoder.set_instruction(opcode, ops)
            encoder.put(INST + 4, 'I', row.flags)
            encoded, fixup = encoder.encode()
            assert (fixup is None) == (target is None)
            if target is not None:
                transfers[key_row] = (target, opcode, encoded, fixup, condition)
                operands[key_row] = ops
            encoded_rows.append((opcode, encoded))
        bodies[key] = (1, tuple(encoded_rows))
    assert len(tails) == expected_tails
    records = writer.prepare_output(layout, bodies, rebase=0, capacity=0x400)
    original_base = LAYOUT_BASE - placement
    queue = writer.stage_fixups(layout, records, transfers, source_rvas, original_base, operands)
    writer.append_output()
    first, last = writer.get(WRITER + 0x20, '2Q')
    assert bytes(writer.machine.mem_read(first, last - first)) == built.image.unrelocated
    writer.resolve_written_fixups(queue, built.image.relocations, built.original_relocations, original_base)
    native, tail_jumps = bytearray(), []
    descriptors = writer.read_tree(writer.get(CONTROLLER + 0x358, 'Q')[0])
    for key, block in zip(layout, records[0], strict=True):
        start, end = writer.get(block, '2Q')
        assert writer.get(records[1][block] + 0x18, 'Q') == (len(native),)
        for j, inst in enumerate(range(start, end, 32)):
            ptr, length = writer.get(descriptors[inst] + 0x10, '2Q')
            code = bytes(writer.machine.mem_read(ptr, length))
            if (key, j) in tails:
                displacement = int.from_bytes(code[1:], 'little', signed=True)
                assert code[0] in (0xeb, 0xe9)
                extent = CHILD if fragment_tags is None else (CHILD, 0)
                assert len(native) + len(code) + displacement == built.image.extents[extent][0]
                tail_jumps.append([len(native), code.hex()])
            native.extend(code)
    portable = bytearray(built.image.code)
    assert apply_runtime_relocations(portable, (), built.original_relocations, original_base, LAYOUT_BASE)
    assert portable == native
    return hashlib.sha256(native).hexdigest(), tail_jumps


def hardware(directory, images, literals, cases):
    assembly = ['.text']
    for name, (code, entry, fields) in images.items():
        assembly.append('.p2align 4')
        cursor = 0
        for at in sorted({entry, len(code), *fields}):
            assert at >= cursor
            if at > cursor:
                assembly.append('.byte ' + ','.join(map(str, code[cursor:at])))
            cursor = at
            if at == entry:
                assembly.append(name + ':')
            if at in fields:
                assembly.append(f'.long constant_{fields[at]:x} - . - 4')
                cursor += 4
    assembly.append('.section .rodata')
    for rva, value in sorted(literals.items()):
        assembly.extend(('.balign 8', f'constant_{rva:x}:', '.byte ' + ','.join(map(str, value))))
    assembly.extend(('.balign 8', '.global scoring_count', 'scoring_count:', f'.quad {len(images)}',
                     '.section .data.rel.ro.local,"aw"', '.balign 8', '.global scoring_functions', 'scoring_functions:'))
    assembly.extend('.quad ' + name for name in images)
    assembly.append('.section .note.GNU-stack,"",@progbits')
    source, program = directory / 'scores.S', directory / 'check-scoring'
    source.write_text('\n'.join(assembly) + '\n')
    subprocess.run(['cc', '-O2', source, Path(__file__).with_name('check_linked_scoring_pair.c'), '-o', program], check=True)
    inputs = ''.join(' '.join(map(str, row)) + '\n' for row in cases)
    checked = int(subprocess.check_output([program], input=inputs, text=True))
    assert checked == len(images) * len(cases)
    return dict(evaluations=checked, compared_layouts=len(images), input_result_sha256=hashlib.sha256(inputs.encode()).hexdigest())


def boundary_cases(parameters):
    forward, backward = parameters.forward_distance, parameters.backward_distance
    deltas = (0, 1, -1, forward - 1, forward, forward + 1, 1 - backward, -backward, -backward - 1)
    rows = []
    for src, length, delta, count, condition in product(
            (0, 0x1000, MASK - 2), (1, 5), deltas, (0, 42, (1 << 63) + 1), (0, 1)):
        args = (src, length, (src + length + delta) & MASK, count, condition)
        rows.append((*args, bits(jump_score(*args, parameters))))
    return rows


def compare(image, tool, directory):
    base = image.OPTIONAL_HEADER.ImageBase
    layout, encoder, solver = PackagedLayout(image), EmissionProbe(image), ExtTSPLayoutProbe(image)
    source = {start: read_source(image, start, end, (), tool, layout.opcodes, external_entries={CHILD})[0]
              for start, end in ((CHILD, CHILD_END), (BEGIN, END))}
    caller, child = CallerTrace(image, source[BEGIN]), ScoreTrace(source[CHILD])
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=BEGIN, end=END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=CHILD, end=CHILD_END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, child.observe, begin=CHILD, end=CHILD_END - 1)
    receipt = json.loads((EVIDENCE / 'profiled-tail-layout.json').read_bytes())
    workloads = {w['taken_eighths']: w for w in receipt['workloads']}
    profiles, measured = {}, []
    for eighths in solver_workloads(image, solver):
        expected = workloads[eighths]
        assert caller.args is None and len(caller.calls) == expected['caller_entries']
        digest = hashlib.sha256(b''.join(struct.pack('<6Q', *row) for row in caller.calls)).hexdigest()
        assert digest == expected['input_result_sha256']
        profiles.setdefault(tuple(expected['order']), (caller.visits.copy(), caller.edges.copy(), eighths))
        measured.extend(caller.calls)
        caller.clear()
    assert len(measured) == receipt['total_entries'] and len(child.calls) == len(measured) - receipt['direct_returns']
    sites, literals = read_literals(image, source, solver, DEFAULT_PARAMETERS)
    original_fields = {pc - base - CHILD + field: target for pc, (target, field) in sites.items()}
    raw = image.get_data(CHILD, END - CHILD)
    images = {'packaged_pair': (raw, BEGIN - CHILD, original_fields)}
    prepared_child = prepare_function(layout, source[CHILD], CHILD, base, child.visits, child.arcs, sites)
    options = ('LEA64r', 'MOV32rm', 'MOVSDrm')
    writer = ModuleRelocationWriter(image, layout.opcodes['CALL64pcrel32'], extra_opcodes=[layout.opcodes[n] for n in options])
    variants = []
    source_rvas = {target: target for target in literals}
    for expected_order, (visits, arcs, eighths) in profiles.items():
        prepared = {CHILD: prepared_child, BEGIN: prepare_function(layout, source[BEGIN], BEGIN, base, visits, arcs, sites)}
        functions = {addr: f for addr, (f, _, _) in prepared.items()}
        graphs = {addr: graph for addr, (_, graph, _) in prepared.items()}
        assert tuple(n - BEGIN for n in functions[BEGIN].layout) == expected_order
        fixed = encode_fixed_rows([row for _, _, rows in prepared.values() for row in rows], tool)
        block_symbols = {addr: {label: label for label in f.layout} for addr, f in functions.items()}
        for order in ((BEGIN, CHILD), (CHILD, BEGIN)):
            placement = 0x700000 if order[0] == BEGIN else 0x2000000
            built = emit_guarded_call_image(functions, order, {CHILD: DirectTarget(CHILD)}, lambda r: fixed[encoding_key(r)],
                                           alignment=1, block_symbols=block_symbols, source_rvas=source_rvas,
                                           original_address_tag=None, translated_rva=placement)
            linked, tails = native_section(writer, encoder, layout.opcodes, graphs, order, sites, source_rvas, placement, built)
            fields = {row[5]: row[3] for row in built.original_relocations}
            assert set(fields.values()) == set(literals) and len(fields) == 9
            images[f'pair_{len(variants)}'] = (built.image.code, built.image.extents[BEGIN][0], fields)
            variants.append(dict(profile_eighths=eighths, caller_block_offsets=expected_order,
                                 function_rvas=order, placement=placement, section_bytes=len(built.image.code),
                                 native_linked_sha256=linked, tail_jumps=tails, layout_relocations=built.image.relocations,
                                 data_relocations=built.original_relocations))
    controls = boundary_cases(DEFAULT_PARAMETERS)
    default_host = hardware(directory, images, literals, measured + controls)
    custom = replace(DEFAULT_PARAMETERS, fallthrough_weight_cond=1.25, fallthrough_weight_uncond=1.5,
                     forward_weight_cond=0.125, forward_weight_uncond=0.25, backward_weight_cond=0.5,
                     backward_weight_uncond=0.75, forward_distance=7, backward_distance=11)
    solver.set_options(custom)
    custom_sites, custom_literals = read_literals(image, source, solver, custom)
    assert sites == custom_sites
    replayed = [(*row[:-1], bits(jump_score(*row[:-1], custom))) for row in measured]
    custom_host = hardware(directory, images, custom_literals, replayed + boundary_cases(custom))
    return dict(sha256=REFERENCE_SHA256, combined_source_sha256=hashlib.sha256(raw).hexdigest(),
                measured_calls=len(measured), boundary_cases=len(controls), variants=variants,
                literal_values=[dict(rva=rva, default=data.hex(), distinct_weights=custom_literals[rva].hex())
                                for rva, data in sorted(literals.items())],
                host=dict(default=default_host, distinct_weights=custom_host,
                          changed_measured_results=sum(a[-1] != b[-1] for a, b in zip(measured, replayed, strict=True))),
                scope=['Packaged scoring functions with measured block layouts and two sets of scoring parameters',
                       'Two supplied function orders and section placements',
                       'Default Intel branch repair, native writer fixups and independent LLVM-based portable section',
                       'Windows x64 calling convention on Linux x86-64 hardware with read-only copies of the nine data values'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(directory), directory)
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
