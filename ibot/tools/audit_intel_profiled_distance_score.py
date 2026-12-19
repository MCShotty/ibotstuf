"""Measure an original numerical helper inside ExtTSP and execute its profile-selected layout."""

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
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn import x86_const as x86

from ibot.reference.block_order import ExtTSPInputs
from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction, normalize_decoded_function
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_ext_tsp_layout import DEFAULT_PARAMETERS, ExtTSPLayoutProbe
from .audit_intel_ext_tsp_score import RANGES
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_inline_late_cfg import encode_inputs
from .audit_intel_packaged_profiled_scopes import PackagedLayout, read_source
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_shortening import INST, SYMBOL
from .llvm19_mc import build_encoder


BEGIN, END = RANGES['decay_jump_weight_with_distance']
EVIDENCE = Path(__file__).resolve().parents[1] / 'evidence/intel-1.0.10072.1125'
MASK = (1 << 64) - 1


def bits(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]


def expected_result(args):
    distance, limit, count, weight_bits = args
    weight, = struct.unpack('<d', struct.pack('<Q', weight_bits))
    if distance > limit:
        return bits(0.0)
    return bits(((1.0 - float(distance) / float(limit)) * weight) * float(count))


class ScoreTrace:
    def __init__(self, blocks):
        self.heads = {b.offset for b in blocks}
        self.returns = {row.address - blocks[0].rows[0].address for b in blocks for row in b.rows
                        if row.instruction.opcode == 'RET64'}
        self.visits, self.arcs, self.calls = Counter(), Counter(), []
        self.pending, self.previous = None, None

    def observe(self, vm, pc, size, user_data):
        offset = pc - BEGIN
        if offset == 0:
            assert self.pending is None
            regs = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_XMM3)
            self.pending = tuple(vm.reg_read(reg) & MASK for reg in regs)
            self.previous = None
        assert self.pending is not None
        if offset in self.heads:
            self.visits[offset] += 1
            if self.previous is not None:
                self.arcs[self.previous, offset] += 1
            self.previous = offset
        if offset in self.returns:
            value = vm.reg_read(x86.UC_X86_REG_XMM0) & MASK
            assert value == expected_result(self.pending)
            self.calls.append((*self.pending, value))
            self.pending = None


def solver_inputs(image):
    previous = json.loads((EVIDENCE / 'packaged-profiled-scopes.json').read_bytes())
    source = previous['source']
    raw = image.get_data(source['begin_rva'], source['end_rva'] - source['begin_rva'])
    assert previous['sha256'] == REFERENCE_SHA256 and hashlib.sha256(raw).hexdigest() == source['sha256']
    heads = source['block_offsets']
    for case in previous['cases']:
        if case['quality'] != 1.0:
            continue
        jumps = tuple((i, heads.index(dst), count) for i, edges in enumerate(source['successors'])
                      for dst, count in zip(edges, case['edge_counts'][i], strict=True))
        inputs = ExtTSPInputs(tuple(source['block_sizes']), tuple(case['block_visits']), jumps)
        yield case['taken_eighths'], inputs, tuple(heads.index(label) for label in case['order'])


def solver_workloads(image, solver):
    for eighths, inputs, expected in solver_inputs(image):
        layout = solver.order(inputs, DEFAULT_PARAMETERS)
        assert tuple(layout.order) == expected
        yield eighths


def measure(image, blocks):
    trace, solver = ScoreTrace(blocks), ExtTSPLayoutProbe(image)
    solver.machine.hook_add(UC_HOOK_CODE, trace.observe, begin=BEGIN, end=END - 1)
    workloads, start = [], 0
    for eighths in solver_workloads(image, solver):
        assert trace.pending is None
        workloads.append(dict(taken_eighths=eighths, observed_calls=len(trace.calls) - start))
        start = len(trace.calls)
    assert trace.visits[0] == len(trace.calls) and trace.arcs.keys() <= {(b.offset, s) for b in blocks for s in b.successors}
    return trace, workloads


def native_parts(image, layout, blocks, order):
    owned = layout.pointer_vector(layout.caller + 0x3e0)
    graph, survivors, alignments, removed = layout.repair_and_align(layout.describe_graph(owned, ()))
    assert tuple(blocks[i].offset for i in survivors) == order and not removed
    assert all(a == (1, 0) for a in alignments)
    prefixes, branches, _ = encode_inputs(graph, EmissionProbe(image), layout.opcodes)
    fixed, _, positions = BranchFixupProbe(image).fix_branches(branches, prefix=0, fragment_offset=0)
    code, fixups = bytearray(), iter(fixed)
    unconditional = []
    for i, (prefix, block, (size, start, _)) in enumerate(zip(prefixes, branches, positions, strict=True)):
        assert start == len(code)
        code.extend(prefix)
        assert len(block.branches) <= 1
        for branch in block.branches:
            machine_code, address, target, _, kind = next(fixups)
            assert address == LAYOUT_BASE + len(code) and target == LAYOUT_BASE + positions[branch.target][1]
            if kind == 1:
                unconditional.append(order[i])
            code.extend(machine_code)
        assert len(code) == start + size
    assert next(fixups, None) is None
    return bytes(code), unconditional


def bind_load(inst, value):
    return inst._replace(operands=(*inst.operands[:4], value, *inst.operands[5:]))


def portable_image(blocks, order, trace, origin, load_address, tool):
    result, fixed = [], []
    for block in blocks:
        code = []
        for row in block.rows:
            inst = row.instruction
            dst = row.direct_target()
            if dst is not None:
                inst = inst._replace(operands=((SYMBOL, dst - origin), *inst.operands[1:]))
            elif row.address == load_address:
                fixed.append(bind_load(inst, (2, 0)))
                inst = bind_load(inst, (SYMBOL, load_address))
            else:
                fixed.append(inst)
            code.append(inst)
        if len(block.successors) == 2:
            kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)
        elif block.successors:
            kinds = (EdgeKind.JUMP if code[-1].opcode.startswith('JMP_') else EdgeKind.FALLTHROUGH,)
        else:
            kinds = ()
        edges = tuple(Edge(dst, kind, trace.arcs[block.offset, dst], 0)
                      for dst, kind in zip(block.successors, kinds, strict=True))
        result.append(DecodedBlock(block.offset, tuple(code), trace.visits[block.offset], edges))
    function = normalize_decoded_function(fix_guarded_branches(DecodedFunction(0, tuple(result), order, trace.visits[0])))
    encoded = encode_fixed_rows(fixed, tool)
    load, = (r for b in blocks for r in b.rows if r.address == load_address)
    target_rva = load.address + load.size + load.instruction.operands[4][1] - (origin - BEGIN)
    return emit_guarded_call_image({BEGIN: function}, (BEGIN,), {}, lambda r: encoded[encoding_key(r)],
                                   block_symbols={BEGIN: {h: h for h in order}}, source_rvas={load_address: target_rva},
                                   original_address_tag=None)


def data_read(code, address):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    decoded = tuple(md.disasm(code, address))
    loads = [(i, operand.mem.disp) for i in decoded for operand in i.operands
             if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP]
    assert sum(i.size for i in decoded) == len(code) and len(loads) == 1
    insn, disp = loads[0]
    assert insn.mnemonic == 'movsd' and insn.disp_size == 4 and insn.disp_offset + 4 == insn.size
    return insn.address - address, insn.disp_offset, insn.address + insn.size + disp


def native_load(encoder, opcodes, inst, target, address):
    symbolic = bind_load(inst, (SYMBOL, EXPRESSION))
    encoder.set_instruction(opcodes[inst.opcode], symbolic.operands)
    encoder.put(INST + 4, 'I', inst.flags)
    raw, fixup = encoder.encode()
    assert fixup.addend == -4 and fixup.offset == len(raw) - 4
    return encoder.apply_fixup(target - address - fixup.offset + fixup.addend), fixup


def load_controls(encoder, opcodes, tool):
    # Integer and scalar SSE loads using the same RIP-relative memory operand.
    raw = bytes.fromhex('8a0500000000 668b0500000000 8b0500000000 488b0500000000 f30f100500000000 f20f100500000000')
    rows = decode_source(tool, raw, 0)
    encoded = encode_fixed_rows([r.instruction for r in rows], tool)
    result = {}
    for row in rows:
        inst = bind_load(row.instruction, (SYMBOL, 1))
        fn = DecodedFunction(0, (DecodedBlock(0, (inst,), 1),), (0,), 1)
        built = emit_guarded_call_image({0: fn}, (0,), {}, lambda r: encoded[encoding_key(r)], source_rvas={1: 0x2000},
                                        original_address_tag=None)
        for placed in (0x1000, 0x3000):
            target = 0x2000
            actual, fixup = native_load(encoder, opcodes, inst, target, placed)
            code = bytearray(built.image.code)
            assert apply_runtime_relocations(code, (), built.original_relocations, 0, placed) and code == actual
            assert built.original_relocations == ((1, 0, 1, target, 0, fixup.offset, 4),)
        result[inst.opcode] = built.original_relocations[0]
    return result


def count_jumps(code, start, literal, calls):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    stack, stop = 0x100000, 0x200000
    for page in (start & -4096, literal & -4096, stack, stop):
        machine.mem_map(page, 4096)
    machine.mem_write(start, code)
    machine.mem_write(literal, struct.pack('<d', 1.0))
    machine.mem_write(stack + 0x808, struct.pack('<Q', stop))
    counts = Counter()

    def visit(vm, pc, size, user_data):
        counts[pc - start] += 1

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for insn in decoder.disasm(code, start):
        if insn.mnemonic == 'jmp':
            machine.hook_add(UC_HOOK_CODE, visit, begin=insn.address, end=insn.address)
    regs = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_XMM3, x86.UC_X86_REG_RSP)
    for distance, limit, count, weight, expected in calls:
        for reg, value in zip(regs, (distance, limit, count, weight, stack + 0x808), strict=True):
            machine.reg_write(reg, value)
        machine.emu_start(start, stop, count=128)
        assert machine.reg_read(x86.UC_X86_REG_RIP) == stop
        assert machine.reg_read(x86.UC_X86_REG_XMM0) & MASK == expected
    return sum(counts.values())


def host_compare(directory, images, cases):
    assembly = ['.text']
    for name, (code, field) in images.items():
        assembly.extend(('.balign 16', '.globl ' + name, name + ':',
                         '.byte ' + ','.join(map(str, code[:field])), '.long scalar_one - . - 4',
                         '.byte ' + ','.join(map(str, code[field + 4:]))))
    assembly.extend(('.section .rodata', '.balign 8', 'scalar_one:', '.quad 0x3ff0000000000000',
                     '.section .note.GNU-stack,"",@progbits'))
    asm = directory / 'score.S'
    asm.write_text('\n'.join(assembly) + '\n')
    runner = directory / 'scores'
    subprocess.run(['cc', '-O2', asm, Path(__file__).with_name('check_packaged_distance.c'), '-o', runner], check=True)
    inputs = ''.join(' '.join(map(str, case)) + '\n' for case in cases)
    count = subprocess.check_output([runner], input=inputs, text=True)
    assert int(count) == len(cases)
    return hashlib.sha256(inputs.encode('ascii')).hexdigest()


def compare(image, tool, directory):
    base = image.OPTIONAL_HEADER.ImageBase
    native = PackagedLayout(image)
    blocks, source = read_source(image, BEGIN, END, (), tool, native.opcodes)
    trace, workloads = measure(image, blocks)
    order = native.choose(blocks, base + BEGIN, trace.visits, trace.arcs, 1.0)
    intel, jmp_blocks = native_parts(image, native, blocks, order)
    original = image.get_data(BEGIN, END - BEGIN)
    old_start, old_disp, old_target = data_read(original, base + BEGIN)
    assert image.get_data(old_target - base, 8) == struct.pack('<d', 1.0)
    literal = base + BEGIN + old_start
    built = portable_image(blocks, order, trace, base + BEGIN, literal, tool)
    start, disp, _ = data_read(intel, 0)
    inst, = (r.instruction for b in blocks for r in b.rows if r.address == literal)
    encoder = EmissionProbe(image)
    expected_ref = (1, 0, 1, old_target - base, start, start + disp, 4)
    assert built.original_relocations == (expected_ref,)
    placements = []
    for rva in (0x700000, 0x2000000):
        pc = base + rva
        actual, _ = native_load(encoder, native.opcodes, inst, old_target, pc + start)
        linked = intel[:start] + actual + intel[start + len(actual):]
        output = bytearray(built.image.code)
        assert apply_runtime_relocations(output, (), built.original_relocations, base, pc)
        assert output == linked and data_read(linked, pc) == (start, disp, old_target)
        placements.append(dict(rva=rva, linked_sha256=hashlib.sha256(linked).hexdigest()))
    original_jumps = sum(trace.visits[b.offset] for b in blocks if b.rows[-1].instruction.opcode.startswith('JMP_'))
    selected_jumps = sum(trace.visits[h] for h in jmp_blocks)
    assert count_jumps(original, base + BEGIN, old_target, trace.calls) == original_jumps
    assert count_jumps(linked, pc, old_target, trace.calls) == selected_jumps
    controls = [(*args, expected_result(args)) for args in product(
        (0, 1, 127, 512, (1 << 63) - 1, 1 << 63, MASK), (128, 1024, 1 << 63, MASK),
        (0, 1, 97, (1 << 63) + 1, MASK), (bits(0.1), bits(1.0)))]
    digest = host_compare(directory, {'original_score': (original, old_start + old_disp),
                                      'reordered_score': (built.image.code, start + disp)}, trace.calls + controls)
    return dict(sha256=REFERENCE_SHA256, source=source, workloads=workloads, measured_calls=len(trace.calls),
                unique_measured_calls=len(set(trace.calls)), block_offsets=[b.offset for b in blocks], order=order,
                measured_block_visits=[trace.visits[b.offset] for b in blocks],
                measured_edges=[[a, b, count] for (a, b), count in sorted(trace.arcs.items())],
                executed_unconditional_jumps=dict(source=original_jumps, selected=selected_jumps),
                emitted_bytes=len(intel), literal_relocation=expected_ref, local_branches=len(built.image.relocations),
                placements=placements, scalar_load_controls=load_controls(encoder, native.opcodes, tool),
                host=dict(measured_call_pairs=len(trace.calls), extra_numeric_pairs=len(controls), input_output_sha256=digest),
                scope=['Counts observed during five executions of the packaged ExtTSP solver with checkpoint 585 inputs',
                       'Original and reordered arithmetic executed on x86-64 with the Windows calling convention',
                       'Unconditional jumps counted during instruction replay and independently checked from block visits'])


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
