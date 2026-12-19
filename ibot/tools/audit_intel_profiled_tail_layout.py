"""Follow measured tail calls through block ordering, repair and the section writer."""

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
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, jump_score
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.inline_module import DirectTarget
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.x86_relaxation import layout_uses_short_branch
from ibot.reference.x86_shortening import Instruction
from .audit_intel_branch_fixup import ASSEMBLER, CHECK_QUEUE
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_ext_tsp_score import RANGES
from .audit_intel_function_data_emission import LAYOUT_BASE
from .audit_intel_function_emission_order import CONTROLLER, ORIGINAL_BASE, WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_module_writer_extents import instructions
from .audit_intel_module_writer_layout import FRAGMENT_MODE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_packaged_profiled_scopes import PackagedLayout, read_source
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, MASK, bits, solver_workloads
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .llvm19_mc import build_encoder


BEGIN, END = RANGES['select_jump_direction_and_weight']
CHILD, CHILD_END = RANGES['decay_jump_weight_with_distance']
TAIL_OPERANDS = ((SYMBOL, EXPRESSION), (MARKER, 0), (IMMEDIATE, TAIL_CALL))
ARGUMENT_REGISTERS = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)
RVA_RANGE_DIAGNOSTIC = 0x11f048


class CallerTrace:
    def __init__(self, image, blocks):
        base = image.OPTIONAL_HEADER.ImageBase
        self.heads = {BEGIN + b.offset for b in blocks}
        self.tail_sites = {b.rows[-1].address - base for b in blocks if b.tail_target == base + CHILD}
        self.direct_returns = {r.address - base for b in blocks for r in b.rows if r.instruction.opcode == 'RET64'}
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.child_returns = {r.address for r in md.disasm(image.get_data(CHILD, CHILD_END - CHILD), CHILD)
                              if r.mnemonic == 'ret'}
        assert self.tail_sites and self.direct_returns and self.child_returns
        self.args = self.previous = self.tail_site = None
        self.clear()

    def clear(self):
        assert self.args is None
        self.visits, self.edges, self.tail_counts = Counter(), Counter(), Counter()
        self.calls = []

    def observe(self, vm, pc, size, user_data):
        if pc == BEGIN:
            assert self.args is None
            sp = vm.reg_read(x86.UC_X86_REG_RSP)
            self.args = (*[vm.reg_read(reg) for reg in ARGUMENT_REGISTERS], vm.mem_read(sp + 0x28, 1)[0])
            self.previous = self.tail_site = None
        assert self.args is not None
        if pc in self.heads:
            offset = pc - BEGIN
            self.visits[offset] += 1
            if self.previous is not None:
                self.edges[self.previous, offset] += 1
            self.previous = offset
        if pc in self.tail_sites:
            assert self.tail_site is None
            self.tail_site = pc
            self.tail_counts[pc - BEGIN] += 1
        if pc == CHILD:
            assert self.tail_site is not None
            src, length, dst, count, conditional = self.args
            end = (src + length) & MASK
            assert end != dst
            forward = end < dst
            limit = DEFAULT_PARAMETERS.forward_distance if forward else DEFAULT_PARAMETERS.backward_distance
            direction = 'forward' if forward else 'backward'
            weight = getattr(DEFAULT_PARAMETERS, f'{direction}_weight_' + ('cond' if conditional else 'uncond'))
            regs = (*ARGUMENT_REGISTERS[:3], x86.UC_X86_REG_XMM3)
            assert tuple(vm.reg_read(reg) & MASK for reg in regs) == (abs(end - dst), limit, count, bits(weight))
        if pc in self.direct_returns or pc in self.child_returns:
            assert (pc in self.direct_returns) == (self.tail_site is None)
            result = vm.reg_read(x86.UC_X86_REG_XMM0) & MASK
            assert result == bits(jump_score(*self.args))
            self.calls.append((*self.args, result))
            self.args = None


def measure(image, layout, blocks):
    origin = image.OPTIONAL_HEADER.ImageBase + BEGIN
    trace, solver = CallerTrace(image, blocks), ExtTSPLayoutProbe(image)
    for lo, hi in ((BEGIN, END), (CHILD, CHILD_END)):
        solver.machine.hook_add(UC_HOOK_CODE, trace.observe, begin=lo, end=hi - 1)
    previous = json.loads((EVIDENCE / 'profiled-distance-score.json').read_bytes())
    expected_tail_counts = {w['taken_eighths']: w['observed_calls'] for w in previous['workloads']}
    cases = []
    for eighths in solver_workloads(image, solver):
        assert trace.args is None and len(trace.calls) == trace.visits[0]
        assert trace.edges.keys() <= {(b.offset, dst) for b in blocks for dst in b.successors}
        assert sum(trace.tail_counts.values()) == expected_tail_counts[eighths]
        order = layout.choose(blocks, origin, trace.visits, trace.edges, 1.0)
        owned = layout.pointer_vector(layout.caller + 0x3e0)
        graph, survivors, _, removed = layout.repair_and_align(layout.describe_graph(owned, ()))
        assert not removed and tuple(blocks[i].offset for i in survivors) == order and len(layout.external_symbols) == 1
        saved = []
        for i, (_, code, edges, _) in zip(survivors, graph, strict=True):
            block, last = blocks[i], code[-1]
            if block.tail_target is not None:
                assert block.tail_target == image.OPTIONAL_HEADER.ImageBase + CHILD and not edges
                assert last.opcode == 'JMP_4' and last.operands == ((SYMBOL, ('source', 0)), *TAIL_OPERANDS[1:])
                saved.append(block.rows[-1].address - origin)
        assert set(saved) == {pc - BEGIN for pc in trace.tail_sites}
        digest = hashlib.sha256(b''.join(struct.pack('<6Q', *row) for row in trace.calls)).hexdigest()
        cases.append(dict(taken_eighths=eighths, caller_entries=len(trace.calls), input_result_sha256=digest,
                          block_visits=[trace.visits[b.offset] for b in blocks],
                          edge_counts=[[trace.edges[b.offset, dst] for dst in b.successors] for b in blocks],
                          tail_sites_and_counts=[[site, trace.tail_counts[site]] for site in sorted(saved)],
                          direct_returns=len(trace.calls) - sum(trace.tail_counts.values()),
                          order=order, repaired_tail_sites=saved))
        trace.clear()
    return cases


def portable_tail_image(order, source, middle, destination, gap, source_rva, translated_rva):
    nop = Instruction('NOOP', 0, 0, ())
    ret = Instruction('RET64', 0, 0, ())
    tail = Instruction('JMP_4', 0, 0, ((SYMBOL, 91), *TAIL_OPERANDS[1:]))
    bodies = {source: (tail,), middle: (nop,) * gap + (ret,), destination: (ret,)}
    functions = {addr: DecodedFunction(0, (DecodedBlock(0, code, 1),), (0,), 1) for addr, code in bodies.items()}
    encodings = {nop: b'\x90', ret: b'\xc3'}
    symbols = {91: DirectTarget(destination)} if source_rva is None else {}
    source_rvas = {} if source_rva is None else {91: source_rva}
    return emit_guarded_call_image(functions, order, symbols, encodings.__getitem__, alignment=1,
                                   source_rvas=source_rvas, original_address_tag=None, translated_rva=translated_rva)


def writer_boundaries(image, opcodes):
    encoder = EmissionProbe(image)
    nop, ret, _ = instructions(encoder)
    opcode = opcodes['JMP_4']
    encoder.set_instruction(opcode, TAIL_OPERANDS)
    data, fixup = encoder.encode()
    assert data == bytes.fromhex('e900000000') and (fixup.offset, fixup.addend) == (1, -4)
    writer = ModuleRelocationWriter(image, opcodes['CALL64pcrel32'])
    order = tuple(ORIGINAL_BASE + rva for rva in (0x1000, 0x2000, 0x3000))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    check = next(decoder.disasm(image.get_data(0x11f09d, 7), 0x11f09d))
    predicate = image.get_string_at_rva(check.address + check.size + check.operands[1].mem.disp)
    assert predicate == b'address >= base_address && address - base_address <= (std::numeric_limits<int32_t>::max)()'
    controls = []
    placements = ((0x200, None), (0x200, 0x230), (0x200, 0x27f), (0x200, 0x280), (0x240, 0x280), (0x240, 0x18130),
                  (0x200, 0x200 + 38), (0x200, 0x200 + 37), (0x200, 0x200 - 32), (0x200, 0x200 - 124))
    for backward, gap, (section_rva, target_rva) in product((False, True), (1, 120, 121, 122, 159), placements):
        source, middle, destination = reversed(order) if backward else order
        writer.cursor, writer.allocations = HEAP, {}
        writer.put(FRAGMENT_MODE, 'I', 1)
        functions = [ProfiledFunction(address, i, 100, 1.0) for i, address in enumerate(order)]
        writer.emit(writer.seed_functions(functions), (), False)
        layout, _ = writer.flatten({address: (0,) for address in order})
        assert layout == tuple((address, 0) for address in order)
        bodies = {(source, 0): (1, ((opcode, data),)), (middle, 0): (1, (nop,) * gap + (ret,)),
                  (destination, 0): (1, (ret,))}
        original = {} if target_rva is None else {'original': target_rva}
        dest_key = (destination, 0) if target_rva is None else 'original'
        branch = ((source, 0), 0)
        transfers = {branch: (dest_key, opcode, data, fixup, None)}
        records = writer.prepare_output(layout, bodies, rebase=0, capacity=0x400)
        original_base = LAYOUT_BASE - section_rva
        queue = writer.stage_fixups(layout, records, transfers, original, original_base, {branch: TAIL_OPERANDS})
        writer.append_output()
        start, end = writer.get(WRITER + 0x20, '2Q')
        actual = bytes(writer.machine.mem_read(start, end - start))
        src, dst = (gap + 2, 0) if backward else (0, gap + 6)
        if target_rva is not None:
            dst = target_rva - section_rva
        short = layout_uses_short_branch(src, 5, dst)
        width = 1 if short else 4
        if short and not backward and target_rva is None:
            dst -= 3
        code = {source: (b'\xeb' if short else b'\xe9') + bytes(width),
                middle: b'\x90' * gap + b'\xc3', destination: b'\xc3'}
        assert actual == b''.join(code[address] for address in order), (backward, gap, section_rva, target_rva)
        record = dict(backward_layout=backward, gap_nops=gap, section_rva=section_rva, original_rva=target_rva)
        if short and dst < 0:
            saved_base, = writer.get(CONTROLLER + 0x90, 'Q')
            writer.put(CONTROLLER + 0x90, 'Q', original_base)
            writer.put(FRAME + 0x280, 'Q', ASSEMBLER)
            writer.local_resolutions = 0
            try:
                writer.run_span(CHECK_QUEUE, RVA_RANGE_DIAGNOSTIC,
                                ((x86.UC_X86_REG_RDX, 0), (x86.UC_X86_REG_RBX, FRAME + 0x2a0)))
            finally:
                writer.put(CONTROLLER + 0x90, 'Q', saved_base)
            assert writer.local_resolutions == 1 and writer.machine.reg_read(x86.UC_X86_REG_RSI) == dst & MASK
            try:
                portable_tail_image(order, source, middle, destination, gap, target_rva, section_rva)
            except ValueError as error:
                assert 'section-relative relocation range' in str(error)
            else:
                raise AssertionError('The portable writer accepted a diagnosed relocation')
            controls.append(dict(**record, diagnostic_rva=RVA_RANGE_DIAGNOSTIC))
            continue
        if target_rva is None or short:
            entry = (3 if short else 1, 1, 1, dst, src, src + 1, width)
            local_rows, original_rows = (entry,), ()
        else:
            entry = (1, 0, 1, target_rva, src, src + 1, 4)
            local_rows, original_rows = (), (entry,)
        writer.resolve_written_fixups(queue, local_rows, original_rows, original_base)
        descriptors = writer.read_tree(writer.get(CONTROLLER + 0x358, 'Q')[0])
        data_address, length = writer.get(descriptors[writer.get(queue, 'Q')[0]] + 0x10, '2Q')
        native_jump = bytes(writer.machine.mem_read(data_address, length))
        portable = portable_tail_image(order, source, middle, destination, gap, target_rva, section_rva)
        assert portable.image.unrelocated == actual
        assert (portable.image.relocations, portable.original_relocations) == (local_rows, original_rows)
        linked = bytearray(portable.image.unrelocated)
        assert apply_runtime_relocations(linked, local_rows, original_rows, original_base, LAYOUT_BASE)
        from_code = bytearray(portable.image.code)
        assert apply_runtime_relocations(from_code, (), original_rows, original_base, LAYOUT_BASE) and from_code == linked
        insn = next(decoder.disasm(linked[src:], LAYOUT_BASE + src))
        assert insn.mnemonic == 'jmp' and insn.size == width + 1 and bytes(insn.bytes) == native_jump
        assert insn.operands[0].imm == LAYOUT_BASE + dst
        controls.append(dict(**record, relocation=entry, resolved_jump=bytes(insn.bytes).hex()))
    return controls


def compare(image, tool):
    layout = PackagedLayout(image)
    blocks, source = read_source(image, BEGIN, END, (), tool, layout.opcodes, external_entries={CHILD})
    source.update(block_offsets=[b.offset for b in blocks], successors=[b.successors for b in blocks],
                  tail_target_rva=CHILD)
    cases = measure(image, layout, blocks)
    return dict(sha256=REFERENCE_SHA256, source=source, workloads=cases,
                total_entries=sum(c['caller_entries'] for c in cases), direct_returns=sum(c['direct_returns'] for c in cases),
                writer_controls=writer_boundaries(image, layout.opcodes),
                scope=['Caller and child registers observed during five executions of the packaged ExtTSP solver',
                       'Original CFG finalizer with the child entry supplied and both tail instructions annotated',
                       'Original block-ordering, branch-repair and normalization passes on the seven-block function',
                       'Independent writer placements with same-section or original-image tail targets'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
