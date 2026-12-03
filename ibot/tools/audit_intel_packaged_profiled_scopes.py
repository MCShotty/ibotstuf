"""Replay default profile-driven block placement and SEH writing for one packaged function."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.block_order import ext_tsp_inputs, precise_tsp_order
from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from ibot.reference.ext_tsp import solve_ext_tsp
from ibot.reference.llvm_x86_decode import SourceInstruction, decode_source
from ibot.reference.seh_scopes import PlacedBlock, Scope, place_seh_scopes
from .audit_intel_default_block_order import DEFAULT_SMALL_THRESHOLD, EXT_SOLVER, EXT_TSP, INSTALL, RELEASE, SOLVE
from .audit_intel_icp_index_vector import CONTEXT
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import MAKE_LABEL, NativeInlineBlocks
from .audit_intel_packaged_mc_replay import check_emission
from .audit_intel_packaged_seh_layout import actions, records
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profile_fall_through import DIRECT, DIRECT_DESC, RANGES as FALL_THROUGH_RANGES
from .audit_intel_profiled_switch_layout import ObservedBlockLayout
from .audit_intel_secondary_entry_blocks import IMMEDIATE, INSERT_LABEL, KEY, MARKER, NORMAL, SYMBOL
from .audit_intel_secondary_entry_cfg import FALL_THROUGH, TAKEN, EntryCFGProbe, expected_edges
from .audit_intel_seh_image_metadata import EXACT_FILTER, LOCAL_FILTER, PERSONALITY, SEHImageProbe
from .audit_intel_split_branch_sizing import LOCK, UNLOCK
from .audit_intel_x86_emission import EMIT_CONTEXT, EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, VTABLE, map_ranges
from .llvm19_mc import build_encoder


FUNCTION_RVA = 0x1710934


@dataclass(frozen=True)
class CodeBlock:
    offset: int
    rows: tuple[SourceInstruction, ...]
    successors: tuple[int, ...]
    tail_target: int | None = None


def symbolize(probe, rows, symbols, tail_sites=()):
    """Use source VAs as symbol identities across internal branches and external calls."""
    expressions, bound = {}, {}
    for row in rows:
        inst = row.instruction
        operands = inst.operands
        target = row.direct_target()
        if target is not None:
            if target not in expressions:
                if target not in symbols:
                    symbols[target] = probe.reserve(0x68)
                expression = probe.reserve(0x20)
                probe.put(expression, 'B7xQQ', 2, 0, symbols[target])
                expressions[target] = expression
            operands = ((SYMBOL, expressions[target]), *operands[1:])
        if row.address in tail_sites:
            operands = (*operands, (MARKER, 0), (IMMEDIATE, TAIL_CALL))
        bound[row.address] = Row(inst.opcode, row.address, operands, inst.flags)
    return bound


class PackagedCFG(EntryCFGProbe):
    heap_size = 0x100000
    max_allocation_size = 0x8000

    def __init__(self, image):
        super().__init__(image)
        ranges = tuple(FALL_THROUGH_RANGES[name] for name in (
            "exclude_unconditional_jump_except_tail", "read_x86_unconditional_branch_descriptor", "read_tail_call_annotation"))
        map_ranges(self.machine, image, ranges, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x38, "Q", DIRECT)
        self.put(ANALYSIS_VTABLE + 0x28, "Q", DIRECT_DESC)
        self.context, self.locked = BC, False
        for address, handler in ((LOCK, self.lock_mc), (UNLOCK, self.unlock_mc), (MAKE_LABEL, self.block_label)):
            map_ranges(self.machine, image, ((address, address + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(address, b'\xc3')
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=address, end=address)
        self.label_names = {0x1EE218C: 'UC', 0x1EE1D98: 'FT'}
        for address, name in self.label_names.items():
            assert image.get_string_at_rva(address) == name.encode()
            map_ranges(self.machine, image, ((address, address + 3),), UC_PROT_READ, reuse_pages=True)

    lock_mc = NativeInlineBlocks.lock_mc
    unlock_mc = NativeInlineBlocks.unlock_mc

    def block_label(self, vm, _pc, _size, _data):
        assert self.locked and vm.reg_read(UC_X86_REG_RCX) == CONTEXT
        request = vm.reg_read(UC_X86_REG_RDX)
        name, = self.get(request, 'Q')
        self.generated_names.append(self.label_names[name])
        symbol = self.reserve(0x68)
        self.created.append(symbol)
        vm.reg_write(UC_X86_REG_RAX, symbol)

    def recover(self, image, raw, begin, rows, boundary_offsets, disassembler, tail_sites):
        owner, labels = self.entries(NORMAL, raw, (), (), ())
        for offset in sorted(boundary_offsets - {0}):
            self.put(KEY, 'I', offset)
            field = self.invoke(INSERT_LABEL, owner + 0x2e0, KEY)
            labels[offset] = self.reserve(0x68)
            self.put(field, 'Q', labels[offset])
        origin = image.OPTIONAL_HEADER.ImageBase + begin
        symbols = {origin + offset: label for offset, label in labels.items()}
        encoded = symbolize(self, rows, symbols, tail_sites)
        annotated = {}
        for pc, row in encoded.items():
            offset = pc - origin
            args = row.operands if pc in tail_sites else (*row.operands, (MARKER, 0))
            args = (*args, (IMMEDIATE, (6 << 56) | offset))
            annotated[offset] = row.opcode, row.flags, row.location, args
        self.install_instruction_tree(owner, annotated)
        self.seed_finalizer(owner, labels, {k: row for k, row in annotated.items() if origin + k not in tail_sites})
        # Intel starts another block when entering or leaving an INT3 run.
        # Pre-existing branch labels take precedence over generated UC and FT labels.
        trap_boundaries = {b.address - origin: 'UC' if b.instruction.opcode == 'INT3' else 'FT'
                           for a, b in zip(rows, rows[1:])
                           if (a.instruction.opcode == 'INT3') != (b.instruction.opcode == 'INT3')
                           and b.address - origin not in labels}
        self.generated_names = []
        partition = self.partition(owner, labels, annotated, True, generated_offsets=tuple(trap_boundaries))
        assert self.generated_names == list(trap_boundaries.values()) and not self.locked
        taken, falling = expected_edges(disassembler, raw, NORMAL, partition)
        edges = [(src, dst) for src, dst in taken if 0 <= dst < len(raw)], falling
        graph, _ = self.finish(owner, raw, (), annotated, partition, edges)
        by_offset = {row.address - origin: row for row in rows}
        result = []
        for node, part in zip(graph, partition, strict=True):
            body = tuple(by_offset[i] for i in part['offsets'])
            target = body[-1].direct_target() if body[-1].address in tail_sites else None
            result.append(CodeBlock(node['start'], body, tuple(node['successors']), target))
        return tuple(result)


def read_source(image, begin, end, boundary_rvas, tool, opcodes, *, external_entries=(), edge_order=None, translator=None):
    origin = image.OPTIONAL_HEADER.ImageBase + begin
    raw = bytes(image.get_data(begin, end - begin))
    rows = decode_source(tool, raw, origin)
    translator = image if translator is None else translator
    native, encoder = NativeX86Decoder(translator), EmissionProbe(translator)
    native.load(raw)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    heads = {0, *(rva - begin for rva in boundary_rvas)}
    tail_sites = set()
    canonical_changes = []
    for row, asm in zip(rows, md.disasm(raw, origin), strict=True):
        offset = row.address - origin
        status, intel = native.decode(offset, len(raw) - offset, origin, include_memory=True)
        target = row.direct_target()
        assert status == 0 and (intel.address, intel.size, intel.target) == (row.address, row.size, target)
        assert (asm.address, asm.size) == (row.address, row.size)
        if target is not None:
            assert asm.operands[0].imm == target
        if asm.group(capstone.CS_GRP_JUMP):
            assert target is not None
            if origin <= target < origin + len(raw):
                heads.add(target - origin)
            else:
                assert asm.mnemonic == 'jmp' and target - image.OPTIONAL_HEADER.ImageBase in external_entries
                tail_sites.add(row.address)
        if asm.group(capstone.CS_GRP_JUMP) or asm.group(capstone.CS_GRP_RET):
            heads.add(offset + row.size)
        encoded = row.encoded if target is None else row.encode_at_source(2, 0)
        check_emission(encoder, opcodes, row, target, encoded)
        if encoded != bytes(asm.bytes):
            canonical_changes.append(dict(offset=offset, source=asm.bytes.hex(), encoded=encoded.hex()))
    heads.discard(len(raw))
    assert sum(row.size for row in rows) == len(raw) and heads <= {r.address - origin for r in rows}
    cfg = PackagedCFG(translator)
    blocks = cfg.recover(image, raw, begin, rows, heads, md, tail_sites)
    if edge_order is not None:
        edge_order.extend((*cfg.events[TAKEN], *cfg.events[FALL_THROUGH]))
    return blocks, dict(begin_rva=begin, end_rva=end, sha256=hashlib.sha256(raw).hexdigest(),
                        instructions=len(rows), source_bytes=len(raw), canonical_changes=canonical_changes)


def return_path_profile(blocks, taken_eighths):
    """Model primary-entry traffic on this acyclic CFG, using only paths that reach a return."""
    assert all(dst > block.offset for block in blocks for dst in block.successors)
    returns = {block.offset for block in blocks if block.rows[-1].instruction.opcode == 'RET64'}
    reaches_return = set(returns)
    for block in reversed(blocks):
        if reaches_return.intersection(block.successors):
            reaches_return.add(block.offset)
    visits = Counter({blocks[0].offset: 1 << 20})
    arcs = Counter()
    for block in blocks:
        choices = [dst for dst in block.successors if dst in reaches_return]
        count = visits[block.offset]
        if len(choices) == 2:
            taken = count * taken_eighths // 8
            counts = (taken, count - taken)
        else:
            counts = (count,) if choices else ()
        for dst, hits in zip(choices, counts, strict=True):
            arcs[block.offset, dst] = hits
            visits[dst] += hits
        assert block.offset in returns or count == sum(counts)
    assert sum(visits[r] for r in returns) == visits[blocks[0].offset]
    return visits, arcs


class PackagedLayout(ObservedBlockLayout):
    def describe_graph(self, blocks, source_labels):
        return super().describe_graph(blocks, (*source_labels, *self.external_symbols))

    def choose(self, blocks, origin, visits, arcs, quality):
        heads = tuple(block.offset for block in blocks)
        owned, labels = self.prepare_function(len(blocks), quality, visits[heads[0]])
        self.put(self.caller + 0x60, '2Q', origin, sum(row.size for block in blocks for row in block.rows))
        # The estimator creates MC expressions while encoding direct references.
        for context in (EMIT_CONTEXT, self.mc_context):
            arena = self.reserve(0x4000)
            self.put(context + 0xe8, '2Q', arena, arena + 0x4000)
        symbols = dict(zip((origin + head for head in heads), labels, strict=True))
        tails = {b.rows[-1].address for b in blocks if b.tail_target is not None}
        rows = symbolize(self, (row for block in blocks for row in block.rows), symbols, tails)
        self.external_symbols = tuple(symbol for symbol in symbols.values() if symbol not in labels)
        by_head = dict(zip(heads, owned, strict=True))
        for block, pointer in zip(blocks, owned, strict=True):
            self.write_block_code(pointer, [rows[row.address] for row in block.rows], 0)
            self.put(pointer + 0x80, 'I', block.offset)
            self.put(pointer + 0x98, 'Q', visits[block.offset])
            for dst in block.successors:
                self.add_edge(pointer, by_head[dst], arcs[block.offset, dst], 0)
        original = self.describe_graph(owned, ())
        reference = Graph(heads[0], tuple(Block(block.offset, successors=tuple(
            Edge(dst, EdgeKind.TAKEN, arcs[block.offset, dst], 0) for dst in block.successors)) for block in blocks))
        sizes = tuple(sum(len(row.encoded) for row in block.rows) for block in blocks)
        expected = ext_tsp_inputs(reference, sizes, tuple(visits[head] for head in heads))
        self.inputs = None
        order, changed = self.run_reorder(original, instruction_limit=8_000_000)
        chosen = tuple(heads[i] for i in order)
        if quality != 1.0:
            assert self.inputs is None and not self.layout_calls and not changed
        elif len(blocks) <= DEFAULT_SMALL_THRESHOLD:
            assert self.inputs is None and chosen == precise_tsp_order(reference)
            assert self.layout_calls == [SOLVE, INSTALL, RELEASE]
        else:
            assert self.inputs == expected and order == solve_ext_tsp(expected).order
            assert self.layout_calls == [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]
        return chosen


def write_scopes(writer, record, blocks, order, base):
    begin, end, unwind, header, handler, _, scopes = record
    heads = tuple(block.offset for block in blocks)
    ordinal = {head: index for index, head in enumerate(heads)}
    widths = {block.offset: sum(row.size for row in block.rows) for block in blocks}
    filters = dict(zip(sorted({s.action for s in scopes}), (EXACT_FILTER, LOCAL_FILTER), strict=True))
    bound = tuple(Scope(ordinal[s.begin - begin], ordinal[s.end - begin], filters[s.action],
                        ordinal[s.landing - begin] if s.landing else 0) for s in scopes)
    symbols = {synthetic: real for real, synthetic in filters.items()} | {PERSONALITY: handler}
    pc, bounds = begin, {}
    for offset in order:
        bounds[ordinal[offset]] = pc, pc + widths[offset]
        pc += widths[offset]
    assert pc == end
    hot, *_ = writer.emit_scopes(bound, tuple(ordinal[h] for h in order), gs=False, mode=True, slots=header[2],
                                 split=False, placement=(base, begin, unwind - 12), bounds=bounds,
                                 header=header, symbol_rvas=symbols)
    data = bytes.fromhex(hot)
    assert struct.unpack_from('<3I', data) == (begin, end, unwind)
    assert data[12:12 + len(header) + 4] == header + struct.pack('<I', handler)
    field = 12 + len(header) + 4
    count, = struct.unpack_from('<I', data, field)
    stop = field + 4 + count * 16
    result = tuple(Scope(*fields) for fields in struct.iter_unpack('<4I', data[field + 4:stop]))
    assert len(result) == count and data[stop:] == bytes(12)
    fragment = tuple(PlacedBlock(begin + h, *bounds[ordinal[h]]) for h in order)
    assert result == place_seh_scopes(scopes, [begin + h for h in heads], (fragment,), {r: r for r in filters})
    if order == heads:
        assert result == scopes
    placed_to_source = {piece.begin: piece.label for piece in fragment} | {0: 0}
    source_ids = {piece.label: piece.label for piece in fragment} | {0: 0}
    sequences, additional_filters = Counter(), []
    for block in blocks:
        source = actions(scopes, begin + block.offset, source_ids)
        lo, hi = bounds[ordinal[block.offset]]
        output = actions(result, lo, placed_to_source)
        assert all(actions(result, rva, placed_to_source) == output for rva in range(lo, hi))
        assert all(actions(scopes, begin + block.offset + i, source_ids) == source for i in range(hi - lo))
        if output != source:
            sequences[block.offset] = len(block.rows)
        if sum(bool(pad) for _, pad in output) > sum(bool(pad) for _, pad in source):
            additional_filters.append(block.offset)
    return dict(rows=result, changed_action_block_offsets=sorted(sequences), changed_action_instructions=sum(sequences.values()),
                additional_filter_block_offsets=additional_filters)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    base = image.OPTIONAL_HEADER.ImageBase
    record = next(r for r in records(image) if r[0] == FUNCTION_RVA)
    layout, writer = PackagedLayout(image), SEHImageProbe(image)
    boundaries = {x for s in record[-1] for x in (s.begin, s.end, s.landing) if x}
    with TemporaryDirectory() as temp:
        blocks, source = read_source(image, record[0], record[1], boundaries, build_encoder(Path(temp)), layout.opcodes)
    heads = tuple(block.offset for block in blocks)
    source.update(block_offsets=heads, source_rows=record[-1],
                  block_sizes=[sum(len(r.encoded) for r in b.rows) for b in blocks],
                  successors=[b.successors for b in blocks])
    cases = []
    for eighths, quality in ((0, 1.0), (1, 1.0), (4, 1.0), (7, 1.0), (8, 1.0), (4, 0.75)):
        visits, arcs = return_path_profile(blocks, eighths)
        order = layout.choose(blocks, base + record[0], visits, arcs, quality)
        scope = write_scopes(writer, record, blocks, order, base)
        cases.append(dict(taken_eighths=eighths, quality=quality, solver_calls=layout.layout_calls, order=order,
                          block_visits=[visits[h] for h in heads], edge_counts=[[arcs[b.offset, s] for s in b.successors] for b in blocks],
                          adjacent_transfers_source=sum(arcs[a, b] for a, b in zip(heads, heads[1:])),
                          adjacent_transfers_selected=sum(arcs[a, b] for a, b in zip(order, order[1:])), **scope))
    return dict(sha256=REFERENCE_SHA256, source=source, cases=cases,
                scope=['Supplied branch and exception labels on the packaged instruction stream',
                       'Modeled primary-entry counts along paths to a normal return',
                       'Default native block-order callback on an already admitted function',
                       'Native scope writer uses source block widths in the selected order'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
