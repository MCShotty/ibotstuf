"""Follow a GCC-built absolute switch and measured case traffic into Intel's default block order."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.block_order import ExtTSPInputs, ext_tsp_inputs, precise_tsp_order
from ibot.reference.ext_tsp import solve_ext_tsp
from ibot.reference.profile_records import BRANCH
from .audit_intel_compiled_absolute_switch import CompiledAbsoluteSwitch, build, decode_jump
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_default_block_order import (
    DEFAULT_SMALL_THRESHOLD, DefaultBlockOrderProbe, EXT_SOLVER, EXT_TSP, INSTALL, RELEASE, SOLVE, profile_graph,
)
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_layout_modes import SMALL_THRESHOLD
from .audit_intel_native_decoded_module import JCC_CONDITIONS
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_native_decode import REG32, REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_package_profile_records import RecordAttachmentProbe


def machine_row(insn, registers, jump):
    """Adapt the reachable integer forms in this source PE to the target's MC operand layout."""
    op, args, pc = insn.opcode, insn.operands, insn.address

    def reg(operand):
        tag, i, width = operand
        if tag == 7:
            return REGISTER, 0
        assert tag == 2 and width in (32, 64)
        return REGISTER, registers[(REG32 if width == 32 else REG64)[i].upper()]

    def imm(operand):
        assert operand[0] == 1
        return IMMEDIATE, operand[1]

    if op == 822:
        return Row("RET64", pc)
    if op in JCC_CONDITIONS:
        return Row("JCC_1", pc, (imm(args[0]), (IMMEDIATE, JCC_CONDITIONS[op])))
    if op == 386:
        return Row("JMP64m", pc, jump)
    if op == 79 and insn.kind == 4:
        target, = args
        assert target[2] == 64
        return Row("CALL64r", pc, (reg(target),))
    if op in (10, 908) and args[1][0] == 1:
        dst, value = args
        assert dst[2] in (32, 64) and value[2] == 8
        name = "ADD" if op == 10 else "SUB"
        return Row(f"{name}{dst[2]}ri8", pc, (reg(dst), reg(dst), imm(value)))
    if op == 145:
        return Row("CMP32ri8", pc, (reg(args[0]), imm(args[1])))
    if op == 499:
        return Row("MOV32rr", pc, (reg(args[0]), reg(args[1])))
    if op == 459:
        dst, base, index, scale, displacement = args
        factor = (IMMEDIATE, 1) if scale[0] == 7 else imm(scale)
        return Row("LEA64_32r", pc, (reg(dst), reg(base), factor, reg(index), imm(displacement), (REGISTER, 0)))
    if op == 563:
        return Row("NOT32r", pc, (reg(args[0]), reg(args[0])))
    if op in (565, 1838) and args[1][0] == 1:
        assert args[0] == (2, 0, 32 if op == 565 else 8)
        return Row("OR32i32" if op == 565 else "XOR8i8", pc, (imm(args[1]),))
    if op == 881:
        return Row("SHR32ri", pc, (reg(args[0]), reg(args[0]), imm(args[1])))
    return Row({355: "IMUL32rr", 908: "SUB32rr", 1838: "XOR32rr"}[op], pc,
               (reg(args[0]), reg(args[0]), reg(args[1])))


@dataclass
class Switch:
    base: int
    entry: int
    body: bytes
    table: int
    case_offsets: tuple
    guard: int
    dispatch: int
    jump: int
    default: int
    heads: tuple
    blocks: dict
    sizes: tuple


def decode_switch(detector, native, encoder, opcodes, registers, pe, source, facts):
    base, jump_rva = facts["base"], facts["jump_rva"]
    entry = facts["ranges"]["choose"]["start_rva"]
    body = pe.get_data(entry, facts["ranges"]["choose"]["end_rva"] - entry)
    raw_jump = decode_jump(native, source, facts)
    bound = detector.check(pe, source, facts, raw_jump, "constructor default", True)
    assert bound["eligibility"] and bound["normalized_displacement_symbol"]
    edges = bound["cfg_edges"]
    assert len(edges) == 8 and all(start == jump_rva - entry for start, _ in edges)
    cases = tuple(target for _, target in edges)
    guard, = (r for r in source.values() if r.mnemonic == "ja")
    default = guard.operands[0].imm - entry
    dispatch = guard.address + guard.size - entry
    heads = tuple(sorted((0, dispatch, default, *cases)))
    blocks, sizes = decode_blocks(native, encoder, opcodes, base, entry, body, source, heads, default,
                                  lambda insn: machine_row(insn, registers, raw_jump))
    return Switch(base, entry, body, facts["table_rva"], cases, guard.address - entry, dispatch,
                  jump_rva - entry, default, heads, blocks, sizes)


def decode_blocks(native, encoder, opcodes, base, entry, body, source, heads, default, to_row):
    assert len(set(heads)) == len(heads) and heads[0] == 0
    native.decoder.load(body)
    blocks, sizes, reachable = {}, [], set()
    for head in heads:
        rows, off = [], head
        while True:
            assert off not in reachable
            reachable.add(off)
            status, insn = native.decoder.decode(off, len(body) - off, base + entry, include_memory=True)
            assert status == 0 and insn.address == base + entry + off
            row = to_row(insn)
            operands = ((SYMBOL, EXPRESSION), row.operands[1]) if insn.kind == 3 else row.operands
            encoder.set_instruction(opcodes[row.opcode], operands)
            encoded, fixup = encoder.encode()
            if insn.kind == 3:
                assert insn.target == base + entry + default and fixup is not None
                encoded = encoder.apply_fixup(insn.target + fixup.addend - insn.address - fixup.offset)
            else:
                assert fixup is None
            assert encoded == body[off:off + insn.size]
            rows.append(row)
            off += insn.size
            if insn.kind in (3, 8, 12):
                break
        blocks[head] = tuple(rows)
        sizes.append(off - head)
    assert all(insn.mnemonic == "nop" for rva, insn in source.items() if rva - entry not in reachable)
    return blocks, tuple(sizes)


def workloads():
    yield "balanced", (8,) * 9
    names = [f"case_{i}" for i in range(8)] + ["default"]
    for i, name in enumerate(names):
        yield name, tuple(65 if j == i else 1 for j in range(9))
    for i in (7, 8):
        yield "only_" + names[i], tuple(64 if j == i else 0 for j in range(9))


class SourceExecution:
    def __init__(self, switch, image, *, case_actions=None):
        self.switch = switch
        self.actions = tuple(range(len(switch.case_offsets))) if case_actions is None else tuple(case_actions)
        assert len(self.actions) == len(switch.case_offsets)
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        entry, table = (switch.base + rva for rva in (switch.entry, switch.table))
        self.vm.mem_map(entry & -4096, 4096, UC_PROT_READ | UC_PROT_EXEC)
        self.vm.mem_write(entry, switch.body)
        self.vm.mem_map(table & -4096, 4096, UC_PROT_READ)
        self.vm.mem_write(table, image.get_data(switch.table, 64))
        self.sp, self.done = 0x7400808, 0x7402000
        self.vm.mem_map(self.sp & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.vm.mem_write(self.sp, struct.pack("<Q", self.done))
        self.path = []
        self.vm.hook_add(UC_HOOK_BLOCK, lambda vm, pc, size, data: self.path.append(pc - entry),
                         begin=entry, end=entry + len(switch.body) - 1)

    def measure(self, weights):
        s, vm = self.switch, self.vm
        case_count = len(s.case_offsets)
        assert len(weights) == case_count + 1
        visits, arcs = Counter(), Counter()
        for case, count in enumerate(weights):
            for i in range(count):
                index = case if case < case_count else (case_count, case_count + 1, 0xFFFFFFFF)[i % 3]
                value = (0x80000001 * (i + 1) + (case << 16)) & 0xFFFFFFFF
                self.path.clear()
                for r, v in ((x86.UC_X86_REG_RSP, self.sp), (x86.UC_X86_REG_ECX, index), (x86.UC_X86_REG_EDX, value)):
                    vm.reg_write(r, v)
                vm.emu_start(s.base + s.entry, self.done, count=32)
                values = (value + 11, value * 7, value ^ 0x81, value >> 5, value - 13, value | 0x410,
                          value * value, ~value, 0)
                action = self.actions[case] if case < case_count else None
                answer = values[action] & 0xFFFFFFFF if action is not None else 0
                assert vm.reg_read(x86.UC_X86_REG_RIP) == self.done and vm.reg_read(x86.UC_X86_REG_EAX) == answer
                assert self.path == ([0, s.dispatch, s.case_offsets[case]] if case < case_count else [0, s.default])
                visits.update(self.path)
                arcs.update(zip(self.path, self.path[1:]))
        return visits, arcs


class ObservedBlockLayout(DefaultBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.observe_vectors, begin=EXT_SOLVER, end=EXT_SOLVER)

    def observe_vectors(self, machine, pc, size, data):
        result = []
        for reg, stride in ((x86.UC_X86_REG_RDX, 1), (x86.UC_X86_REG_R8, 1), (x86.UC_X86_REG_R9, 3)):
            items, count = self.get(machine.reg_read(reg), "2Q")
            values = self.get(items, f"{count * stride}Q")
            result.append(values if stride == 1 else tuple(zip(values[::3], values[1::3], values[2::3], strict=True)))
        assert self.inputs is None
        self.inputs = ExtTSPInputs(*result)


class SwitchLayout(ObservedBlockLayout):
    # The forced eleven-block precise solver needs space for its subset tables.
    heap_size = 0xc0000
    max_allocation_size = 0x40000

    def describe_graph(self, blocks, source_labels):
        return super().describe_graph(blocks, (*source_labels, self.table_symbol))

    def apply(self, s, visits, arcs, attached, quality, *, precise_max_blocks=DEFAULT_SMALL_THRESHOLD, dispatch_successors=None):
        self.put(SMALL_THRESHOLD, "I", precise_max_blocks)
        blocks, labels = self.prepare_function(len(s.heads), quality, visits[0])
        by_head = dict(zip(s.heads, blocks, strict=True))
        self.table_symbol = self.reserve(0x68)
        self.put(self.caller + 0x60, "2Q", s.base + s.entry, len(s.body))
        expressions = []
        for symbol in (labels[s.heads.index(s.default)], self.table_symbol):
            ref = self.reserve(0x20)
            self.put(ref, "B7xQQ", 2, 0, symbol)
            expressions.append((SYMBOL, ref))
        for h, block in by_head.items():
            rows = list(s.blocks[h])
            tail = rows[-1]
            if tail.opcode == "JCC_1":
                rows[-1] = tail._replace(operands=(expressions[0], tail.operands[1]))
            elif tail.opcode == "JMP64m":
                rows[-1] = tail._replace(operands=(*tail.operands[:3], expressions[1], tail.operands[4]))
            self.write_block_code(block, rows, 0)
            self.put(block + 0x80, "I", h)
            self.put(block + 0x98, "Q", visits[h])
        # Only taken branches are serialized. The executed guard fallthrough has a separate count.
        default_count = attached.get((s.guard, s.default), 0)
        self.add_edge(blocks[0], by_head[s.default], default_count, 0)
        self.add_edge(blocks[0], by_head[s.dispatch], visits[0] - default_count, 0)
        for target in s.case_offsets if dispatch_successors is None else dispatch_successors:
            self.add_edge(by_head[s.dispatch], by_head[target], attached.get((s.jump, target), 0), 0)
        original = self.describe_graph(blocks, ())
        for i, (count, _, edges, _) in enumerate(original):
            assert count == visits[s.heads[i]]
            assert all(hits == arcs[s.heads[i], s.heads[target]] for target, hits, _ in edges)
        expected = ext_tsp_inputs(profile_graph(original), s.sizes, tuple(visits[h] for h in s.heads))
        self.inputs = None
        order, changed = self.run_reorder(original, instruction_limit=8_000_000)
        if quality != 1.0:
            solver = None
            assert self.inputs is None and not self.layout_calls and order == tuple(range(len(blocks)))
        elif len(blocks) <= precise_max_blocks:
            solver = "Precise TSP"
            assert self.inputs is None and self.layout_calls == [SOLVE, INSTALL, RELEASE]
            assert order == precise_tsp_order(profile_graph(original))
        else:
            solver = "ExtTSP"
            assert self.inputs == expected and self.layout_calls == [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]
            assert order == solve_ext_tsp(expected).order
        return dict(order=[s.heads[i] for i in order], solver=solver,
                    changed=bool(changed), block_counts=list(expected.counts),
                    measured_edges=[[a, b, hits] for (a, b), hits in sorted(arcs.items())])


def attach(reader, s, arcs):
    edges = [(s.guard if source == 0 else s.jump, dest, count) for (source, dest), count in arcs.items()
             if (source, dest) != (0, s.dispatch)]
    rows = b"".join(BRANCH.pack(0, 0, s.entry + a, s.entry + b, count, 0) for a, b, count in edges)
    start = s.base + s.entry
    outgoing, incoming, intervals = reader.attach(rows, b"", (s.base,), 0, start, len(s.body))
    assert not intervals
    attached = {(a - start, b - start): n for a, dests in outgoing.items() for b, (n, misses) in dests.items()
                if misses == 0}
    assert attached == {(a, b): count for a, b, count in edges}
    assert all(incoming[start + b][start + a] == (count, 0) for (a, b), count in attached.items())
    return attached


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    native, detector = DecodedJumpTables(image), CompiledAbsoluteSwitch(image)
    encoder, layout, reader = EmissionProbe(image), SwitchLayout(image), RecordAttachmentProbe(image)
    registers = {r: i for i, r in enumerate(decode_aliases(image)[0])}
    images, executions, cases = [], 0, []
    with TemporaryDirectory() as temp:
        for base in (0x400000, 0x60000000):
            pe, source, facts = build(Path(temp), base)
            s = decode_switch(detector, native, encoder, layout.opcodes, registers, pe, source, facts)
            machine = SourceExecution(s, pe)
            images.append(dict(base=base, sha256=facts["sha256"], heads=s.heads, sizes=s.sizes, case_offsets=s.case_offsets,
                               source_instructions=sum(map(len, s.blocks.values())), jump_source=s.jump))
            for name, weights in workloads():
                visits, arcs = machine.measure(weights)
                attached = attach(reader, s, arcs)
                executions += sum(weights)
                for quality in ((1.0, 0.75) if name == "case_0" else (1.0,)):
                    cases.append(dict(base=base, workload=name, weights=weights, quality=quality,
                                      **layout.apply(s, visits, arcs, attached, quality)))
    half = len(cases) // 2
    assert all({k: v for k, v in a.items() if k != "base"} == {k: v for k, v in b.items() if k != "base"}
               for a, b in zip(cases[:half], cases[half:], strict=True))
    return dict(sha256=REFERENCE_SHA256, images=images, executed_source_calls=executions, layouts=cases,
                selected_layouts=sum(c["solver"] is not None for c in cases),
                unique_selected_orders=len({tuple(c["order"]) for c in cases if c["solver"] is not None}))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
