"""Check reconstructed x86 instruction admission against the original iBOT worker and opcode catalog."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import UC_PROT_EXEC, UC_PROT_READ, x86_const as x

from ibot.reference import decoded_mispredict as dm
from ibot.reference import mispredict as mp
from ibot.reference.decoded_module import X86_NOPS
from ibot.reference.x86_shortening import Instruction
from . import audit_intel_zlib_compilation as z
from .audit_intel_icp_builders import INST, OPERANDS, RESULT
from .audit_intel_mispredict_simple_moves import METHODS as MOVE_METHODS
from .audit_intel_x86_native_decode import RETURN
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, ShorteningProbe, map_ranges
from .audit_intel_zlib_combined_regions import combined_profiles
from .audit_intel_zlib_instruction_regions import NEIGHBOR, SCREENED, pass_range
from .audit_package_mono_compiler_intake import DISPATCH_START
from .audit_package_mono_early_cfg import EarlyBlocks
from .decoded_dispatch_pipeline import branch_conversion_tables
from .decoded_region_observation import snapshot_with_tail_sites
from .llvm19_mc import build_encoder, register_parents


WORKER = 0x85B910
REJECTIONS = {
    0x85B9A0: 'stack pointer destination', 0x85B9D3: 'symbolic address', 0x85BAA3: 'stack pointer in LEA',
    0x85BAC6: 'conditional move', 0x85BADA: 'conditional move', 0x85BAF1: 'call or tail call',
    0x85BB08: 'return', 0x85BB1C: 'indirect branch', 0x85BBB2: 'implicit definition',
    0x85BC04: 'implicit read', 0x85BC19: 'implicit read', 0x85BCCB: 'multiple destinations',
    0x85BCFA: 'no destination', 0x85BD17: 'invalid store address', 0x85BDBE: 'destination register',
    0x85BE76: 'stack pointer input', 0x85BEBA: 'invalid memory address',
    0x85BEC0: 'repeated stack pointer input', 0x85BED7: 'stack pointer outside address base',
}


def digest(rows):
    return hashlib.sha256(json.dumps(rows, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def check_catalog(image, tables):
    probe = ShorteningProbe(image)
    map_ranges(probe.machine, image, ((0x307000, 0x30B000), (0x39BE80, 0x39BEF0), (0x39E3A0, 0x39E3C0),
                                     (0x3A0FA0, 0x3A1066), (0x3AE6E0, 0x3AE730)),
               UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    for slot, method in MOVE_METHODS:
        probe.put(VTABLE + slot, 'Q', method)
    probe.put(INST, 'IIQQII', 0, 0, 0, OPERANDS, 12, 12)
    for index in range(12):
        probe.put(OPERANDS + index*16, 'B7xQ', 1, 51)
    args = ((x.UC_X86_REG_RCX, BUILDER), (x.UC_X86_REG_RDX, INST),
            (x.UC_X86_REG_R8, RESULT), (x.UC_X86_REG_R9, RESULT+8))
    numeric = {'nop': 0x308C50, 'lea': 0x307ED0, 'cmp': 0x309CB0, 'test': 0x30A220, 'setcc': 0x309D30}
    forms = {'load': 0x39E3A0, 'store': 0x39BE80, 'simple': 0x3A0FA0, 'cmovrr': 0x3AE6E0, 'cmovrm': 0x3AE700}
    found = {name: set() for name in (*numeric, *forms)}
    catalog, slots = {}, {}
    for opcode in range(OPCODE_COUNT):
        name = probe.opcode_name(opcode)
        catalog[name] = opcode
        probe.put(INST, 'I', opcode)
        position = probe.call(0x39F1B0, args)
        if position != 0xFFFFFFFF:
            slots[name] = position
        for group, method in numeric.items():
            if probe.call(method, ((x.UC_X86_REG_RCX, opcode),)) & 255:
                found[group].add(name)
        for group, method in forms.items():
            if probe.call(method, args) & 255:
                found[group].add(name)
    assert len(catalog) == OPCODE_COUNT and slots == tables[-1]
    assert found['nop'] == X86_NOPS and found['lea'] == dm.ADDRESS_MOVES
    assert found['cmp'] | found['test'] == dm.COMPARE_AND_TEST
    assert found['cmovrr'] | found['cmovrm'] == dm.CONDITIONAL_MOVES
    assert found['load'] | found['store'] == dm.MEMORY_MOVES
    assert found['setcc'] == dm.SET_CONDITIONS and found['simple'] == mp.SIMPLE_REGISTER_MOVES | {'LEAVE', 'LEAVE64'}
    return catalog, dict(opcodes=len(catalog), memory_operands=len(slots), address_slots_sha256=digest(sorted(slots.items())),
                         classes={name: sorted(v) for name, v in found.items()})


def operand_controls():
    def reg(name):
        return 1, name

    def imm(value):
        return 2, value

    def address(base, displacement=0):
        return (reg(base), imm(1), reg(None), imm(displacement), reg(None))

    return (
        ('shift by immediate', 'SHL32ri', (reg('EAX'), reg('EAX'), imm(3)), None),
        ('shift by CL', 'SHL32rCL', (reg('EAX'), reg('EAX')), 'implicit read'),
        ('compare register', 'CMP32ri', (reg('EAX'), imm(7)), None),
        ('compare implicit accumulator', 'CMP32i32', (imm(7),), 'implicit read'),
        ('set byte from flags', 'SETCCr', (reg('AL'), imm(5)), None),
        ('set memory from flags', 'SETCCm', (*address('RAX'), imm(5)), None),
        ('integer destination', 'MOV32ri', (reg('EAX'), imm(1)), None),
        ('stack pointer destination', 'MOV32ri', (reg('ESP'), imm(1)), 'stack pointer destination'),
        ('frame leave', 'LEAVE64', (), 'implicit definition'),
        ('numeric address', 'MOV64rm', (reg('RAX'), *address('RDX', 8)), None),
        ('symbolic address', 'MOV64rm', (reg('RAX'), reg('RDX'), imm(1), reg(None), (5, 'symbol'), reg(None)),
         'symbolic address'),
        ('ordinary address calculation', 'LEA64r', (reg('RAX'), *address('RDX', 8)), None),
        ('stack address calculation', 'LEA64r', (reg('RAX'), *address('RSP', 8)), 'stack pointer in LEA'),
        ('stack base', 'ADD64mr', (*address('RSP'), reg('RAX')), None),
        ('stack source', 'ADD64mr', (*address('RAX'), reg('RSP')), 'stack pointer outside address base'),
        ('stack base and source', 'ADD64mr', (*address('RSP'), reg('RSP')), 'repeated stack pointer input'),
        ('one exchange destination', 'XCHG64rr', (reg('RAX'), reg('RAX'), reg('RAX'), reg('RAX')), None),
        ('two exchange destinations', 'XCHG64rr', (reg('RAX'), reg('RCX'), reg('RAX'), reg('RCX')), 'multiple destinations'),
        ('integer load', 'MOV32rm', (reg('EAX'), *address('RAX')), None),
        ('vector load', 'MOVQI2PQIrm', (reg('XMM0'), *address('RAX')), 'destination register'),
        ('register conditional move', 'CMOV32rr', (reg('EAX'), reg('EAX'), reg('ECX'), imm(5)), 'conditional move'),
        ('memory conditional move', 'CMOV32rm', (reg('EAX'), reg('EAX'), *address('RAX'), imm(5)), 'conditional move'),
    )


class InstructionWorker:
    """Query the original subroutine using an initialized compiler manager and a live MCInst."""

    def __init__(self, machine, manager):
        self.machine, self.manager = machine, manager
        mask, count = machine.get(manager+0x180, 'QI')
        words = machine.get(mask, f'{count}Q')
        self.allowed = {i for i in range(64*count) if words[i//64] & (1 << (i%64))}
        assert self.allowed == mp.TEMPORARY_GPR_CANDIDATES
        self.stack = machine.reserve(0x20000) + 0x1FF08
        machine.put(self.stack, 'Q', RETURN)
        self.last = None
        machine.watch(tuple(REJECTIONS), self.branch)

    def branch(self, vm, pc, size, site):
        self.last = site

    def query(self, ptr):
        self.last = None
        vm = self.machine.vm
        vm.reg_write(x.UC_X86_REG_RSP, self.stack)
        vm.reg_write(x.UC_X86_REG_RCX, self.manager)
        vm.reg_write(x.UC_X86_REG_RDX, ptr)
        vm.emu_start(self.machine.base+WORKER, RETURN, count=1_000_000)
        assert vm.reg_read(x.UC_X86_REG_RIP) == RETURN
        if vm.reg_read(x.UC_X86_REG_AL):
            return None, None
        return REJECTIONS[self.last], self.last


def compare_worker(inputs, wire, base, tables, catalog, names):
    image, module, raw, section, decoded = inputs
    machine, _, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, base)
    machine.reuse_heap_blocks = True
    start, _ = pass_range()
    machine.run(DISPATCH_START, start)
    capture = EarlyBlocks(machine, image)
    functions, tails = snapshot_with_tail_sites(capture)
    machine.run(start, WORKER)
    worker = InstructionWorker(machine, machine.vm.reg_read(x.UC_X86_REG_RCX))
    roots, _, descriptors, _, _, flags, memory = tables

    def compare(ptr, row, tail):
        op = row.opcode
        reason = dm.instruction_rejection(row, roots, descriptors[op], flags[op], memory.get(op), tail_call=tail)
        native, site = worker.query(ptr)
        assert reason == native, (row, reason, native, site)
        return reason, site

    decisions, reasons, opcodes = [], Counter(), set()
    symbolic = None
    for owner, (function, _, _) in functions.items():
        pointers = {label: ptr for ptr, label in capture.labels[owner].items()}
        for b in function.blocks:
            first, limit = machine.get(pointers[b.label], '2Q')
            assert limit-first == 32*len(b.code)
            for i, row in enumerate(b.code):
                ptr = first + 32*i
                outcome, branch_site = compare(ptr, row, (b.label, i) in tails.get(owner, ()))
                reasons[outcome or 'accepted'] += 1
                opcodes.add(row.opcode)
                decisions.append((owner, b.label, i, row.opcode, branch_site))
                if symbolic is None:
                    for index, (kind, _) in enumerate(dm.prime(row)):
                        if kind == 5:
                            operands, = machine.get(ptr+0x10, 'Q')
                            symbolic, = machine.get(operands + index*16 + 8, 'Q')
                            break
    assert symbolic
    synthetic, operands = machine.reserve(32), machine.reserve(16*12)
    controls = []
    for label, op, args, expected in operand_controls():
        normalized = []
        for kind, value in args:
            if kind == 1:
                value = names.index(value) if value else 0
            elif kind == 5:
                value = 1
            normalized.append((kind, value))
        row = Instruction(op, 0, 0, tuple(normalized))
        machine.put(synthetic, 'IIQQII', catalog[op], 0, 0, operands, len(args), 12)
        for index, (kind, value) in enumerate(row.operands):
            machine.put(operands + 16*index, 'B7xQ', kind, symbolic if kind == 5 else value)
        outcome, branch_site = compare(synthetic, row, False)
        assert outcome == expected, (label, outcome)
        controls.append(dict(case=label, opcode=op, operands=args, rejection=outcome, decision_site=branch_site))
    return dict(functions=len(functions), instructions=len(decisions), opcodes=len(opcodes), counts=dict(sorted(reasons.items())),
                tail_sites=sum(map(len, tails.values())), destination_registers=sorted(names[i] for i in worker.allowed),
                decisions_sha256=digest(sorted(decisions)), controls=controls)


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    _, _, wires = combined_profiles(inputs[2], branches_to_control=(*SCREENED, NEIGHBOR), repetitions=2048)
    wire = wires['combined']
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        tables = branch_conversion_tables(tool)
        names, parents = register_parents(tool)
        roots = tables[0]
        assert len(parents) == len(roots) and all((a == dm.RSP, a in mp.TEMPORARY_GPR_CANDIDATES) ==
                                                  (b == dm.RSP, b in mp.TEMPORARY_GPR_CANDIDATES)
                                                  for a, b in zip(roots, parents))
        catalog, classes = check_catalog(inputs[0], tables)
        runs = []
        for base in z.BASES:
            runs.append(compare_worker(inputs, wire, base, tables, catalog, names))
            gc.collect()
    assert len(runs) == 2 and runs[0] == runs[1]
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, profile_sha256=z.sha(wire),
                load_addresses=z.BASES, opcode_catalog=classes, verdicts=runs[0])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
