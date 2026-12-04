"""Verify Intel's scratch spills, flag reloads and conditional restores inside a real zlib compression loop."""

import argparse
from itertools import permutations
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE, x86_const as x

from ibot.reference import mispredict as mp
from ibot.reference.x86_shortening import Instruction
from . import audit_intel_zlib_compilation as z
from .audit_intel_mispredict_restore_slots import RestoreSlotProbe
from .audit_intel_zlib_branch_conversion import CompressionBranch, compare_controls


REGISTERS = (x.UC_X86_REG_R14, x.UC_X86_REG_RAX, x.UC_X86_REG_RSP, x.UC_X86_REG_RBX, x.UC_X86_REG_RDX)


def skips_load(vm):
    flags = vm.reg_read(x.UC_X86_REG_EFLAGS)
    return not bool(flags & 0x40) and bool(flags & 0x80) == bool(flags & 0x800)  # Signed JG.


def source_address(vm):
    delta = (vm.reg_read(x.UC_X86_REG_EDI) - vm.reg_read(x.UC_X86_REG_ECX)) & 0xffffffff
    signed = delta - (1 << 32) if delta >> 31 else delta
    return (vm.reg_read(x.UC_X86_REG_R10) + 4 * signed) & ((1 << 64) - 1)


def expected_state(vm):
    r14, rax, sp, rbx, rdx = (vm.reg_read(r) for r in REGISTERS)
    skip = skips_load(vm)
    if not skip:
        r14 = int.from_bytes(vm.mem_read(source_address(vm), 4), 'little')
        rax = (rax + r14) & 0xffffffff
    return skip, (r14, rax, sp, rbx, rdx)


CONTROL = CompressionBranch(0x11F44, 0x11F44, 0x11F56, REGISTERS, expected_state)


def expected_memory(vm, skip, converted):
    r14, rax, sp, rbx, rdx = (vm.reg_read(r) for r in REGISTERS)
    frame = sp - 48
    if skip and not converted:
        return ()
    selected = frame if skip else source_address(vm)
    value = int.from_bytes(vm.mem_read(selected, 4), 'little')
    read, write = UC_MEM_READ, UC_MEM_WRITE
    load = read, selected, 4, value
    if not converted:
        return (load,)
    condition, predicate = int(skip), int(not skip)
    return (
        (write, frame+8, 8, rbx), (write, frame+32, 8, rdx),
        (write, frame+41, 1, condition), (read, frame+41, 1, condition), (write, frame+41, 1, condition),
        (write, frame+40, 1, predicate), (write, frame+24, 8, rax), (write, frame+16, 8, r14),
        (read, frame+40, 1, predicate), load, (read, frame+40, 1, predicate),
        (read, frame+16, 8, r14), (read, frame+24, 8, rax),
        (read, frame+32, 8, rdx), (read, frame+8, 8, rbx),
    )


def trace_memory(vm, decision, join, converted, stats):
    stats.update(visits=0, source_loads=0, substitute_loads=0, reads=0, writes=0, flag_reloads=0)
    expected, actual = None, []

    def begin(cpu, pc, size, _):
        nonlocal expected
        assert expected is None
        skip = skips_load(cpu)
        expected = expected_memory(cpu, skip, converted)
        stats['source_loads'] += not skip
        stats['substitute_loads'] += skip and converted
        actual.clear()

    def memory(cpu, kind, address, size, value, _):
        if expected is None:
            return
        if kind == UC_MEM_READ:
            value = int.from_bytes(cpu.mem_read(address, size), 'little')
        actual.append((kind, address, size, value & ((1 << (size * 8)) - 1)))

    def finish(cpu, pc, size, _):
        nonlocal expected
        assert tuple(actual) == expected, (actual, expected)
        for kind, address, size, _ in actual:
            stats['reads' if kind == UC_MEM_READ else 'writes'] += 1
            stats['flag_reloads'] += converted and kind == UC_MEM_READ and size == 1 and address == cpu.reg_read(
                x.UC_X86_REG_RSP) - 48 + 40
        stats['visits'] += 1
        expected = None

    vm.hook_add(UC_HOOK_CODE, begin, begin=decision, end=decision)
    vm.hook_add(UC_HOOK_CODE, finish, begin=join, end=join)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)


def compare_restore_collisions(image):
    probe = RestoreSlotProbe(image)
    graph = {0: (1, 2), 1: (3,), 2: (3,), 3: ()}
    nop = Instruction('NOOP', 0, 0x10, ())
    cases = (*permutations((55, 119, 56)), *permutations((56, 120, 55)),
             (55, 119, 56, 120, 60, 124), (124, 60, 120, 56, 119, 55))
    results = []
    for registers in cases:
        code = tuple(Instruction('ADD64rr', 0, 0x20+i, ((1, r), (1, r), (1, 54))) for i, r in enumerate(registers))
        blocks = {0: (nop, nop), 1: code, 2: (nop, nop), 3: (nop, nop)}
        _, native, names, original, after = probe.restore(graph, 3, blocks, False, {}, mp.TEMPORARY_GPR_CANDIDATES)
        expected = mp.register_slot_order(registers)
        slots = {r: 'b1.' + probe.names[r] for r in registers}
        assert tuple(slots.values()) == names
        assert native[1] == tuple((r, r, slots[r]) for r in expected)
        saves, restores = mp.block_spill_records(tuple((r, slots[r]) for r in expected))
        assert after[1] == (*saves, *original[1], *restores)
        results.append(dict(insertion=[probe.names[r] for r in registers], restores=[probe.names[r] for r in expected]))
    return results


def audit(dll, library):
    result = compare_controls(dll, library, CONTROL, (9_999, 10_000), repetitions=8, trace=trace_memory)
    low, high = (result['results'][n] for n in (9_999, 10_000))
    assert low['source_region'] == high['source_region']
    counts = high['compression']['outcomes']
    assert high['linked_region']['memory'] == dict(
        visits=sum(counts.values()), source_loads=counts['execute'], substitute_loads=counts['skip'],
        reads=8*sum(counts.values()), writes=7*sum(counts.values()), flag_reloads=2*sum(counts.values()))
    result['restore_order_controls'] = compare_restore_collisions(pefile.PE(str(dll), fast_load=True))
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
