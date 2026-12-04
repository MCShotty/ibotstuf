"""Check Intel's predicated loads and stores against the source program during ordinary decompression."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple
import zlib

import capstone
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE, x86_const as x

from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_alignment_retention import controlled_profiles
from .audit_intel_zlib_branch_conversion import observe_pass
from .audit_intel_zlib_pe_pipeline import compare_run
from .llvm19_mc import build_encoder
from .zlib_workload import ZlibMachine, workload_inputs


class SourceEffect(NamedTuple):
    skip: bool
    register: int
    register_value: int
    sp: int
    accesses: tuple
    written: dict


def byte_copy(vm):
    bp, di, r8, sp, flags = (vm.reg_read(r) for r in (
        x.UC_X86_REG_RBP, x.UC_X86_REG_RDI, x.UC_X86_REG_R8, x.UC_X86_REG_RSP, x.UC_X86_REG_EFLAGS))
    skip = not bool(flags & 0x40)  # JNE skips the copy.
    address, target = bp + 4, di + 4
    value = bytes(vm.mem_read(target if skip else address, 1))
    return SourceEffect(skip, x.UC_X86_REG_R8, r8 if skip else di + 5, sp,
                        ((UC_MEM_READ, address, 1), (UC_MEM_WRITE, target, 1)), {target: value})


def indexed_words(vm):
    sp, si, cx, ax, r9, flags = (vm.reg_read(r) for r in (
        x.UC_X86_REG_RSP, x.UC_X86_REG_RSI, x.UC_X86_REG_RCX, x.UC_X86_REG_AX, x.UC_X86_REG_R9, x.UC_X86_REG_EFLAGS))
    skip = bool(flags & 0x40)  # JE skips both stores.
    slot = sp + 2 * cx + 96
    original = bytes(vm.mem_read(slot, 2))
    word = int.from_bytes(original, 'little')
    output = si + 2 * word
    writes = {slot: original} if skip else {output: struct.pack('<H', ax), slot: struct.pack('<H', (word+1) & 0xffff)}
    return SourceEffect(skip, x.UC_X86_REG_R9, r9 if skip else word, sp,
                        ((UC_MEM_READ, slot, 2), (UC_MEM_WRITE, output, 2), (UC_MEM_WRITE, slot, 2)), writes)


def expected_accesses(state, converted):
    if not converted:
        return () if state.skip else state.accesses
    # Private 24-byte frame. The memory operations in a skipped arm use its first slot.
    frame = state.sp - 24
    contents = tuple((kind, frame if state.skip else address, size) for kind, address, size in state.accesses)
    return ((UC_MEM_WRITE, frame+17, 1), (UC_MEM_READ, frame+17, 1), (UC_MEM_WRITE, frame+17, 1),
            (UC_MEM_WRITE, frame+16, 1), (UC_MEM_WRITE, frame+8, 8), *contents, (UC_MEM_READ, frame+8, 8))


def unique_offset(data, needle, spans):
    matches = [data.index(needle, *span) for span in spans if span and data.count(needle, *span)]
    assert len(matches) == 1 and sum(data.count(needle, *span) for span in spans if span) == 1
    return matches[0]


def run_inflate(raw, module, loaded, profile, head, join_prefix_length, effect, *, linked=b'', output=0,
                spans=(), converted=False):
    guest = ZlibMachine(raw, loaded, linked=linked, output_rva=output)
    owner, branch, join = profile['scaled_function'][0], profile['branch_rva'], profile['target_rva']
    head_pc, join_pc = loaded + branch, loaded + join
    snippet = {}
    if linked:
        prefix = module.get_data(head, branch - head)
        pos = unique_offset(linked, prefix, spans) + len(prefix)
        join_pos = unique_offset(linked, module.get_data(join, join_prefix_length), spans)
        head_pc, join_pc = guest.output + pos, guest.output + join_pos
        if converted:
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            rows = []
            for row in cs.disasm(linked[pos:pos + 160], pos):
                rows.append([row.mnemonic, row.op_str])
                if (row.mnemonic, row.op_str) == ('lea', 'rsp, [rsp + 0x18]'):
                    break
            assert rows[0] == ['lea', 'rsp, [rsp - 0x18]'] and rows[-1] == ['lea', 'rsp, [rsp + 0x18]']
            snippet = dict(offset=pos, join_offset=join_pos, instructions=rows,
                           x64=linked[pos:row.address + row.size].hex())

    entries = checked_accesses = 0
    outcomes, redirected = Counter(), Counter()
    sequence, outputs = bytearray(), []
    pending = None
    accesses = []

    def enter(vm, pc, size, _):
        nonlocal entries
        entries += 1
        if linked:
            vm.reg_write(x.UC_X86_REG_RIP, guest.output + spans[0][0])

    def start(vm, pc, size, _):
        nonlocal pending
        assert pending is None
        pending = effect(vm)
        accesses.clear()

    def memory(vm, kind, address, size, value, _):
        if pending is not None:
            accesses.append((kind, address, size))

    def finish(vm, pc, size, _):
        nonlocal pending, checked_accesses
        if pending is None:  # Other original predecessors also reach this join.
            return
        assert vm.reg_read(pending.register) == pending.register_value and vm.reg_read(x.UC_X86_REG_RSP) == pending.sp
        for address, contents in pending.written.items():
            assert bytes(vm.mem_read(address, len(contents))) == contents
        expected = expected_accesses(pending, converted)
        assert tuple(accesses) == expected, (hex(branch), pending.skip, accesses, expected)
        checked_accesses += len(accesses)
        if converted and pending.skip:
            redirected.update('reads' if kind == UC_MEM_READ else 'writes' for kind, _, _ in pending.accesses)
        outcomes['skip' if pending.skip else 'execute'] += 1
        sequence.append(pending.skip)
        pending = None

    guest.vm.hook_add(UC_HOOK_CODE, enter, begin=loaded+owner, end=loaded+owner)
    guest.vm.hook_add(UC_HOOK_CODE, start, begin=head_pc, end=head_pc)
    guest.vm.hook_add(UC_HOOK_CODE, finish, begin=join_pc, end=join_pc)
    guest.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    for label, body in workload_inputs().items():
        for level in (0, 1, 6, 9):
            packed = zlib.compress(body, level)
            src, dest = guest.buffer(packed), guest.allocate(len(body) + 16)
            length = guest.buffer(struct.pack('<I', len(body) + 16))
            assert guest.call('uncompress', dest, length, src, len(packed)) == 0 and pending is None
            actual = bytes(guest.vm.mem_read(dest, guest.uint32(length)))
            assert actual == body
            outputs.append([label, level, hashlib.sha256(actual).hexdigest()])
    assert entries and outcomes['skip'] and outcomes['execute']
    return (dict(entries=entries, decisions=dict(sorted(outcomes.items())), outcomes_sha256=z.sha(sequence),
                 outputs=outputs), dict(checked_accesses=checked_accesses, redirected=dict(sorted(redirected.items()))),
            snippet)


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    cases = ((0xC02C, 0xC03B, 128, 8, byte_copy), (0x104C0, 0x104C8, 16, 7, indexed_words))
    results = []
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for head, branch, multiplier, join_prefix, effect in cases:
            profile, wires = controlled_profiles(module, raw, (9_999, 10_000), branch=branch, repetitions=multiplier)
            assert sum(a != b for a, b in zip(*wires.values(), strict=True)) == 1
            owner = profile['scaled_function'][0]
            baseline, source_accesses, _ = run_inflate(raw, module, z.BASES[0], profile, head, join_prefix, effect)
            checks = {}
            for misses, wire in wires.items():
                converted = misses == 10_000
                for loaded in z.BASES:
                    def inspect(machine, built, ranges):
                        actual, accesses, snippet = run_inflate(raw, module, loaded, profile, head, join_prefix, effect,
                            linked=built[-1], output=machine.output-loaded, spans=ranges[owner], converted=converted)
                        assert actual == baseline
                        if not converted:
                            assert accesses == source_accesses
                        return dict(memory=accesses, region=snippet,
                                    native_pass=observe_pass(machine, image, owner, head, tool, converted))

                    result = compare_run(*inputs, wire, loaded, tool, inspect=inspect)
                    assert result['decisions']['misprediction_regions'] == result['native_pass']['rewrites'] == int(converted)
                    assert result['native_pass']['taken_misses'] == misses
                    if misses in checks:
                        assert checks[misses] == result
                    else:
                        checks[misses] = result
                    gc.collect()
            results.append(dict(profile=profile, hash_by_misses={n: z.sha(w) for n, w in wires.items()},
                                source=baseline, source_memory=source_accesses, controls=checks))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, llvm_version=version,
                load_addresses=z.BASES, cases=results)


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
