"""Compare register-save ordering and the executed stack slots of widened Windows PE loops."""

import argparse
from functools import partial
import gc
from itertools import permutations
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86 import X86_OP_MEM
import pefile
from unicorn import x86_const as x

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_loop import plan_read_stack_alignment
from . import audit_intel_vectorizer_read_pe as read_pe
from .audit_intel_pass_dispatch import observe_instruction_ranges
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vector_stack_alignment import AlignmentProbe, SAVE_DELTA, SCRATCH, class_tables
from .audit_intel_zlib_compilation import REFERENCE_SHA256, sha
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder, register_aliases, register_parents
from .vector_read_paths import run_fixture_trace
from .vector_read_profile import measure_source_profile


ORDER_GATE, ORDER_DONE, SMALL_SORT = 0x851e2a, 0x851f34, 0x34ad20
TRIPS = (0, 7, 8, 9, 16, 17)


def compare_workers(dll, vendor, widths):
    code, spans = observe_instruction_ranges(dll, vendor, {
        'choose_save_order': (ORDER_GATE, 0x851e6f), 'order_short_save_lists': (SMALL_SORT, 0x34ae23),
        'measure_saved_bytes': (0x852f44, 0x852f98)})
    assert code[ORDER_GATE].address + code[ORDER_GATE].size + code[ORDER_GATE].operands[0].mem.disp == read_pe.STACK_ALIGNMENT
    assert code[0x851e56].op_str == 'rdi, 0x20' and code[0x851e65].op_str == hex(SMALL_SORT)
    assert (code[0x34ad94].mnemonic, code[0x34ade7].mnemonic) == ('jbe', 'ja')
    probe = AlignmentProbe(vendor)
    candidates = class_tables(vendor)[0]
    ids = probe.names.index
    lists = list(permutations(('RCX', 'RDI', 'YMM6', 'YMM1')))
    lists.extend((('RAX', 'YMM3', 'RDI'), ('EAX', 'YMM6'), ('AL', 'RDI', 'YMM2'),
                  ('XMM5', 'ZMM1', 'YMM2'), ('YMM5', 'YMM5', 'RDX')))
    cases = []
    for names in lists:
        saved = tuple(map(ids, names))
        probe.put(probe.storage, f'{len(saved)}Q', *saved)
        probe.call(SMALL_SORT, probe.storage, probe.storage + len(saved) * 8, probe.context)
        ordered = probe.get(probe.storage, f'{len(saved)}Q')
        assert ordered == tuple(sorted(saved, key=widths.__getitem__, reverse=True))
        predicted = plan_read_stack_alignment(candidates, ordered, widths)
        scratch, padding, release = probe.replay(ordered)
        assert (scratch, padding, release) == (*predicted, -predicted.padding)
        cases.append(dict(input=names, stored=[probe.names[r] for r in ordered], scratch=probe.names[scratch], padding=padding))
    return dict(ranges=spans, cases=cases)


class FrameTrace(read_pe.NativeTrace):
    def __init__(self, machine, image, owner):
        super().__init__(machine, image, owner)
        self.lists = {}
        self.hooks += machine.watch((ORDER_GATE, ORDER_DONE, SCRATCH, SAVE_DELTA, *read_pe.FRAME_CALLS), self.capture_frames)

    def capture_frames(self, vm, pc, size, site):
        head = next(block for kind, block in reversed(self.events) if kind == 'lower')
        row = self.lists.setdefault(head, dict(saves=[], restores=[], scratch=[], padding=[]))
        if site in (SCRATCH, SAVE_DELTA):
            row['scratch' if site == SCRATCH else 'padding'].append(vm.reg_read(x.UC_X86_REG_R8D))
            return
        ptr = vm.reg_read(x.UC_X86_REG_R12 if site in (ORDER_GATE, ORDER_DONE) else x.UC_X86_REG_RDX)
        start, end = self.machine.get(ptr, '2Q')
        assert 0 <= end-start <= 8*32 and (end-start) % 8 == 0
        regs = tuple(r & 0xffff for r in self.machine.get(start, f'{(end-start)//8}Q')) if end > start else ()
        if site in (ORDER_GATE, ORDER_DONE):
            key = 'before' if site == ORDER_GATE else 'after'
            assert key not in row
            row[key] = regs
        else:
            row[read_pe.FRAME_CALLS[site] + 's'].append(regs)


def check_compiler(trace, source, graph, headers, decisions, symbols, *, aligned, names, widths):
    report = read_pe.check_graph(trace, source, graph, headers, decisions, symbols, align_stack=aligned)
    verified = {}
    for head, decision in zip((4, 6), (d for d in decisions if d['widened']), strict=True):
        row = trace.lists[head]
        initial, final = row['before'], row['after']
        assert initial == tuple(sorted(initial))
        wanted = tuple(sorted(initial, key=widths.__getitem__, reverse=True)) if aligned else initial
        assert final == wanted == decision['saves']
        assert row['saves'] == ([final, final] if aligned else [])
        assert row['restores'] == ([final[::-1], final[::-1]] if aligned else [])
        padding = -sum(widths[r] for r in final) & 15
        assert row['padding'] == ([padding, padding] if aligned else [])
        assert row['scratch'] == ([decision['stack_scratch']] * 2 if aligned else [])
        verified[head] = dict(allocator_order=[names[r] for r in initial], frame_order=[names[r] for r in final],
                              saved_bytes=sum(widths[r] for r in final), padding=padding if aligned else 0,
                              scratch=names[row['scratch'][0]] if aligned else None)
    return dict(checked=report['compared'], frames=verified)


def check_stack(folder, image, entry, base, aligned, saved_vectors):
    calls = b''.join(struct.pack('<4I', n, n, n, 0) for n in TRIPS)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    decoded, results = {}, {}
    for bias in (0, 16):
        data = run_fixture_trace(folder, image, entry, calls, '-DTRACE_VECTOR_FRAME', f'-DFRAME_BIAS={bias}', fixture_base=base)
        cursor = 0
        cases = []
        for n in TRIPS:
            path = []
            while True:
                pc, = struct.unpack_from('<I', data, cursor)
                cursor += 4
                if pc == 0xffffffff:
                    break
                path.append(pc)
            residue, = struct.unpack_from('<I', data, cursor)
            depth = struct.unpack_from(f'<{len(path)}i', data, cursor + 4)
            cursor += 4 + len(path)*4
            assert path[0] == entry and depth[0] == depth[-1] == 0 and residue == (24 - bias)
            for pc in set(path) - decoded.keys():
                decoded[pc] = next(decoder.disasm(image[pc:pc+15], pc))
            assert decoded[path[-1]].mnemonic == 'ret'
            stores, loads = [], []
            for pc, delta in zip(path, depth, strict=True):
                ins = decoded[pc]
                if ins.mnemonic != 'vmovdqu':
                    continue
                a, b = ins.operands
                store = a.type == X86_OP_MEM
                mem, reg = (a, b) if store else (b, a)
                if mem.type != X86_OP_MEM or ins.reg_name(mem.mem.base) != 'rsp':
                    continue
                assert mem.size == 32 and not mem.mem.index and not mem.mem.disp
                slot = (ins.reg_name(reg.reg).upper(), delta, (residue - delta) & 31)
                (stores if store else loads).append(slot)
            assert stores == list(reversed(loads)), (n, stores, loads)
            assert [reg for reg, _, _ in stores] == (saved_vectors if n else []), (n, stores, saved_vectors)
            if aligned:
                assert all(modulo == 0 for _, _, modulo in stores)
            cases.append(dict(trips=n, maximum_depth=max(depth), vector_slots=stores))
        assert cursor == len(data)
        results[bias] = cases
    return results


def audit(dll, cc):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results = {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        catalog = register_aliases(tool)
        target = target_registers(vendor, llvm_lift_tables(tool), catalog)
        names = register_parents(tool)[0]
        workers = compare_workers(dll, vendor, target.widths)
        for name, flags in (('round', ('FIRST_READ_ROUND',)), *((f'addends_{n}', (f'FIRST_READ_CONSTANTS={n}',)) for n in (3, 6, 9))):
            module, raw, section, symbols, _ = read_pe.compile_pe(folder, cc, defines=flags)
            caller = symbols['read_both']
            decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
            wire, _, _, measured = measure_source_profile(folder, module, raw, read_pe.WORKLOAD, filename=read_pe.MODULE)
            modes = []
            for aligned in (False, True):
                checker = partial(check_compiler, aligned=aligned, names=names, widths=target.widths)
                placements = []
                for base in BASES:
                    graph = read_pe.build(module, section, decoded, wire, tool, base)
                    report, linked = read_pe.run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, graph,
                                                      target, True, align_stack=aligned, trace_type=FrameTrace, check_vectorization=checker)
                    assert report['checked_passes'] == 14
                    frames = report['vectorization']['frames']
                    regs = [r for r in frames[4]['frame_order'] if r.startswith('YMM')]
                    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
                    source = check_stack(folder, mapped, caller, base, False, [])
                    offset = report['output_rva']
                    entry = offset + report['ranges'][caller][0][0]
                    cpu = check_stack(folder, mapped.ljust(offset, b'\0') + linked, entry, base, aligned, regs)
                    placements.append(dict(aligned=aligned, frames=frames, linked_bytes=len(linked), linked_sha256=report['linked_sha256'],
                                           symbolic_inputs_sha256=report['symbolic_inputs_sha256'], source=source, linked=cpu))
                    gc.collect()
                assert placements[0] == placements[1]
                modes.append(placements[0])
            assert modes[0]['linked_sha256'] != modes[1]['linked_sha256']
            results[name] = dict(pe_sha256=sha(raw), measured=measured, configurations=modes)
    return dict(dll_sha256=REFERENCE_SHA256, placements=BASES, workers=workers, cases=results,
                scope='The Intel compiler ran with modeled Windows services. Both incoming stack alignments were exercised '
                      'on x86-64 hardware. The PE fixtures return their loop counts and the trace records the actual stack pointer '
                      'at each instruction in the original and linked functions. The short-list sort is checked separately.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
