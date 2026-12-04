"""Run Intel's scanner, profile gate and three native decode workers in the same translator frame."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct

import capstone
from capstone.x86_const import X86_OP_IMM
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.direct_function_discovery import decoder_window, direct_function_candidates, profiled_candidate_windows
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_leaf_candidate_discovery import (
    BEGIN, CALLER_SITE, CHILD, CONFIGURE, SCAN_OPTIONS, START, STOP, TAIL_SITES, SectionScanner,
    decoded_transfers, solver_profiles,
)
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_tail_layout import CHILD_END, END
from .audit_intel_x86_native_decode import RETURN, STACK, TLS
from .audit_package_profile_records import ACCUMULATE, RecordAttachmentProbe


FRAME = STACK + 0x9000
WINDOW_READY, START_WORKER, WORKER_RETURN = 0x181BB0, 0x181C3A, 0x181CCD
EFFECTIVE_WINDOW, DECODE_BODY = 0x1a3709, 0x1a3725


class DecodeWindowProbe(SectionScanner):
    section_start = START
    allow_indirect = False

    def __init__(self, image):
        super().__init__(image)
        self.runtime(image)
        self.put(TLS + 0x58, 'Q', TLS + 0x180)
        self.put(TLS + 0x180, 'Q', TLS + 0x250)

    def runtime(self, image):
        # Single-threaded Win64 synchronization and heap services used by the packaged LLVM MC decoder.
        completed, allocations, free_blocks = set(), {}, {}

        def allocate(length):
            size = max(1, length)
            capacity = (size + 15) & -16
            if getattr(self, 'reuse_heap_blocks', False) and free_blocks.get(capacity):
                address = free_blocks[capacity].pop()
                assert address not in self.allocations
                self.allocations.add(address)
                self.vm.mem_write(address, bytes(size))
            else:
                address = self.reserve(size)
            allocations[address] = length
            return address

        def release(address):
            length = allocations.pop(address)
            self.allocations.remove(address)
            if getattr(self, 'reuse_heap_blocks', False):
                capacity = (max(1, length) + 15) & -16
                free_blocks.setdefault(capacity, []).append(address)

        def service(vm, pc, size, name):
            rcx, _, r8, r9 = (vm.reg_read(r) for r in (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX,
                                                        reg.UC_X86_REG_R8, reg.UC_X86_REG_R9))
            value = 1
            if name == 'InitOnceBeginInitialize':
                self.put(r8, 'I', rcx not in completed)
            elif name == 'InitOnceComplete':
                completed.add(rcx)
            elif name == 'HeapAlloc':
                value = allocate(r8)
            elif name == 'HeapReAlloc':
                old = allocations[r8]
                if vm.reg_read(reg.UC_X86_REG_RDX) & 0x10:
                    value = r8 if r9 <= old else 0
                    if value:
                        allocations[value] = r9
                else:
                    value = allocate(r9)
                    if min(r9, old):
                        vm.mem_write(value, bytes(vm.mem_read(r8, min(r9, old))))
                    release(r8)
            elif name == 'HeapSize':
                value = allocations[r8]
            elif name == 'HeapFree' and r8:
                release(r8)
            vm.reg_write(reg.UC_X86_REG_RAX, value)

        names = ('EnterCriticalSection', 'LeaveCriticalSection', 'AcquireSRWLockExclusive', 'ReleaseSRWLockExclusive',
                 'InitOnceBeginInitialize', 'InitOnceComplete', 'HeapAlloc', 'HeapReAlloc', 'HeapSize', 'HeapFree')
        addresses = {name: RETURN + 0x10 + i * 8 for i, name in enumerate(names)}
        for lib in image.DIRECTORY_ENTRY_IMPORT:
            for imp in lib.imports:
                name = (imp.name or b'').decode('ascii')
                if name in addresses:
                    stub = addresses[name]
                    self.vm.mem_write(stub, b'\xc3')
                    self.put(imp.address, 'Q', stub)
                    self.vm.hook_add(UC_HOOK_CODE, service, user_data=name, begin=stub, end=stub)

    def run(self, start, stop):
        self.vm.emu_start(self.base + start, self.base + stop, count=180_000_000)
        assert self.vm.reg_read(reg.UC_X86_REG_RIP) == self.base + stop

    def outer_registers(self, loaded, end):
        for r, value in ((reg.UC_X86_REG_RSP, FRAME - 0x80), (reg.UC_X86_REG_RBP, FRAME),
                         (reg.UC_X86_REG_R13, FRAME + 0x600), (reg.UC_X86_REG_R14, FRAME + 0xBD0),
                         (reg.UC_X86_REG_R15, loaded + self.section_start), (reg.UC_X86_REG_R12, loaded + end),
                         (reg.UC_X86_REG_RSI, FRAME + 0xC70), (reg.UC_X86_REG_XMM6, 0)):
            self.vm.reg_write(r, value)

    def attach_profile(self, loaded, rows):
        self.attach_outgoing(FRAME + 0x40, loaded, rows)
        profile, = self.get(FRAME + 0x2A8, 'Q')
        self.tree(profile + 0x20, 0x80)
        expected = {}
        for (src, dst), count in rows.items():
            # With a single row per pair and zero miss words the incoming vectors use the same layout.
            self.put(STACK + 0x10008 + 0x28, 'Q', 0)
            self.vm.reg_write(reg.UC_X86_REG_R9, count)
            self.call(ACCUMULATE, profile + 0x10, loaded + dst, loaded + src)
            expected.setdefault(loaded + dst, {})[loaded + src] = count, 0
        assert RecordAttachmentProbe.read_tree(self, profile + 0x20) == expected

    def prepare_frame(self, raw, loaded, extents, rows):
        end = self.section_start + len(raw)
        mapped = list(self.vm.mem_regions())
        for page in range((loaded + self.section_start) & -4096, loaded + end, 4096):
            if not any(first <= page <= last for first, last, _ in mapped):
                self.vm.mem_map(page, 4096, UC_PROT_READ)
        self.vm.mem_write(loaded + self.section_start, raw)
        options, off = self.reserve(0x298), self.reserve(0x38)
        self.put(self.base + OPTIONS_GLOBAL, 'Q', options)
        for field in (0x1C8, 0x290):
            self.put(options + field, 'Q', off)
        self.outer_registers(loaded, end)
        self.run(0x180BE0, 0x180F6C)  # Translator context and its native containers.
        self.run(0x181251, 0x18126A)  # The five original x86 target registrations.
        self.put(FRAME + 0xBD0, 'Q', loaded + end)
        for start_rva, end_rva in extents:
            key = self.reserve(8)
            self.put(key, 'Q', loaded + start_rva)
            field = self.call(0x141110, FRAME + 0x150, key)
            self.put(field, 'Q', loaded + end_rva)

        if rows is not None:
            self.attach_profile(loaded, rows)

        self.outer_registers(loaded, end)
        self.run(0x18148A, 0x1814D1)
        self.run(0x181658, CONFIGURE)
        self.run(SCAN_OPTIONS, STOP)  # The external candidate file is absent.
        self.run(0x1A1689, 0x18167A)  # Run the scanner's tree destruction and return after the skipped file destructor.

    def decode(self, raw, loaded, extents, rows):
        self.prepare_frame(raw, loaded, extents, rows)
        end = self.section_start + len(raw)
        calls, jumps, _, _ = decoded_transfers(raw, self.section_start, allow_indirect=self.allow_indirect)
        expected = direct_function_candidates(self.section_start, end, calls, jumps,
                                              profile_sources=None if rows is None else {s for s, _ in rows})
        starts = self.keys(FRAME + 0xB60, loaded)
        assert starts == expected.starts
        windows = profiled_candidate_windows(starts, end, extents, None if rows is None else {d for _, d in rows})
        observed, decoded, returned = [], [], []
        current = limit = effective = None
        checked_length = entered_body = passes_length = False

        def registered():
            return {a - loaded for a, _ in self.read_index(FRAME + 0xc0)}

        seen = registered()
        assert not seen
        self.window_outputs = []
        self.decode_gates = []

        def observe(vm, pc, size, _):
            nonlocal current, limit, effective, checked_length, entered_body, passes_length
            pc -= self.base
            start = self.get(FRAME + 0xB50, 'Q')[0] - loaded
            if pc == WINDOW_READY:
                observed.append((start, self.get(FRAME + 0x5F0, 'Q')[0] - loaded))
            elif pc == START_WORKER:
                current = start
                decoded.append(start)
                limit = self.get(FRAME + 0x5f0, 'Q')[0] - loaded
                effective, passes_length = decoder_window(start, limit, self.keys(FRAME + 0x278, loaded))
                checked_length = entered_body = False
            elif pc == EFFECTIVE_WINDOW:
                assert start == current and vm.reg_read(reg.UC_X86_REG_R10) == loaded + effective
                checked_length = True
            elif pc == DECODE_BODY:
                assert checked_length and passes_length
                entered_body = True
            elif pc == WORKER_RETURN:
                assert start == current and checked_length and entered_body == passes_length
                returned.append(vm.reg_read(reg.UC_X86_REG_AL))
                assert entered_body or not returned[-1]
                self.decode_gates.append((start, limit, effective, entered_body))
            else:
                assert start == current
                now = registered()
                new = sorted(now - seen)
                end_rva = self.get(FRAME + 0x5f0, 'Q')[0] - loaded
                assert seen <= now and all(start <= a < end_rva for a in new)
                assert (start in new) == bool(returned[-1])
                assert returned[-1] or not new
                self.window_outputs.append((start, end_rva, new))
                seen.update(new)

        for pc in (WINDOW_READY, START_WORKER, EFFECTIVE_WINDOW, DECODE_BODY, WORKER_RETURN, 0x181d5a):
            self.vm.hook_add(UC_HOOK_CODE, observe, begin=self.base + pc, end=self.base + pc)
        self.run(0x18167A, 0x1818BD)
        assert observed == [(a, b) for a, b, _ in windows]
        assert decoded == [a for a, _, admitted in windows if admitted]
        functions = {a - loaded: pointer for a, pointer in self.read_index(FRAME + 0xC0)}
        assert len(returned) == len(decoded) == len(self.window_outputs) and set(functions) == seen
        return windows, functions

    def scoring_graph(self, pointer, start, loaded, raw, rows):
        address, length = self.get(pointer, '2Q')
        assert address == loaded + start
        expected_length = {CHILD: CHILD_END - CHILD, BEGIN: END - BEGIN}[start]
        assert length == expected_length
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        offset = start - self.section_start
        code = tuple(md.disasm(raw[offset:offset + length], start))
        assert code[-1].address + code[-1].size == start + length
        first, last, _ = self.get(pointer + 0x40, '3Q')
        blocks, seen, heads = [], [], {start}
        incoming = Counter()
        for (_, dest), count in (rows or {}).items():
            incoming[dest] += count
        lookup = {inst.address: inst for inst in code}
        for addr in range(first, last, 8):
            block, = self.get(addr, 'Q')
            begin, size = self.get(block + 0x198, '2Q')
            h, n = self.get(block, '2Q')
            node, = self.get(h, 'Q')
            pcs, count = [], incoming[begin - loaded]
            while node != h:
                inst_ptr, = self.get(node + 16, 'Q')
                target, loc, samples = self.get(inst_ptr + 0x48, '3Q')
                kind, = self.get(inst_ptr + 0x88, 'I')
                pc = loc - loaded
                inst = lookup[pc]
                if inst.group(capstone.CS_GRP_JUMP):
                    assert inst.operands[0].type == X86_OP_IMM
                    dst = inst.operands[0].imm
                    assert (kind, target) == (2 if inst.mnemonic == 'jmp' else 3, loaded + dst)
                    if start <= dst < start + length:
                        heads.add(dst)
                    heads.add(pc + inst.size)
                    assert samples == (rows or {}).get((pc, dst), 0)
                    count = max(count, samples)
                elif inst.group(capstone.CS_GRP_RET):
                    assert kind == 8
                    heads.add(pc + inst.size)
                pcs.append(pc)
                node, = self.get(node, 'Q')
            assert pcs and n == len(pcs) and pcs[0] == begin - loaded
            assert pcs[-1] + lookup[pcs[-1]].size == pcs[0] + size
            assert self.get(block + 0x1C0, 'Q') == (count,)
            blocks.append(dict(offset=pcs[0] - start, bytes=size, instructions=n, initial_count=count))
            seen.extend(pcs)
        assert seen == [ins.address for ins in code]
        assert [blk['offset'] for blk in blocks] == sorted(h - start for h in heads if h < start + length)
        return dict(rva=start, bytes=length, blocks=blocks)


def compare(image):
    text = image.get_section_by_rva(BEGIN)
    extents = exception_function_extents(image, text)
    end = extent_at(extents, CALLER_SITE)[1]
    selected = tuple((a, b) for a, b in extents if START <= a < end)
    raw = image.get_data(START, end - START)
    changed = bytearray(raw)
    struct.pack_into('<i', changed, 0x86B8CC + 1 - START, CHILD - 0x86B8CC - 5)
    profiles = dict(solver_profiles(image, decoded_transfers(raw, START)[2]))
    by_load = []
    for loaded in BASES:
        results = []
        for shared_site in (False, True):
            data = bytes(changed) if shared_site else raw
            for profile, rows in profiles.items():
                probe = DecodeWindowProbe(image)
                windows, functions = probe.decode(data, loaded, selected, rows)
                scoring = [probe.scoring_graph(functions[a], a, loaded, data, rows) for a in (BEGIN, CHILD)
                           if a in functions]
                assert (CHILD in functions) == shared_site and BEGIN in functions
                results.append(dict(profile=profile, extra_jump=shared_site, tested_windows=windows,
                                    decoded_rvas=sorted(functions), scoring=scoring))
                del probe
                gc.collect()
        by_load.append(results)
    assert by_load[0] == by_load[1]
    for original, control in zip(by_load[0][:len(profiles)], by_load[0][len(profiles):], strict=True):
        assert original['profile'] == control['profile']
        assert original['scoring'][0] == control['scoring'][0]
    return dict(sha256=REFERENCE_SHA256, scanned_rvas=[START, end], loaded=BASES,
                supplied_exception_ranges=selected, replays=sum(map(len, by_load)), cases=by_load[0],
                scope=['Original scanner, incoming-address gate, recursive decode and function-index insertion',
                       'Branch counts are measured taken direct transfers. Incoming and outgoing miss counts are zero',
                       'Each PE exception extent in the scanned region comes from the version-pinned source image',
                       'Scoring block counts are the values immediately after decode, before range expansion'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    args.out.write_text(json.dumps(compare(image), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
