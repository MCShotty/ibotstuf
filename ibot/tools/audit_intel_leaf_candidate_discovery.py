"""Compare Intel's section scanner with direct-call and shared-jump discovery on real PE code."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import capstone
from capstone.x86_const import X86_OP_IMM
import pefile
from unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.direct_function_discovery import direct_function_candidates
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_pe_switch_profile import PackagedDiscovery
from .audit_intel_profiled_distance_score import EVIDENCE, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD
from .audit_intel_thunk_target_discovery import CONFIGURE, INSTRUCTION_STARTS, SCAN
from .audit_intel_x86_native_decode import HEAP, STACK
from .audit_package_profile_records import ACCUMULATE, RecordAttachmentProbe


START, CALLER_SITE = 0x86A390, 0x86D523
TAIL_SITES = (0x86B772, 0x86B7A1)
SCAN_OPTIONS, SCANNED, CHANGED, STOP = 0x19F4A4, 0x1A0C11, 0x1A0CD0, 0x1A15FF
RANGES = {
    'strict_discovery_option': (0x662A6, 0x66337),
    'direct_call_gate': (0x1A0863, 0x1A090C),
    'record_call_destination': (0x1A0981, 0x1A09BA),
    'group_jump_sources_by_owner': (0x1A1369, 0x1A1418),
    'promote_shared_jump_target': (0x1A1440, 0x1A146C),
    'repeat_candidate_walk': (0x1A156A, 0x1A15A9),
}


def decoded_transfers(raw, start, *, allow_indirect=False):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    calls, jumps, ends, instructions = [], [], {}, []
    for row in md.disasm(raw, start):
        instructions.append(row.address)
        call, jump = row.group(capstone.CS_GRP_CALL), row.group(capstone.CS_GRP_JUMP)
        if call or jump:
            if allow_indirect and row.operands[0].type != X86_OP_IMM:
                continue
            assert row.operands[0].type == X86_OP_IMM, 'This comparison covers direct control transfers'
            target = row.operands[0].imm
            (calls if call else jumps).append((row.address, target))
            ends[row.address + row.size] = row.address, target, jump and row.mnemonic != 'jmp'
    assert instructions and row.address + row.size == start + len(raw)
    return calls, jumps, ends, instructions


def solver_profiles(image, ends):
    """Count observed taken direct transfers whose sources are in the scanned slice."""
    solver = ExtTSPLayoutProbe(image)
    counts, previous = Counter(), None

    def trace(vm, pc, size, _):
        nonlocal previous
        if previous is not None:
            source, target, conditional = previous
            if pc == target:
                counts[source, target] += 1
            else:
                assert conditional and pc in ends and ends[pc] == previous, (hex(source), hex(pc))
        previous = ends.get(pc + size)

    solver.machine.hook_add(UC_HOOK_BLOCK, trace)
    old = json.loads((EVIDENCE / 'profiled-tail-layout.json').read_bytes())
    by_profile = {case['taken_eighths']: case for case in old['workloads']}
    for eighths in solver_workloads(image, solver):
        pair = by_profile[eighths]
        assert counts[CALLER_SITE, BEGIN] == pair['caller_entries']
        assert [counts[site, CHILD] for site in TAIL_SITES] == [n for _, n in pair['tail_sites_and_counts']]
        yield eighths, dict(counts)
        counts.clear()
        previous = None


class SectionScanner(PackagedDiscovery):
    def tree(self, obj, node_size):
        head = self.reserve(node_size)
        self.put(head, '3QH', head, head, head, 0x101)
        self.put(obj, '2Q', head, 0)

    def hash_table(self, obj):
        head, buckets = self.reserve(0x20), self.reserve(128)
        self.put(head, '2Q', head, head)
        self.put(buckets, '16Q', *(head,) * 16)
        self.put(obj, 'f4x7Q', 1.0, head, 0, buckets, buckets + 128, buckets + 128, 7, 8)

    def keys(self, obj, loaded):
        head, count = self.get(obj, '2Q')
        todo = [self.get(head + 8, 'Q')[0]]
        result = set()
        while todo:
            ptr = todo.pop()
            if ptr != head:
                left, _, right, key = self.get(ptr, '3Q8xQ')
                assert key - loaded not in result
                result.add(key - loaded)
                todo.extend((left, right))
        assert len(result) == count
        return tuple(sorted(result))

    def attach_outgoing(self, context, loaded, counts):
        profile = self.reserve(0x48)
        self.tree(profile + 0x10, 0x80)
        self.put(context + 0x268, 'Q', profile)
        expected = {}
        for (src, dst), count in sorted(counts.items()):
            self.put(STACK + 0x10008 + 0x28, 'Q', 0)
            self.vm.reg_write(reg.UC_X86_REG_R9, count)
            self.call(ACCUMULATE, profile, loaded + src, loaded + dst)
            expected.setdefault(loaded + src, {})[loaded + dst] = count, 0
        assert RecordAttachmentProbe.read_tree(self, profile + 0x10) == expected

    def scan(self, raw, start, loaded, counts, strict=False, *, allow_indirect=False):
        calls, jumps, _, heads = decoded_transfers(raw, start, allow_indirect=allow_indirect)
        expected = direct_function_candidates(start, start + len(raw), calls, jumps, strict=strict,
                                              profile_sources=None if counts is None else {s for s, _ in counts})
        self.cursor, self.allocations = HEAP, set()
        vm, base = self.vm, self.base
        vm.mem_write(loaded + start, raw)
        context, candidates, continuations, endptr = (self.reserve(n) for n in (0x300, 16, 0x40, 8))
        self.tree(candidates, 0x28)
        self.tree(context + 0x1E8, 0x28)
        for table in (context, context + 0x1A8, continuations):
            self.hash_table(table)
        options, debug, mode = (self.reserve(n) for n in (0x298, 0x38, 0x38))
        self.put(base + OPTIONS_GLOBAL, 'Q', options)
        self.put(options + 0x1C8, 'Q', debug)
        self.put(options + 0x290, 'Q', mode)
        self.put(mode + 0x30, 'I', strict)
        if counts is not None:
            self.attach_outgoing(context, loaded, counts)
        self.put(base + INSTRUCTION_STARTS, '3Q', 0, 0, 0)
        self.put(endptr, 'Q', loaded + start + len(raw))
        stack = STACK + 0x10008
        self.put(stack + 0x28, 'Q', continuations)
        for r, v in ((reg.UC_X86_REG_RSP, stack), (reg.UC_X86_REG_RCX, context), (reg.UC_X86_REG_RDX, loaded + start),
                     (reg.UC_X86_REG_R8, endptr), (reg.UC_X86_REG_R9, candidates)):
            vm.reg_write(r, v)
        vm.emu_start(base + SCAN, base + CONFIGURE, count=1000)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == base + CONFIGURE
        # Resume after optional FuncInfoByIdaPro file input with discovery debug off.
        observed = []

        def capture(vm, pc, size, data):
            if pc == base + SCANNED:
                observed.append(self.keys(candidates, loaded))
            else:
                frame = vm.reg_read(reg.UC_X86_REG_RBP)
                group = self.keys(frame + 0x330, loaded)
                if group:
                    observed.append(group)

        hooks = [vm.hook_add(UC_HOOK_CODE, capture, begin=base + pc, end=base + pc) for pc in (SCANNED, CHANGED)]
        try:
            vm.emu_start(base + SCAN_OPTIONS, base + STOP, count=40_000_000)
        finally:
            for hook in hooks:
                vm.hook_del(hook)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == base + STOP
        first, last, _ = self.get(base + INSTRUCTION_STARTS, '3Q')
        assert last == first + 8 * len(heads)
        assert self.get(first, f'{len(heads)}Q') == tuple(loaded + h for h in heads)
        indexed = self.keys(context + 0x1E8, loaded)
        assert indexed == tuple(sorted({t for _, t in calls + jumps}))
        assert tuple(observed) == (expected.call_seeds, *expected.promotions), (observed, expected)
        assert self.keys(candidates, loaded) == expected.starts
        return dict(call_seeds=expected.call_seeds, jump_promotions=expected.promotions, final=expected.starts,
                    instructions=len(heads), distinct_direct_targets=len(indexed))


def control_image():
    start, size = 0x1000, 0xD0
    raw = bytearray(b'\x90' * size)
    for i, target in enumerate((0x30, 0x60, 0x90, 0xC0)):
        struct.pack_into('<Bi', raw, i * 5, 0xE8, target - i * 5 - 5)
    # The two sources for 0x78 initially share an owner. Adding 0x48 separates them.
    for source, target in ((0x65, 0x48), (0x95, 0x48), (0x35, 0x78), (0x50, 0x78),
                           (0x40, 0xA8), (0xC5, 0xA8)):
        struct.pack_into('<Bi', raw, source, 0xE9, target - source - 5)
    return start, bytes(raw)


def compare(image):
    section = image.get_section_by_rva(BEGIN)
    extents = exception_function_extents(image, section)
    assert all(extent_at(extents, addr) is None for addr in (CHILD, BEGIN))
    end = extent_at(extents, CALLER_SITE)[1]
    raw = image.get_data(START, end - START)
    calls, jumps, ends, _ = decoded_transfers(raw, START)
    assert [s for s, d in calls if d == BEGIN] == [CALLER_SITE]
    assert [s for s, d in jumps if d == CHILD] == list(TAIL_SITES)
    profiles = dict(solver_profiles(image, ends))
    scanner = SectionScanner(image)
    start, control = control_image()
    by_load = []
    for loaded in BASES:
        cases = []
        page = (loaded + START) & -4096
        scanner.vm.mem_map(page, ((loaded + end + 4095) & -4096) - page, UC_PROT_READ)

        def check(name, data, rows, strict=False):
            result = scanner.scan(data, START, loaded, rows, strict)
            cases.append((name, result))
            return result

        natural = check('no_profile', raw, None)
        assert BEGIN in natural['final'] and CHILD not in natural['final']
        assert check('empty_attached_profile', raw, {}) == natural
        for eighths, counts in profiles.items():
            assert check(f'measured_{eighths}', raw, counts) == natural
        first = bytearray(raw)
        first[TAIL_SITES[0] - START] = 0xE8
        changed = check('one_tail_replaced_by_call', bytes(first), {})
        assert CHILD in changed['call_seeds']
        other_site = 0x86B8CC
        assert raw[other_site - START] == 0xE9
        other = bytearray(raw)
        struct.pack_into('<i', other, other_site + 1 - START, CHILD - other_site - 5)
        assert CHILD not in check('two_source_owners_without_profile', bytes(other), None)['final']
        assert check('two_source_owners_with_profile', bytes(other), {})['jump_promotions'] == ((CHILD,),)
        assert not check('strict_empty', raw, {}, True)['final']
        assert check('strict_source_key_at_caller', raw, {(BEGIN, CHILD): 0}, True)['final'] == (BEGIN,)
        for attached in (None, {}):
            result = scanner.scan(control, start, loaded, attached)
            want = () if attached is None else ((start + 0x48,), (start + 0x78,))
            assert result['jump_promotions'] == want and start + 0xA8 not in result['final']
            cases.append(('cascade_' + ('absent' if attached is None else 'attached'), result))
        by_load.append(cases)
    assert by_load[0] == by_load[1]
    outcomes = []
    for name, result in by_load[0]:
        for outcome in outcomes:
            if outcome['result'] == result:
                outcome['cases'].append(name)
                break
        else:
            outcomes.append(dict(cases=[name], result=result))
    measured = []
    for eighths, counts in profiles.items():
        rows = sorted((src, dst, n) for (src, dst), n in counts.items())
        measured.append(dict(eighths=eighths, distinct_pairs=len(rows), direct_transfers=sum(counts.values()),
                             records_sha256=hashlib.sha256(b''.join(struct.pack('<3Q', *row) for row in rows)).hexdigest(),
                             caller_entries=counts[CALLER_SITE, BEGIN], tail_counts=[counts.get((s, CHILD), 0) for s in TAIL_SITES]))
    return dict(sha256=REFERENCE_SHA256, scanned_rvas=[START, end], source_sha256=hashlib.sha256(raw).hexdigest(),
                call_to_caller=CALLER_SITE, jumps_to_child=TAIL_SITES, measured=measured, loaded=BASES,
                replays=sum(map(len, by_load)), outcomes=outcomes,
                scope=['Contiguous original code with direct transfers only, scanned at two independently loaded addresses',
                       'Native StrictFuncDiscovery default is zero. Auxiliary candidate file is empty',
                       'Post-scan candidate set precedes profile filtering and recursive function decoding'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0x662D4], 1)) == b'Settings::StrictFuncDiscovery'
    assert code[0x66330].op_str == 'dword ptr [rax + 0x30], 0'
    assert code[0x1A0896].op_str == '0x1a0981' and code[0x1A099D].mnemonic == 'ja'
    assert code[0x1A1448].mnemonic == 'jbe' and code[0x1A15A3].mnemonic == 'jne'
    result = dict(**compare(image), ranges=ranges)
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
