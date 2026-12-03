"""Trace the decoded call flag from its source instruction into default PE function selection."""

import argparse
import hashlib
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_cross_section_discovery import open_profile_case
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_wrapper_profile import later_filters
from .audit_package_decoded_function_filter import FILTER


WRITE_CALL, EXACT_END, MARK, CHECK = 0x1abc30, 0x1836d2, 0x18369f, 0x183ad2
RANGES = dict(decoded_call=(0x1abc21, 0x1abc7e), missing_start_with_call=(0x183690, 0x1836ab),
              compare_exact_end=(0x1836b9, 0x1836d8), consume_exclusion=(CHECK, 0x183adb))


def replay(image, raw, base, start, end, extents, witness, discovery):
    probe, counts = open_profile_case(image, raw, base, start, witness)
    calls, exact, marked, checked, descriptors = [], [], [], [], []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def observe(vm, pc, length, _):
        pc -= probe.base
        if pc == FILTER:
            assert probe.read_index(FRAME + 0x150) == tuple((base + a, base + b) for a, b in extents)
            for va, ptr in probe.read_index(FRAME + 0xc0):
                flag, exclusion, preserve = probe.get(ptr + 0x9a, 'B4x2B')
                descriptors.append(dict(rva=va - base, size=probe.get(ptr + 8, 'Q')[0], call_flag=flag,
                                        initial_exclusion=exclusion, preserve_size=preserve))
            return
        if pc == WRITE_CALL:
            fn = vm.reg_read(reg.UC_X86_REG_RBX)
            inst, = probe.get(vm.reg_read(reg.UC_X86_REG_RDX) + 0x10, 'Q')
            target, source = probe.get(inst + 0x48, '2Q')
            kind, = probe.get(inst + 0x88, 'I')
            ins = next(decoder.disasm(image.get_data(source - base, 15), source - base))
            assert kind == 6 and ins.group(capstone.CS_GRP_CALL) and ins.operands[0].imm == target - base
            calls.append(dict(owner=probe.get(fn, 'Q')[0] - base, source=source - base, target=target - base,
                              kind=kind, opcode=bytes(ins.bytes).hex(), flag_before=probe.get(fn + 0x9a, 'B')[0]))
        elif pc == EXACT_END:
            fn = vm.reg_read(reg.UC_X86_REG_RDI)
            limit = vm.reg_read(reg.UC_X86_REG_R12) - base
            table_limit = probe.get(vm.reg_read(reg.UC_X86_REG_RAX), 'Q')[0] - base
            exact.append((probe.get(fn, 'Q')[0] - base, limit, table_limit))
        else:
            fn = vm.reg_read(reg.UC_X86_REG_RDI if pc == MARK else reg.UC_X86_REG_RAX)
            owner = probe.get(fn, 'Q')[0] - base
            call, exclusion = probe.get(fn + 0x9a, 'B4xB')
            (marked if pc == MARK else checked).append((owner, call, exclusion))

    for pc in (WRITE_CALL, FILTER, EXACT_END, MARK, CHECK):
        probe.vm.hook_add(UC_HOOK_CODE, observe, begin=probe.base + pc, end=probe.base + pc)
    frequency = probe.apply(image.get_data(start, end - start), base, extents, counts, (), {}, {}, False)
    later = later_filters(probe, base)
    assert frequency['retained_rvas'] == tuple(discovery['frequency_survivors'])
    assert later['surviving'] == tuple(discovery['later_survivors'])

    # Independently enumerate every call in the four ordinary contiguous source functions.
    expected = set()
    for descriptor in descriptors:
        entry, size = descriptor['rva'], descriptor['size']
        instructions = tuple(decoder.disasm(image.get_data(entry, size), entry))
        assert sum(i.size for i in instructions) == size
        sites = {(entry, ins.address, ins.operands[0].imm) for ins in instructions if ins.group(capstone.CS_GRP_CALL)}
        assert descriptor['call_flag'] == bool(sites) and not descriptor['initial_exclusion']
        expected.update(sites)
    assert len(calls) == len(expected) == 3 and {(r['owner'], r['source'], r['target']) for r in calls} == expected
    inner, outer = sorted({row['owner'] for row in calls})
    assert [c['flag_before'] for c in calls if c['owner'] == inner] == [0, 1]
    assert [c['flag_before'] for c in calls if c['owner'] == outer] == [0]
    exact_ends = dict(extents)
    assert inner in exact_ends and outer not in exact_ends
    assert marked == [(outer, 1, 0)] and later['removed'] == [outer]
    assert checked == [(rva, 1, int(rva == outer)) for rva in frequency['retained_rvas']]
    assert exact == ([(inner, exact_ends[inner], exact_ends[inner])] if inner in frequency['retained_rvas'] else [])
    return dict(calls=witness['observed_calls_at_each_level'], descriptors=descriptors, decoded_call_writes=calls,
                frequency_survivors=frequency['retained_rvas'], exact_end_comparisons=exact,
                exclusion_writes=marked, exclusion_checks=checked, final_survivors=later['surviving'])


def audit(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel translator')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1, 6])
    ins, ranges = observe_instruction_ranges(path, image, RANGES)
    assert ins[WRITE_CALL].op_str == 'byte ptr [rbx + 0x9a], 1' and ins[MARK].op_str == 'byte ptr [rdi + 0x9f], 1'
    assert ins[0x1abc59].op_str == 'r15d, 0xc' and ins[0x1abc5d].op_str == 'r15d, 4'
    old = (EVIDENCE / 'cross-section-discovery.json').read_bytes()
    discovery = json.loads(old)
    start, end = discovery['prefix_rvas']
    extents = tuple((a, b) for a, b in exception_function_extents(image, image.get_section_by_rva(start)) if start <= a < end)
    previous = json.loads((EVIDENCE / 'cross-section-frequency.json').read_bytes())
    profiles = {r['observed_calls_at_each_level']: r for r in previous['cases'] if r['mode'] == 'original_sections'}
    placements = []
    for base in BASES:
        placements.append([replay(image, raw, base, start, end, extents, profiles[r['calls']], r)
                           for r in discovery['results'] if r['calls'] in (11, 21)])
    assert placements[0] == placements[1]
    return dict(sha256=REFERENCE_SHA256, discovery_receipt_sha256=hashlib.sha256(old).hexdigest(), ranges=ranges,
                load_addresses=BASES, prefix_rvas=(start, end), exception_extent_count=len(extents), results=placements[0])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
