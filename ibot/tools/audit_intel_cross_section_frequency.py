"""Follow two consecutive calls in the pinned PE through section aggregation and the default frequency decision."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profile_section_selection import CODE, SectionProfileProbe
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_profile_exchange import MODULE, codeview
from .audit_intel_x86_native_decode import STACK
from .audit_package_block_counts import DECODE, INCOMING_COUNT
from .audit_package_decoded_function_filter import FILTER, TO_REMOVE
from .audit_package_translation_handoff import DEFAULT_FREQUENCY


def observed_call_chain(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    caller, = (s for s in image.sections if s.Name.rstrip(b'\0') == b'text')
    calls = [i for i in md.disasm(caller.get_data()[:caller.Misc_VirtualSize], caller.VirtualAddress)
             if i.group(capstone.CS_GRP_CALL)]
    target, = {i.operands[0].imm for i in calls}
    assert len(calls) == 5 and all(i.bytes[0] == 0xe8 and i.size == 5 for i in calls)
    middle = []
    for ins in md.disasm(image.get_data(target, 128), target):
        middle.append(ins)
        if ins.group(capstone.CS_GRP_RET):
            break
    assert middle[-1].group(capstone.CS_GRP_RET)
    nested, = (i for i in middle if i.group(capstone.CS_GRP_CALL))
    child = nested.operands[0].imm
    assert nested.size == 5 and image.get_section_by_rva(child) == image.get_section_by_rva(target) != caller
    child_begin, child_end = extent_at(exception_function_extents(image, image.get_section_by_rva(child)), child)
    assert child_begin == child
    return caller, tuple(i.address for i in calls), target, nested.address, child, {
        target: middle[-1].address + middle[-1].size - target, child: child_end - child}


def sample_calls(probe, sites, target, inner_call, child, repetitions):
    vm, first, edges = probe.vm, STACK + 0xe000, Counter()
    trace = []

    def step(machine, pc, size, data):
        trace.append(pc - probe.base)

    hook = vm.hook_add(UC_HOOK_CODE, step)
    try:
        for i in range(repetitions):
            site = sites[i % len(sites)]
            trace.clear()
            vm.reg_write(reg.UC_X86_REG_RSP, first)
            vm.emu_start(probe.base + site, probe.base + child, count=32)
            dest = vm.reg_read(reg.UC_X86_REG_RIP) - probe.base
            assert dest == child and trace[:2] == [site, target] and trace[-1] == inner_call
            sp = vm.reg_read(reg.UC_X86_REG_RSP)
            assert sp == first - 48
            assert probe.get(first - 8, 'Q') == (probe.base + site + 5,)
            assert probe.get(sp, 'Q') == (probe.base + inner_call + 5,)
            edges[trace[0], trace[1]] += 1
            edges[trace[-1], dest] += 1
    finally:
        vm.hook_del(hook)
    return edges


def frequency(probe, profile, base, extents):
    # Supply candidate functions at the frequency pass interface. The native decoder's
    # address lookup writes its count into each supplied entry block in the same heap.
    stack = probe.reserve(0x3000) + 0x1500
    frame = stack + 0x80
    probe.tree(frame + 0xc0, 0x40)
    options, threshold = probe.reserve(0x298), probe.reserve(0x38)
    probe.put(probe.base + OPTIONS_GLOBAL, 'Q', options)
    probe.put(options + 0x1d0, 'Q', threshold)
    probe.put(options + 0x1c8, 'Q', probe.reserve(0x38))
    probe.put(threshold + 0x30, 'I', DEFAULT_FREQUENCY)
    probe.put(frame + 0x2bc, 'I', DEFAULT_FREQUENCY)
    counts = {}
    for start, size in extents.items():
        address = base + start
        fn, graph, block, vector, key = (probe.reserve(n) for n in (0xa0, 0x118, 0x1c8, 8, 8))
        probe.put(fn, '2Q', address, size)
        probe.put(fn + 0x70, 'Q', profile)
        probe.put(fn + 0x80, 'Q', graph)
        probe.put(graph + 0x100, '3Q', vector, vector + 8, vector + 8)
        probe.put(vector, 'Q', block)
        probe.put(key, 'Q', address)
        slot = probe.call(0x141110, frame + 0xc0, key)
        probe.put(slot, 'Q', fn)
        probe.put(frame + 0x1b8, '2Q', block, fn)
        for r, value in ((reg.UC_X86_REG_RBP, frame), (reg.UC_X86_REG_RSP, stack), (reg.UC_X86_REG_RSI, address)):
            probe.vm.reg_write(r, value)
        probe.run(INCOMING_COUNT, DECODE)
        counts[start], = probe.get(block + 0x1c0, 'Q')
    probe.run(FILTER, TO_REMOVE)
    first, last, limit = probe.get(frame + 0xc00, '3Q')
    assert first <= last <= limit and (last - first) % 8 == 0
    excluded = {probe.get(pos, 'Q')[0] - base for pos in range(first, last, 8)}
    assert excluded == {a for a, count in counts.items() if count <= DEFAULT_FREQUENCY}
    return {a: dict(entry_count=count, passed=a not in excluded) for a, count in counts.items()}


def compare(image, raw):
    caller, sites, target, inner_call, child, extents = observed_call_chain(image)
    guid, age = codeview(image)
    captured = json.loads((EVIDENCE / 'profile-section-selection.json').read_bytes())
    assert captured['sha256'] == REFERENCE_SHA256
    base = captured['placements'][0]
    probe = SectionProfileProbe(image)
    headers = raw[:image.OPTIONAL_HEADER.SizeOfHeaders]
    limited = bytearray(headers)
    struct.pack_into('<I', limited, caller.get_field_absolute_offset('Characteristics'), caller.Characteristics & ~CODE)
    limited_image = pefile.PE(data=bytes(limited), fast_load=True)
    sources = {}
    for n in (10, 11, 20, 21):
        counts = sample_calls(probe, sites, target, inner_call, child, n)
        assert sum(count for (_, t), count in counts.items() if t == target) == counts[inner_call, child] == n
        sources[n] = counts
    cases = []
    for image_headers, image_spec, mode in ((bytes(limited), limited_image, 'omit_outer_callers_section'),
                                            (headers, image, 'original_sections')):
        vector, selected = probe.sections(image_spec, image_headers, base)
        for n, counts in sources.items():
            rows = [(*edge, count, 0) for edge, count in sorted(counts.items())]
            profile = write_codeview_profile(MODULE, guid, age, rows, ())
            root, = struct.unpack_from('<I', profile)
            live, _, incoming, _ = probe.read_sections(vector, profile, root, (base,), selected)
            state = frequency(probe, live, base, extents)
            for rva, multiplier in ((target, 1 if mode == 'omit_outer_callers_section' else 2), (child, 1)):
                assert state[rva]['entry_count'] == sum(v[0] for v in incoming[base + rva].values()) == n * multiplier
            cases.append(dict(mode=mode, observed_calls_at_each_level=n, btf0_sha256=hashlib.sha256(profile).hexdigest(),
                              source_counts=rows, cross_section_callee=state[target], same_section_callee=state[child]))
    return dict(sha256=REFERENCE_SHA256, frequency_threshold=DEFAULT_FREQUENCY, outer_calls=sites, first_callee=target,
                inner_call=inner_call, second_callee=child, callee_sizes=extents, cases=cases,
                scope=['Each controlled repetition executes two original call instructions and the intervening entry instructions to the second callee',
                       'The original PE flags and a header-only section-selection control receive identical profile rows with zero miss words',
                       'Native section aggregation, incoming address lookup and the complete frequency filter run on the same allocated profile',
                       'The fixture supplies both candidate functions and their entry blocks. Function discovery and later passes are outside this comparison'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    raw = args.dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel translator')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1, 6])
    args.out.write_text(json.dumps(compare(image, raw), indent=2) + '\n')


if __name__ == '__main__':
    main()
