"""Check direct references to the solver's scoring routines across the complete packaged PE."""

import argparse
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ

from ibot.reference.amd64_direct_references import direct_reference_candidates
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_leaf_candidate_discovery import (
    CALLER_SITE, START, TAIL_SITES, SectionScanner, decoded_transfers, solver_profiles,
)
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END
from .audit_intel_x86_native_decode import INPUT, NativeX86Decoder


def decoder_controls(decoder):
    pc = 0x100000
    direct, loops = 0, 0
    short = [bytes([op]) for op in (*range(0x70, 0x80), *range(0xE0, 0xE4), 0xEB)]
    near = [b'\xe8', b'\xe9', *(bytes([0x0F, op]) for op in range(0x80, 0x90))]
    for opcodes, fmt, displacements in ((short, '<b', (-128, 127)), (near, '<i', (-0x12345, 0x12345))):
        for opcode in opcodes:
            for disp in displacements:
                for prefix in (b'', b'\x66'):
                    raw = prefix + opcode + struct.pack(fmt, disp)
                    end = pc + len(raw)
                    target = end + disp
                    decoder.vm.mem_write(INPUT, raw)
                    status, row = decoder.decode(0, len(raw), pc)
                    assert not status and row.size == len(raw), (raw.hex(), status, row)
                    if opcode in (b'\xe0', b'\xe1', b'\xe2'):
                        assert row.kind == 0 and row.target is None and row.operands == ((1, disp, 8),)
                        loops += 1
                    else:
                        assert row.kind in (2, 3, 6) and row.target == target, (raw.hex(), target, row)
                        direct += 1
                    assert direct_reference_candidates(raw, pc, [(target, target + 1)]) == ((pc + len(prefix), end, target),)
    for raw in (bytes.fromhex('c7f800000000'), bytes.fromhex('66c7f80000')):
        decoder.vm.mem_write(INPUT, raw)
        status, row = decoder.decode(0, len(raw), pc)
        assert not status and row.kind == 0 and row.target is None
        assert not direct_reference_candidates(raw, pc, [(pc, pc + len(raw) + 1)])
    return dict(with_direct_target=direct, loop_displacement_only=loops, xbegin=2)


def scan_loop_controls(scanner, loaded):
    start = 0x2000
    cases = []
    for prefix in (b'', b'\x67'):
        for opcode in range(0xE0, 0xE4):
            # The CALL seeds a separate entry. The short transfer lands on a NOP.
            raw = b'\xe8\x06\x00\x00\x00' + prefix + bytes((opcode, 2)) + b'\x90' * 5 + b'\xc3'
            result = scanner.scan(raw, start, loaded, {})
            assert result['call_seeds'] == (start + 11,)
            assert result['distinct_direct_targets'] == 1 + (opcode == 0xE3)
            cases.append(dict(opcode=opcode, address_override=bool(prefix),
                              short_target_indexed=result['distinct_direct_targets'] == 2))
    return cases


def measure_calls(image, sites, entries):
    """Independently count each source and check it against the next observed entry."""
    solver = ExtTSPLayoutProbe(image)
    counts = Counter()
    pending = None

    def watch(vm, pc, size, _):
        nonlocal pending
        counts[pc] += 1
        if pc in entries:
            assert pending is not None and sites[pending] == pc
            pending = None
        else:
            assert pending is None
            pending = pc

    for pc in set(sites) | set(entries):
        solver.machine.hook_add(UC_HOOK_CODE, watch, begin=pc, end=pc)
    for eighths in solver_workloads(image, solver):
        assert pending is None
        for entry in entries:
            assert counts[entry] == sum(counts[s] for s, t in sites.items() if t == entry)
        yield eighths, dict(counts)
        counts.clear()


def collect(image):
    source_section = image.get_section_by_rva(BEGIN)
    extents = exception_function_extents(image, source_section)
    wrapper, old_end = extent_at(extents, CALLER_SITE)
    targets = ((CHILD, CHILD_END), (BEGIN, END), (wrapper, wrapper + 1))
    entries = tuple(a for a, _ in targets)
    sections, matches = [], []
    for section in image.sections:
        if not section.Characteristics & 0x20000000:
            continue
        code = section.get_data()[:section.Misc_VirtualSize]
        assert len(code) == section.Misc_VirtualSize
        candidates = direct_reference_candidates(code, section.VirtualAddress, targets)
        sections.append(dict(name=section.Name.rstrip(b'\0').decode('ascii'), rva=section.VirtualAddress,
                             size=len(code), sha256=hashlib.sha256(code).hexdigest(), candidates=len(candidates)))
        matches.extend(candidates)

    # All candidate opcodes fall in this contiguous, independently decodable part of .text.
    # The original section scan below verifies every instruction start in the interval.
    assert matches and START <= min(a for a, _, _ in matches)
    _, end = extent_at(extents, max(a for a, _, _ in matches))
    raw = image.get_data(START, end - START)
    calls, jumps, ends, heads = decoded_transfers(raw, START)
    legitimate = {(source, dest) for source, dest in calls + jumps if any(a <= dest < b for a, b in targets)}
    decoder = NativeX86Decoder(image)
    controls = decoder_controls(decoder)
    rows, verified = [], set()
    for opcode, after, dest in sorted(matches):
        start = heads[bisect_right(heads, opcode) - 1]
        code = raw[start - START:start - START + 15]
        decoder.vm.mem_write(INPUT, code)
        status, inst = decoder.decode(0, len(code), start)
        assert not status and start <= opcode < start + inst.size
        accepted = inst.target == dest and start + inst.size == after
        if accepted:
            assert (start, dest) in legitimate and ends[after][:2] == (start, dest)
            verified.add((start, dest))
        else:
            assert start < opcode and (start, dest) not in legitimate
        rows.append(dict(opcode=opcode, target=dest, instruction=start, bytes=code[:inst.size].hex(),
                         direct_reference=accepted))
    assert verified == legitimate
    sites = {start: target for start, target in verified if target in entries}
    assert sorted(s for s, t in sites.items() if t == CHILD) == list(TAIL_SITES)
    assert [s for s, t in sites.items() if t == BEGIN] == [CALLER_SITE]
    assert all(src not in sites and any(a <= src < b and a <= dst < b for a, b in targets)
               for src, dst in verified if dst not in entries)
    wrapper_sites = sorted(s for s, t in sites.items() if t == wrapper)
    owners = [extent_at(extents, s) for s in wrapper_sites]
    assert None not in owners and len(set(owners)) == len(owners)

    watched = dict(measure_calls(image, sites, entries))
    profiles = dict(solver_profiles(image, ends))
    prior = json.loads((EVIDENCE / 'leaf-profile-filter.json').read_bytes())['measured_profiles']
    assert list(watched) == list(profiles) == [row['eighths'] for row in prior]
    workload_rows = []
    for row in prior:
        k = row['eighths']
        hits = watched[k]
        assert all(hits.get(s, 0) == profiles[k].get((s, t), 0) for s, t in sites.items())
        assert hits[BEGIN] == row['calls'] and hits[CHILD] == sum(row['tails'])
        workload_rows.append(dict(eighths=k, wrapper_callsite_visits=[hits.get(s, 0) for s in wrapper_sites],
                                  wrapper_entries=hits[wrapper], caller_entries=hits[BEGIN], scorer_entries=hits[CHILD]))

    scanner = SectionScanner(image)
    runs, loop_scans = [], []
    for loaded in BASES:
        loop_scans.append(scan_loop_controls(scanner, loaded))
        page = (loaded + START) & -4096
        scanner.vm.mem_map(page, ((loaded + end + 4095) & -4096) - page, UC_PROT_READ)
        by_profile = [scanner.scan(raw, START, loaded, counts) for counts in profiles.values()]
        assert all(result == by_profile[0] for result in by_profile)
        runs.append(by_profile[0])
    assert runs[0] == runs[1] and loop_scans[0] == loop_scans[1]
    result = runs[0]
    assert wrapper in result['final'] and BEGIN in result['final'] and CHILD not in result['final']
    assert all(not any(a < start < b for a, b in targets) for start in result['final'])
    return dict(sha256=REFERENCE_SHA256, target_ranges=targets, sections=sections, candidates=rows,
                scanner=dict(span=[START, end], previous_end=old_end, loaded=BASES, replays=len(BASES) * len(profiles),
                             **result), opcode_controls=controls, loop_scans=loop_scans[0],
                wrapper_sites=wrapper_sites, wrapper_site_owners=owners,
                workloads=workload_rows,
                scope=['All executable virtual sections searched for direct CALL, JMP, Jcc and LOOP-family encodings',
                       'Candidate instruction boundaries checked by the packaged XED decoder and original section scan',
                       'Five solver executions count every observed transfer into the three function entries'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    args.out.write_text(json.dumps(collect(image), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
