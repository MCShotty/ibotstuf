"""Run the Intel SEH writer on the block extents of recorded guarded PE callers."""

import argparse
import base64
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import zlib

import capstone as cs
import pefile

from ibot.reference.seh_scopes import PlacedBlock, Scope, place_seh_scopes
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_seh_image_metadata import EXACT_FILTER, LOCAL_FILTER, SEHImageProbe


FRAMES = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/guarded-stack-frames.json"


def guarded_blocks(pe, row):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    begin, end = row.BeginAddress, row.EndAddress
    instructions = tuple(decoder.disasm(pe.get_data(begin, end - begin), begin))
    assert sum(i.size for i in instructions) == end - begin
    leaders = {begin}
    for i in instructions:
        if i.group(cs.CS_GRP_JUMP):
            leaders.add(i.operands[0].imm)
        if (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET)) and i.address + i.size < end:
            leaders.add(i.address + i.size)
    bodies = {}
    for i in instructions:
        if i.address in leaders:
            block = bodies[i.address] = []
        block.append(i)
    assert set(bodies) == leaders

    # Number the three source call sites by walking every path. Each path
    # performs either the call itself or its inlined arithmetic operation.
    pending, sites = [(begin, 0)], {}
    while pending:
        start, site = pending.pop()
        if start in sites:
            assert sites[start] == site
            continue
        sites[start] = site
        body = bodies[start]
        operations = sum(i.group(cs.CS_GRP_CALL) or (i.mnemonic == "lea" and
                         i.operands[0].reg == cs.x86.X86_REG_RAX) for i in body)
        assert operations in (0, 1)
        last = body[-1]
        if last.group(cs.CS_GRP_RET):
            assert site + operations == 3
            continue
        if last.group(cs.CS_GRP_JUMP):
            pending.append((last.operands[0].imm, site + operations))
        if last.mnemonic != "jmp":
            pending.append((last.address + last.size, site + operations))
    assert set(sites) == leaders and set(sites.values()) == set(range(4))
    # Each synthetic source label denotes one emitted block. Sorting by site
    # makes the supplied source protection describe consecutive call sites.
    ordered = sorted(sites, key=lambda rva: (sites[rva], rva))
    labels = {start: 4 * n for n, start in enumerate(ordered)}
    groups, placed = defaultdict(list), []
    for start, body in bodies.items():
        label = labels[start]
        groups[sites[start]].append(label)
        placed.append(PlacedBlock(label, start, body[-1].address + body[-1].size))
    assert len(placed) == 14
    return placed, groups, sites, instructions


def audit(dll):
    sha = hashlib.sha256(dll.read_bytes()).hexdigest()
    if sha != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {sha}")
    probe = SEHImageProbe(pefile.PE(str(dll), fast_load=True))
    cases, seen, totals = [], set(), Counter()
    for case in json.loads(FRAMES.read_bytes())["images"]:
        digest = case["file_sha256"]
        if not case["promotion_percentage"] or digest in seen:
            continue
        raw = zlib.decompress(base64.b64decode(case["pe_zlib_base64"], validate=True))
        assert hashlib.sha256(raw).hexdigest() == digest
        seen.add(digest)
        pe = pefile.PE(data=raw)
        start = case["caller_rva"]
        row, = (r.struct for r in pe.DIRECTORY_ENTRY_EXCEPTION if r.struct.BeginAddress == start)
        blocks, groups, sites, instructions = guarded_blocks(pe, row)
        source_header = pe.get_data(row.UnwindData, 4)
        slots = source_header[2]
        header = bytes([9]) + pe.get_data(row.UnwindData + 1, 3 + 2 * ((slots + 1) & ~1))
        labels = sorted(b.label for b in blocks)
        bounds = {b.label: (b.begin, b.end) for b in blocks}
        order = [b.label for b in blocks]
        origin = pe.sections[-1].VirtualAddress + 0x100
        filters = {LOCAL_FILTER: start + 0x240, EXACT_FILTER: start + 0x210}
        a, b, c, d = (groups[site][0] for site in range(4))
        for gs, shared in product((False, True), repeat=2):
            first = Scope(a, b, 1, c)
            second = Scope(b, c, LOCAL_FILTER, d if shared else groups[2][-1])
            scopes = (first, first, second, Scope(c, d, EXACT_FILTER, 0))
            predicted = place_seh_scopes(scopes, labels, (blocks,), filters)
            hot, cold, refs, spans, _ = probe.emit_scopes(
                scopes, order, gs=gs, mode=True, slots=slots, split=False, placement=(pe.OPTIONAL_HEADER.ImageBase, start, origin),
                bounds=bounds, header=header)
            data = bytes.fromhex(hot)
            assert not cold and struct.unpack_from("<3I", data) == (start, row.EndAddress, origin + 12)
            field = 12 + len(header)
            personality, count = struct.unpack_from("<2I", data, field)
            emitted = tuple(Scope(*r) for r in struct.iter_unpack("<4I", data[field + 8:field + 8 + 16 * count]))
            assert count == len(predicted) and emitted == predicted
            assert personality == start + 0x1f0
            expected_actions = ({1}, {filters[LOCAL_FILTER]}, {filters[EXACT_FILTER]}, set())
            if shared:
                expected_actions = ({1}, set(filters.values()), set(filters.values()), set())
            for block in blocks:
                want = expected_actions[sites[block.begin]]
                for pc in range(block.begin, block.end):
                    assert {r.action for r in emitted if r.begin <= pc < r.end} == want
            cases.append(dict(file_sha256=digest, saved_rbx=case["saved_rbx"], inline=case["inline"],
                              gs=gs, shared_landing=shared, bounds=blocks, sites=[sites[v.begin] for v in blocks],
                              source_scopes=scopes, header=header.hex(), origin=origin, record=data.hex(),
                              reference_rvas=refs, rows=emitted, personality=personality))
            totals.update(writer_calls=1, basic_blocks=len(blocks), instruction_starts=len(instructions),
                          covered_bytes_checked=row.EndAddress - start, emitted_scopes=count,
                          duplicate_spans=len(spans) - count, reference_words=len(refs))
    assert len(seen) == 4 and totals["duplicate_spans"]
    return dict(sha256=sha, frame_receipt_sha256=hashlib.sha256(FRAMES.read_bytes()).hexdigest(),
                unique_images=len(seen), totals=dict(totals), cases=cases,
                scope=["guarded caller instruction bytes, PE extents and prologues from the Intel writer",
                       "supplied C and GS scope tables describing the three call sites; source labels grouped by call-site order",
                       "original Intel SEH parsing, label binding, block membership, preparation and serialization"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
