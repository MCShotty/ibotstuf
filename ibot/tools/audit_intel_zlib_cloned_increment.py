"""Follow one measured zlib branch into two inlined copies and compare their predicated memory increments."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import random
import struct
from tempfile import TemporaryDirectory
import zlib

import capstone
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE, x86_const as x

from ibot.reference import mispredict as mp
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_alignment_retention import controlled_profiles
from .audit_intel_zlib_combined_regions import check_absolute_fields
from .audit_intel_zlib_memory_conversion import unique_offset
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .decoded_region_observation import observe_regions
from .llvm19_mc import build_encoder
from .zlib_workload import ZlibMachine, exercise_workload


CALLER, CALLEE = 0x12AF0, 0x10DE0
CALL_SITES = (0x12B6C, 0x12B7E)
HEAD, BRANCH, JOIN = 0x10EBC, 0x10EBE, 0x10ECD
COPIES = (105, 128)


def sample_original(machine):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    entry, = (int(key) for key, value in sites.items() if value['name'] == 'AngelFireInliner')
    result = {}

    def observe(vm, pc, size, site):
        context, = machine.get(FRAME + 0x820, 'Q')
        callee = binary_functions(machine, context)[CALLEE]
        head, = (b for b in block_vector(machine, callee + 0x3e0) if machine.get(b + 0x80, 'I') == (HEAD-CALLEE,))
        data, n = machine.get(head + 0x38, 'QI')
        assert n == 2
        result.update(callee_entries=machine.get(callee + 0x1a8, 'Q')[0], visits=machine.get(head + 0x98, 'Q')[0],
                      edges=[machine.get(data + 16*i, '2Q') for i in range(n)])

    machine.watch((entry,), observe)
    return result


def sample_copies(functions):
    sites = []
    for owner in (CALLEE, CALLER):
        function, _, metadata = functions[owner]
        blocks = {b.label: b for b in function.blocks}
        for b in function.blocks:
            if len(b.successors) != 2 or [r.opcode for r in b.code] != ['CMP32rr', 'JCC_1']:
                continue
            taken, fall = b.successors
            arm = blocks[fall.target]
            if [r.opcode for r in arm.code] != ['MOVSX64rr32', 'ADD16mi8']:
                continue
            if arm.code[1].operands[:6] != ((1, 122), (2, 4), (1, 51), (2, 0xaa4), (1, 0), (2, 1)):
                continue
            assert arm.successors[0].target == taken.target
            offset = metadata[b.label][2]
            sites.append(dict(owner=owner, ordinal=b.label, source_rva=None if offset == 0xffffffff else owner+offset,
                              visits=b.count, taken=taken.samples, misses=taken.misses, fallthrough=fall.samples))
    return sites


def placed_copies(module, linked, spans, converted):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    starts = [unique_offset(linked, module.get_data(site-13, 13), spans) for site in CALL_SITES]
    copies = []
    for span in spans:
        if not span:
            continue
        lo, hi = span
        rows = list(decoder.disasm(linked[lo:hi], lo))
        length = 10 if converted else 4
        for i, row in enumerate(rows[:-length]):
            if (row.mnemonic, row.op_str) != ('cmp', 'ebx, edx'):
                continue
            body = rows[i:i+length]
            join = rows[i+length]
            if (join.mnemonic, join.op_str) != ('add', 'word ptr [r11 + 0xae4], 1'):
                continue
            if converted:
                assert [r.mnemonic for r in body] == ['cmp', 'lea', 'sete', 'add', 'sete', 'movsxd', 'lea', 'cmovne', 'add', 'lea']
                assert body[-2].op_str == 'word ptr [rbx], 1' and body[-1].op_str == 'rsp, [rsp + 0x10]'
            else:
                assert linked[row.address:join.address] == module.get_data(HEAD, JOIN-HEAD)
                assert body[1].operands[0].imm == join.address
            copies.append(dict(head=row.address, join=join.address, x64=linked[row.address:join.address].hex()))
    copies.sort(key=lambda c: c['head'])
    first, second = copies
    assert starts[0] < first['head'] < first['join'] < starts[1] < second['head'] < second['join']
    assert first['x64'] == second['x64']
    for site, start, block in zip(CALL_SITES, starts, copies, strict=True):
        block.update(source_call=site, prefix=start)
    return copies


def word(vm, address):
    return int.from_bytes(vm.mem_read(address, 2), 'little')


def distance_workload(guest):
    """Exercise both paths of the distance-tree call using input absent from the measured profile."""
    rng = random.Random(3)
    data = bytearray(rng.randbytes(2048))
    for _ in range(800):
        code = rng.randrange(4, 21)
        extra = (code >> 1) - 1
        distance = 1 + ((2 + (code & 1)) << extra) + rng.randrange(1 << extra)
        start = len(data) - distance
        length = min(distance, rng.randrange(7, 14))
        data.extend(data[start:start+length])
        data.append(rng.randrange(256))
    source = guest.buffer(bytes(data))
    capacity = 2*len(data) + 64
    output, size = guest.allocate(capacity), guest.buffer(struct.pack('<I', capacity))
    assert guest.call('compress2', output, size, source, len(data), 6) == 0
    packed = bytes(guest.vm.mem_read(output, guest.uint32(size)))
    assert zlib.decompress(packed) == data
    recovered, size = guest.allocate(len(data)), guest.buffer(struct.pack('<I', len(data)))
    assert guest.call('uncompress', recovered, size, output, len(packed)) == 0
    assert guest.uint32(size) == len(data) and guest.vm.mem_read(recovered, len(data)) == data
    return dict(input_bytes=len(data), packed_bytes=len(packed), input_sha256=z.sha(data), packed_sha256=z.sha(packed))


def exercise(raw, loaded, *, linked=b'', output_rva=0, ranges=None, copies=(), converted=False):
    guest = ZlibMachine(raw, loaded, linked=linked, output_rva=output_rva)
    active = pending = None
    accesses = []
    counts = [Counter(), Counter()]
    traffic = Counter()
    digest = hashlib.sha256()

    def prefix(vm, pc, size, index):
        nonlocal active
        assert pending is None
        active = index
        counts[index]['calls'] += 1

    def head(vm, pc, size, index):
        nonlocal pending
        assert pending is None and active is not None and (index is None or active == index)
        edx, ebx, sp, r11 = (vm.reg_read(r) for r in (x.UC_X86_REG_EDX, x.UC_X86_REG_EBX, x.UC_X86_REG_RSP, x.UC_X86_REG_R11))
        signed = (edx ^ 0x80000000) - 0x80000000
        target = r11 + signed*4 + 0xaa4
        skip = ebx == edx
        original = word(vm, target)
        frame = sp - 16
        selected = frame if skip and converted else target
        old = word(vm, selected)
        expected = []
        if converted:
            expected.extend(((UC_MEM_WRITE, frame+9, 1, int(skip)), (UC_MEM_READ, frame+9, 1, int(skip)),
                             (UC_MEM_WRITE, frame+9, 1, int(skip)), (UC_MEM_WRITE, frame+8, 1, int(not skip))))
        if converted or not skip:
            expected.extend(((UC_MEM_READ, selected, 2, old), (UC_MEM_WRITE, selected, 2, (old+1) & 0xffff)))
            traffic['private_word_increments' if skip else 'application_word_increments'] += 1
        counts[active]['skip' if skip else 'increment'] += 1
        pending = (active, skip, edx, sp, r11, vm.reg_read(x.UC_X86_REG_RCX), target, original, expected)
        accesses.clear()

    def access(vm, kind, address, size, value, _):
        if pending is not None:
            if kind == UC_MEM_READ:
                value = int.from_bytes(vm.mem_read(address, size), 'little')
            accesses.append((kind, address, size, value & ((1 << (size*8)) - 1)))

    def finish(vm, pc, size, index):
        nonlocal pending
        if pending is None:
            return
        call, skip, edx, sp, r11, rcx, target, original, expected = pending
        assert (index is None or index == call) and accesses == expected
        assert (sp, r11, rcx, edx) == tuple(vm.reg_read(r) for r in (x.UC_X86_REG_RSP, x.UC_X86_REG_R11,
                                                                     x.UC_X86_REG_RCX, x.UC_X86_REG_EDX))
        updated = word(vm, target)
        assert updated == (original + int(not skip)) & 0xffff
        digest.update(struct.pack('<B?IHH', call, skip, edx, original, updated))
        pending = None

    def hook(address, callback, index=None):
        guest.vm.hook_add(UC_HOOK_CODE, callback, index, begin=address, end=address)

    if linked:
        def enter(vm, pc, size, target):
            vm.reg_write(x.UC_X86_REG_RIP, target)

        for owner, (hot, _) in ranges.items():
            if hot[0] < hot[1]:
                hook(loaded + owner, enter, guest.output + hot[0])
        for i, block in enumerate(copies):
            hook(guest.output + block['prefix'], prefix, i)
            hook(guest.output + block['head'], head, i)
            hook(guest.output + block['join'], finish, i)
    else:
        for i, site in enumerate(CALL_SITES):
            hook(loaded + site-13, prefix, i)
        hook(loaded + HEAD, head)
        hook(loaded + JOIN, finish)
    guest.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    cases = exercise_workload(guest)
    assert pending is None and all(t['calls'] for t in counts)
    assert counts == [Counter(calls=9, increment=105, skip=30), Counter(calls=9, increment=1)], counts
    standard = dict(cases=cases, calls=[dict(sorted(t.items())) for t in counts], states_sha256=digest.hexdigest())
    standard_traffic = dict(traffic)
    active, counts, traffic, digest = None, [Counter(), Counter()], Counter(), hashlib.sha256()
    additional = distance_workload(guest)
    assert pending is None and all(t['calls'] and t['skip'] and t['increment'] for t in counts), counts
    additional.update(calls=[dict(sorted(t.items())) for t in counts], states_sha256=digest.hexdigest())
    return dict(profiled=standard, unprofiled=additional), dict(profiled=standard_traffic, unprofiled=dict(traffic))


def check_native(record, misses):
    original = record['before_inline']
    assert original['callee_entries'] == 2*9*768
    assert original['visits'] == 136*768 and original['edges'] == [(30*768, misses), (106*768, (1 << 64)-1)]
    residual, *copies = record['conversion']['input']
    assert (residual['owner'], residual['source_rva'], residual['visits'], residual['misses']) == (CALLEE, HEAD, 0, 0)
    assert tuple(c['ordinal'] for c in copies) == COPIES
    for c in copies:
        assert (c['owner'], c['source_rva'], c['visits'], c['taken'], c['misses'], c['fallthrough']) == (
            CALLER, None, 136*384, 30*384, misses//2, 106*384)
    converted = misses == 20_000
    report = record['conversion']
    assert record['decisions']['misprediction_regions'] == report['installed'] == 2*int(converted)
    assert sorted(r['head_ordinal'] for r in report['regions']) == (list(COPIES) if converted else [])
    for region in report['regions']:
        assert region['function_rva'] == CALLER and region['head_rva'] is None
        assert region['stages'] == list(mp.CONVERSION_STAGES) and region['stage_results'] == [True]*9
        assert region['stack_records'] == 0 and region['stack_accepted'] and region['predicates'] == ['not(jcc)']
        assert region['lowered'] and region['installed']


def audit(dll, library):
    inputs = z.program_inputs(dll, library)
    image, module, raw = inputs[:3]
    profile, wires = controlled_profiles(module, raw, (19_999, 20_000), branch=BRANCH, repetitions=768, whole_module=True)
    assert profile['branch_function'][0] == CALLEE and profile['target_rva'] == JOIN
    assert sum(a != b for a, b in zip(*wires.values(), strict=True)) == 1
    reports, placements = {}, {n: [] for n in wires}
    with TemporaryDirectory() as directory:
        tool = build_encoder(Path(directory))
        for loaded in z.BASES:
            original, traffic = exercise(raw, loaded)
            for n, wire in wires.items():
                converted = n == 20_000

                def inspect(machine, built, ranges):
                    copies = placed_copies(module, built[-1], ranges[CALLER], converted)
                    replay, actual = exercise(raw, loaded, linked=built[-1], output_rva=machine.output-loaded,
                                              ranges=ranges, copies=copies, converted=converted)
                    assert replay == original
                    for group, counters in traffic.items():
                        expected = dict(counters)
                        if converted:
                            expected['private_word_increments'] = sum(t.get('skip', 0) for t in replay[group]['calls'])
                        assert actual[group] == expected
                    machine.reuse_heap_blocks = True
                    return dict(workload=replay, memory=actual, copies=copies, before_inline=sample_original(machine),
                                conversion=observe_regions(machine, image, tool, inspect_input=sample_copies),
                                absolute_references=check_absolute_fields(built, loaded))

                result = compare_run(*inputs, wire, loaded, tool, inspect=inspect)
                check_native(result, n)
                placements[n].append(dict(loaded=loaded, sha256=result.pop('linked_sha256')))
                if n in reports:
                    assert reports[n] == result
                reports[n] = result
                gc.collect()
    low, high = reports.values()
    assert low['workload'] == high['workload'] and low['writer']['functions'] == high['writer']['functions'] == 36
    assert all(a['sha256'] != b['sha256'] for a, b in zip(*placements.values(), strict=True))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, load_addresses=z.BASES, profile=profile,
                profile_sha256={n: z.sha(w) for n, w in wires.items()}, results=reports, linked_images=placements)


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
