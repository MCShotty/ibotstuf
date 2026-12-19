"""Trace the linked read_both fixture's two load loops on x86-64 hardware."""

from collections import Counter
from itertools import product
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_R10, X86_REG_RAX, X86_REG_RSI


RUNNER = Path(__file__).with_name('fixtures') / 'check_vector_read_paths.c'
READ_COUNTS = ((0, 0), (7, 8), (8, 9), (9, 7), (15, 16), (16, 17), (17, 15))
ALIGNMENTS = (0, 4)


def _load_slots(linked, caller_range, enabled):
    begin, end = caller_range
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    rows = list(decoder.disasm(linked[begin:end], begin))
    assert sum(row.size for row in rows) == end - begin

    scalar, packed, guards = [], [], []
    for row, following in zip(rows, rows[1:]):
        if row.mnemonic in ('vmovss', 'vmovdqu') and len(row.operands) == 2:
            source = row.operands[1]
            if source.type == X86_OP_MEM and (source.mem.base, source.mem.index, source.mem.scale, source.mem.disp) == (
                    X86_REG_RSI, X86_REG_RAX, 4, 0):
                if row.mnemonic == 'vmovss':
                    assert source.size == 4
                    scalar.append(row.address)
                else:
                    assert source.size == 32
                    packed.append(row.address)
        if row.mnemonic == 'cmp' and tuple(op.type for op in row.operands) == (X86_OP_REG, X86_OP_IMM):
            count, threshold = row.operands
            if count.reg == X86_REG_R10:
                target, = following.operands
                assert following.mnemonic == 'jbe' and target.type == X86_OP_IMM and threshold.imm == 8
                guards.append(dict(compare=row.address, branch=following.address, scalar_max=threshold.imm,
                                   scalar_target=target.imm, packed_target=following.address + following.size))

    assert len(scalar) == 2 and len(packed) == len(guards) == 2 * enabled
    if not enabled:
        return [dict(scalar=site, packed=None, guard=None) for site in scalar]
    assert guards[0]['compare'] < packed[0] < scalar[0] < guards[1]['compare'] < packed[1] < scalar[1]
    return [dict(scalar=s, packed=p, guard=g) for s, p, g in zip(scalar, packed, guards, strict=True)]


def run_fixture_trace(directory, image, entry, inputs, *options, fixture_base=None):
    """Run the fixed Windows ABI fixture with the selected trace protocol."""
    with TemporaryDirectory(dir=Path(directory).resolve(), prefix='vector-read-paths-') as temporary:
        scratch = Path(temporary)
        (scratch / 'vector-read-image.bin').write_bytes(image)
        runner = scratch / 'vector-read-paths'
        placement = [] if fixture_base is None else ['-DFIXED_READ_PLACEMENT', '-no-pie',
                                                     f'-Wl,--section-start,.fixture_code={fixture_base:#x}']
        subprocess.run(['cc', '-O2', *placement, '-o', runner, f'-DENTRY_RVA={entry}', *options, RUNNER.with_suffix('.S'), RUNNER],
                       cwd=scratch, check=True)
        return subprocess.run([runner], input=inputs, stdout=subprocess.PIPE, check=True).stdout


def trace_fixture_calls(directory, image, entry, calls, *, check_last_square=False):
    """Run this fixture's Windows ABI and return each call's executed RVAs."""
    options = ('-DCHECK_LAST_SQUARE',) if check_last_square else ()
    inputs = b''.join(struct.pack('<4I', *call) for call in calls)
    offsets = run_fixture_trace(directory, image, entry, inputs, *options)
    paths = list(_paths(offsets))
    assert len(paths) == len(calls)
    return paths


def _paths(offsets):
    path = []
    for offset, in struct.iter_unpack('<I', offsets):
        if offset == 0xffffffff:
            yield path
            path = []
        else:
            path.append(offset)
    assert not path


def _check_call(slots, call, path):
    count, first, second, alignment = call
    visits = Counter(path)
    targets = dict(zip(path, path[1:]))
    loads = []
    for read_count, slot in zip((first, second), slots, strict=True):
        scalar = visits[slot['scalar']]
        packed = visits[slot['packed']]
        guard = slot['guard']
        target = None
        if guard and count:
            branch = guard['branch']
            assert visits[branch] == 1
            target = targets[branch]
            if read_count <= guard['scalar_max']:
                assert target == guard['scalar_target'] and (scalar, packed) == (read_count, 0)
            else:
                # The decoded packed load covers eight floats. The linked
                # remainder loop finishes any elements beyond those loads.
                vectors, remainder = divmod(read_count, 8)
                assert target == guard['packed_target'] and (scalar, packed) == (remainder, vectors)
        else:
            if guard:
                assert visits[guard['branch']] == 0
            assert (scalar, packed) == (read_count if count else 0, 0)
        loads.append(dict(scalar=scalar, packed=packed, guard_target=target))
    return dict(count=count, read_counts=(first, second), input_alignment=alignment,
                instructions=len(path), loads=loads)


def check_paths(directory, module, linked, output_rva, caller_range, *, enabled):
    """Check the actual load and guard visits in the relocated linked image."""
    begin, end = caller_range
    assert 0 <= begin < end <= len(linked)
    slots = _load_slots(linked, caller_range, enabled)
    source = module.get_memory_mapped_image()
    assert len(source) <= output_rva
    image = source.ljust(output_rva, b'\0') + linked
    calls = [(max(a, b), a, b, offset) for offset, (a, b) in product(ALIGNMENTS, READ_COUNTS)]
    paths = trace_fixture_calls(directory, image, output_rva + begin, calls)
    return dict(load_slots=slots, cases=[_check_call(slots, call, [pc - output_rva for pc in path])
                                        for call, path in zip(calls, paths, strict=True)])
