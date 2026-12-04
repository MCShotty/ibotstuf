"""Measure the fixed Windows non-temporal store fixture with native instruction tracing."""

import hashlib
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from ibot.reference.branch_profile_writer import write_file_hash_profile

from .nt_store_execution import ALIGNMENT, SENTINEL
from .zlib_workload import BranchTrace


RUNNER = Path(__file__).with_name('fixtures') / 'check_nt_store_profile.c'
END_OF_CALL = 0xffffffff

# The trap flag takes effect after CALL, so the first reported PC belongs to
# the fixture. The SIGTRAP handler clears it when the fixture returns here.
ENTRY = r'''.text
.globl run_fixture
.type run_fixture, @function
run_fixture:
    subq $40, %rsp
    movq %rdx, %r8
    movl %esi, %edx
    movl %edi, %ecx
    vxorps %xmm0, %xmm0, %xmm0
    pushfq
    orq $0x100, (%rsp)
    popfq
    call fixture_start + DRIVER_OFFSET
.globl fixture_return
fixture_return:
    mfence
    vzeroupper
    addq $40, %rsp
    ret
.size run_fixture, .-run_fixture
.p2align 12
.globl fixture_start
fixture_start:
.incbin "nt-store-text.bin"
.globl fixture_end
fixture_end:
.section .note.GNU-stack,"",@progbits
'''


class FixtureText:
    def __init__(self, rva, text):
        self.rva = rva
        self.text = text

    def mem_read(self, pc, size):
        offset = pc - self.rva
        return self.text[offset:offset+size]


def _trace_offsets(directory, text, driver_offset, inputs, store_bytes_per_iteration):
    with TemporaryDirectory(dir=Path(directory).resolve(), prefix='nt-store-profile-') as temporary:
        scratch = Path(temporary)
        (scratch / 'nt-store-text.bin').write_bytes(text)
        wrapper = scratch / 'entry.S'
        wrapper.write_text(ENTRY)
        runner = scratch / 'nt-store-profile'
        subprocess.run(['cc', '-O2', '-o', runner, f'-DDRIVER_OFFSET={driver_offset}', f'-DALIGNMENT={ALIGNMENT}',
                        f'-DSENTINEL={SENTINEL}', f'-DSTORE_BYTES_PER_ITERATION={store_bytes_per_iteration}',
                        wrapper, RUNNER], cwd=scratch, check=True)
        return subprocess.run([runner], input=inputs, capture_output=True, check=True).stdout


def trace_profile(directory, module, raw, section, exports, inputs, *, filename, store_bytes_per_iteration=32):
    """Return the existing file-hash profile rows after stepping actual fixture instructions."""
    rva = section.VirtualAddress
    text = module.get_data(rva, section.Misc_VirtualSize)
    driver_offset = exports['driver'] - rva
    assert 0 <= driver_offset < len(text)
    inputs = b''.join(struct.pack('<II', count, unused & 0xffffffff) for count, unused in inputs)
    offsets = _trace_offsets(directory, text, driver_offset, inputs, store_bytes_per_iteration)
    source = FixtureText(rva, text)
    trace = BranchTrace(0)
    calls = 0
    for offset, in struct.iter_unpack('<I', offsets):
        if offset == END_OF_CALL:
            trace.leave()
            calls += 1
            continue
        pc = rva + offset
        if pc in trace.instructions:
            _, size, *_ = trace.instructions[pc]
        else:
            row = next(trace.decode.disasm(text[offset:offset+15], pc, count=1))
            size = row.size
        trace.observe(source, pc, size)
    assert calls * 8 == len(inputs) and trace.previous is None
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(branches=branches, intervals=intervals, instructions=trace.visits,
                      sha256=hashlib.sha256(wire).hexdigest())
