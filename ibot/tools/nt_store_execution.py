"""Run the source and reconstructed non-temporal store loops on the x86-64 host."""

import ctypes
import hashlib
from itertools import product
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


ENTRIES = ('driver', 'kernel')
IMAGES = ('source', 'linked')
ALIGNMENT = 32
DESTINATION_OFFSETS = (0, 1, 16, 31)
ITERATION_COUNTS = (1, 2, 51)
SENTINEL = 0xa5

# Enter Windows x64 code with 32 bytes of shadow space and a 16-byte-aligned
# call frame. MFENCE orders streaming stores before the host examines memory.
ABI = r'''.text
.macro invoke name, image, offset
.globl \name
.type \name, @function
\name:
    subq $40, %rsp
    movq %rsi, %r8
    movl %edi, %ecx
    xorl %edx, %edx
    vxorps %xmm0, %xmm0, %xmm0
    call \image + \offset
    mfence
    vzeroupper
    addq $40, %rsp
    ret
.size \name, .-\name
.endm
'''


def _host_library(directory, source_text, source_offsets, linked, linked_offsets):
    assembly = [ABI]
    for image, code, offsets in (('source', source_text, source_offsets), ('linked', linked, linked_offsets)):
        blob = directory / f'nt-store-{image}.bin'
        blob.write_bytes(code)
        for entry in ENTRIES:
            offset = offsets[entry]
            assert 0 <= offset < len(code), (image, entry, offset)
            assembly.append(f'invoke {image}_{entry}, .L{image}, {offset}')
        assembly.extend(('.p2align 12', f'.L{image}:', f'.incbin "{blob.name}"'))
    assembly.append('.section .note.GNU-stack,"",@progbits')
    wrapper = directory / 'nt-store-host.S'
    wrapper.write_text('\n'.join(assembly) + '\n')
    library = directory / 'nt-store-host.so'
    subprocess.run(['cc', '-shared', '-nostdlib', '-o', library, wrapper], cwd=directory, check=True)
    return ctypes.CDLL(str(library))


def check_hardware(directory, source_text, source_offsets, linked, linked_offsets, *, store_bytes_per_iteration=32):
    with TemporaryDirectory(dir=Path(directory).resolve(), prefix='nt-store-host-') as scratch:
        handle = _host_library(Path(scratch), source_text, source_offsets, linked, linked_offsets)
    digest = hashlib.sha256()
    calls = 0
    loop_iterations = 0
    marker = bytes([SENTINEL])
    for entry in ENTRIES:
        functions = [getattr(handle, f'{image}_{entry}') for image in IMAGES]
        for fn in functions:
            fn.argtypes, fn.restype = (ctypes.c_uint32, ctypes.c_void_p), None
        for offset, iterations in product(DESTINATION_OFFSETS, ITERATION_COUNTS):
            written = iterations * store_bytes_per_iteration
            size = written + 3 * ALIGNMENT
            start = ALIGNMENT + offset
            buffer = ctypes.create_string_buffer(size + ALIGNMENT - 1)
            padding = -ctypes.addressof(buffer) % ALIGNMENT
            base = ctypes.byref(buffer, padding)
            destination = ctypes.byref(buffer, padding + start)
            expected = marker * start + b'\xff' * written + marker * (size - start - written)
            for image, fn in zip(IMAGES, functions, strict=True):
                ctypes.memset(base, SENTINEL, size)
                fn(iterations, destination)
                actual = ctypes.string_at(base, size)
                assert actual == expected, (image, entry, offset, iterations)
                digest.update(actual)
            calls += 1
            loop_iterations += iterations
    return dict(compared_entry_calls=calls, loop_iterations=loop_iterations,
                destination_offsets=DESTINATION_OFFSETS, iteration_counts=ITERATION_COUNTS,
                store_bytes_per_iteration=store_bytes_per_iteration, output_sha256=digest.hexdigest())
