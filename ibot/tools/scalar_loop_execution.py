"""Execute the fixed scalar-loop PE and its reconstructed entry points on the x86-64 host."""

import ctypes
import hashlib
from itertools import product
from pathlib import Path
import struct
import subprocess


WRAPPER = Path(__file__).with_name('fixtures') / 'check_scalar_dependency_loop.S'
INPUTS = (0, 1, -7, 1234, (1 << 24) + 1, -(1 << 24) - 3, (1 << 31) - 1, -(1 << 31))


def check_hardware(directory, text, source_offsets, linked, linked_offsets, *, double, invariant, diamond=False):
    (directory / 'scalar-source.bin').write_bytes(text)
    (directory / 'scalar-linked.bin').write_bytes(linked)
    definitions = [f'-D{image}_{name.upper()}={offset}' for image, offsets in
                   (('SOURCE', source_offsets), ('LINKED', linked_offsets)) for name, offset in offsets.items()]
    library = directory / 'scalar-host.so'
    subprocess.run(['cc', '-shared', '-nostdlib', f'-DOBSERVE_R9={int(diamond)}', *definitions,
                    '-o', library, WRAPPER], cwd=directory, check=True)
    handle = ctypes.CDLL(str(library))
    dest, accumulator, width = (5, 4, 8) if double else (1, 2, 4)
    digest = hashlib.sha256()
    calls = 0
    for entry in ('driver', 'kernel'):
        pair = [getattr(handle, f'{image}_{entry}') for image in ('source', 'linked')]
        for fn in pair:
            fn.argtypes, fn.restype = (ctypes.c_void_p, ctypes.c_void_p), None
        for seed, integer, iterations, rounding in product(range(2), INPUTS, (1, 2, 51), range(4)):
            vectors = hashlib.shake_256(bytes([seed])).digest(512)
            if diamond:
                # The overwrite arm imports its low scalar from this source operand.
                vectors = vectors[:16] + struct.pack('<f', -3.5) + vectors[20:]
            mxcsr = 0x1f80 | (rounding << 13) | seed
            state = vectors + struct.pack('<QII', iterations, integer & 0xffffffff, mxcsr)
            results = []
            for fn in pair:
                out = ctypes.create_string_buffer(556 if diamond else 548)
                fn(state, out)
                results.append(out.raw)
            original, actual = results
            assert original == actual, (entry, seed, integer, iterations, rounding)
            returned, count, stack_delta, _, status = struct.unpack_from('<4QI', actual, 512)
            assert (count, stack_delta, status & ~63) == (0, 0, mxcsr & ~63)
            assert actual[15*32:16*32] == vectors[15*32:16*32]
            overwrite = diamond and integer % 2 == 0
            if diamond:
                measured, = struct.unpack_from('<Q', actual, 548)
                assert measured == iterations * (1 if overwrite else 2)
            upper = 16 if invariant or overwrite else 0
            for reg in (dest, accumulator):
                assert actual[32*reg+width:32*reg+16] == vectors[upper+width:upper+16]
                assert actual[32*reg+16:32*reg+32] == bytes(16)
            scalar = actual[32*accumulator:32*accumulator+width]
            assert returned == int.from_bytes(scalar, 'little')
            if overwrite or abs(integer) <= 1234:
                assert scalar == struct.pack('<d' if double else '<f', 12.25 if overwrite else integer * integer)
            # A caller's final ADD RSP can set flags from the host stack address.
            # The comparison above checks those flags on the same frame.
            digest.update(actual[:536] + actual[544:])
            calls += 1
    return dict(compared_entry_calls=calls, loop_iterations=sum((1, 2, 51)) * (calls // 3),
                vector_bits_per_call=16*256, rounding_modes=4, state_sha256=digest.hexdigest())
