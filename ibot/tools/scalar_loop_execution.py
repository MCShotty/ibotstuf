"""Execute the fixed scalar-loop PE and its reconstructed entry points on the x86-64 host."""

import ctypes
import hashlib
from functools import lru_cache
from itertools import product
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_INS_CALL, X86_INS_RET, X86_OP_IMM


WRAPPER = Path(__file__).with_name('fixtures') / 'check_scalar_dependency_loop.S'
INPUTS = (0, 1, -7, 1234, (1 << 24) + 1, -(1 << 24) - 3, (1 << 31) - 1, -(1 << 31))
STACK_PATTERN = 0x6db579e1ca03f84b


def round_integer_to_binary32(value, mode):
    """Round an exact integer from this loop to binary32 using the MXCSR rounding direction."""
    if value == 0:
        return 0, 0, False
    magnitude = abs(value)
    unit = 1 << max(0, magnitude.bit_length() - 24)
    significand, remainder = divmod(magnitude, unit)
    if mode == 0:
        increment = 2 * remainder > unit or (2 * remainder == unit and significand % 2 == 1)
    else:
        increment = remainder != 0 and ((mode == 1 and value < 0) or (mode == 2 and value > 0))
    rounded = (significand + increment) * unit
    exponent = rounded.bit_length() - 1
    fraction = ((rounded << 23) >> exponent) & 0x7fffff
    bits = ((value < 0) << 31) | ((exponent + 127) << 23) | fraction
    return bits, -rounded if value < 0 else rounded, remainder != 0


@lru_cache(maxsize=None)
def stack_loop_result(integer, iterations, rounding, feedback):
    inexact = False
    for _ in range(iterations):
        _, number, converted = round_integer_to_binary32(integer, rounding)
        bits, _, multiplied = round_integer_to_binary32(number * number, rounding)
        inexact |= converted or multiplied
        if feedback:
            integer = bits
    return bits, inexact


def direct_kernel_call(code, offsets):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    calls = []
    start = offsets['driver']
    for row in decoder.disasm(code[start:], start):
        if row.id == X86_INS_CALL:
            assert row.operands[0].type == X86_OP_IMM and row.operands[0].imm == offsets['kernel']
            calls.append((row.address, row.operands[0].imm))
        if row.id == X86_INS_RET:
            break
    else:
        raise AssertionError('Missing return in the scalar-loop caller')
    call, = calls
    return call


def state_library(directory, text, source_offsets, linked, linked_offsets, *options):
    (directory / 'scalar-source.bin').write_bytes(text)
    (directory / 'scalar-linked.bin').write_bytes(linked)
    definitions = [f'-D{image}_{name.upper()}={offset}' for image, offsets in
                   (('SOURCE', source_offsets), ('LINKED', linked_offsets)) for name, offset in offsets.items()]
    library = directory / 'scalar-host.so'
    subprocess.run(['cc', '-shared', '-nostdlib', *options, *definitions, '-o', library, WRAPPER], cwd=directory, check=True)
    return ctypes.CDLL(str(library))


def entry_pair(handle, entry):
    pair = [getattr(handle, f'{image}_{entry}') for image in ('source', 'linked')]
    for fn in pair:
        fn.argtypes, fn.restype = (ctypes.c_void_p, ctypes.c_void_p), None
    return pair


def matching_state(pair, state, size, case):
    results = []
    for fn in pair:
        out = ctypes.create_string_buffer(size)
        fn(state, out)
        results.append(out.raw)
    assert results[0] == results[1], case
    return results[1]


def check_hardware(directory, text, source_offsets, linked, linked_offsets, *, double, invariant, diamond=False,
                   stack_source=None):
    stack = stack_source is not None
    output_size = 548 + 8 * (diamond or stack) + 8 * stack
    extra = {}
    if stack:
        extra['direct_calls'] = dict(source=direct_kernel_call(text, source_offsets), linked=direct_kernel_call(linked, linked_offsets))
    handle = state_library(directory, text, source_offsets, linked, linked_offsets, f'-DOBSERVE_R9={int(diamond or stack)}',
                           f'-DOBSERVE_STACK={int(stack)}')
    dest, accumulator, width = (5, 4, 8) if double else (1, 2, 4)
    digest = hashlib.sha256()
    calls = 0
    for entry in ('driver', 'kernel'):
        pair = entry_pair(handle, entry)
        for seed, integer, iterations, rounding in product(range(2), INPUTS, (1, 2, 51), range(4)):
            vectors = hashlib.shake_256(bytes([seed])).digest(512)
            if diamond:
                # The overwrite arm imports its low scalar from this source operand.
                vectors = vectors[:16] + struct.pack('<f', -3.5) + vectors[20:]
            mxcsr = 0x1f80 | (rounding << 13) | seed
            state = vectors + struct.pack('<QII', iterations, integer & 0xffffffff, mxcsr)
            actual = matching_state(pair, state, output_size, (entry, seed, integer, iterations, rounding))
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
            if stack:
                feedback = stack_source == 'feedback'
                bits, inexact = stack_loop_result(integer, iterations, rounding, feedback)
                assert returned == bits and status == (mxcsr | (int(inexact) << 5))
                r9, slot = struct.unpack_from('<QQ', actual, 548)
                assert r9 == (bits if feedback else STACK_PATTERN)
                expected_slot = STACK_PATTERN
                if entry == 'kernel':
                    stored = bits if feedback else integer & 0xffffffff
                    expected_slot = (STACK_PATTERN & ~0xffffffff) | stored
                assert slot == expected_slot
            elif overwrite or abs(integer) <= 1234:
                assert scalar == struct.pack('<d' if double else '<f', 12.25 if overwrite else integer * integer)
            # A caller's final ADD RSP can set flags from the host stack address.
            # The comparison above checks those flags on the same frame.
            digest.update(actual[:536] + actual[544:])
            calls += 1
    return dict(compared_entry_calls=calls, loop_iterations=sum((1, 2, 51)) * (calls // 3),
                vector_bits_per_call=16*256, rounding_modes=4, state_sha256=digest.hexdigest(), **extra)
