"""Measure the indexed store fixture's hardware paths and guarded output bytes."""

from collections import Counter
import ctypes
import hashlib
from itertools import product
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM, X86_REG_R11, X86_REG_RDI

from .audit_intel_competing_read_loops import INPUTS
from .audit_intel_compiled_vectorizer_admission import expected_byte
from .vector_read_paths import run_fixture_trace


ARENA_BYTES = 1024
WORD_BYTES = 4
COUNTS = ((0, 0, 0), (0, 9, 7), (32, 7, 8), (7, 8, 9), (8, 9, 7), (48, 9, 9), (64, 16, 17), (11, 17, 15),
          (41, 15, 16))
ADJACENT_COUNTS = ((32, 7, 8), (8, 9, 7), (64, 16, 17))
ALIGNMENTS = (0, 4)


def _measure(directory, image, entry, calls, square, *, copy_last_to_first=False, fixture_base=None):
    fmaf = ctypes.CDLL('libm.so.6').fmaf
    fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
    numerical = bytes(expected_byte(x, 16, fmaf, arithmetic=True) for x in INPUTS)
    word_values = b''.join(struct.pack('<f', x * x if square else x) for x in INPUTS)
    source_values = struct.pack(f'<{len(INPUTS)}f', *INPUTS)
    request = bytearray()
    cases = []
    for count, first, second, input_alignment, output_alignment, adjacent in calls:
        input_bytes = max(count, first, second) * WORD_BYTES
        written_words = first if count else 0
        output_bytes = max(count, written_words * WORD_BYTES)
        output_offset = 32 + output_alignment
        input_offset = output_offset + output_bytes if adjacent else 512 + input_alignment
        assert input_offset % 32 == input_alignment
        initial = bytearray(b'\xa5' * ARENA_BYTES)
        initial[input_offset:input_offset+input_bytes] = source_values[:input_bytes]
        expected = initial.copy()
        expected[output_offset:output_offset+count] = numerical[:count]
        expected[output_offset:output_offset+written_words*WORD_BYTES] = word_values[:written_words*WORD_BYTES]
        if copy_last_to_first and written_words:
            last = (written_words - 1) * WORD_BYTES
            expected[output_offset:output_offset+WORD_BYTES] = word_values[last:last+WORD_BYTES]
        request.extend(struct.pack('<5I', count, first, second, input_offset, output_offset))
        request.extend(initial)
        cases.append((input_offset, input_bytes, output_offset, output_bytes, written_words, expected))

    data = run_fixture_trace(directory, image, entry, request, f'-DSQUARE_STORE_ARENA={ARENA_BYTES}',
                             fixture_base=fixture_base)
    paths, comparisons = [], []
    expected_digest, actual_digest = hashlib.sha256(), hashlib.sha256()
    cursor = 0
    for input_offset, input_bytes, output_offset, output_bytes, words, expected in cases:
        count, = struct.unpack_from('<I', data, cursor)
        path = struct.unpack_from(f'<{count}I', data, cursor + 4)
        cursor += (count + 1) * 4
        actual = data[cursor:cursor+ARENA_BYTES]
        assert len(actual) == ARENA_BYTES and path and path[0] == entry
        cursor += ARENA_BYTES
        expected_digest.update(expected)
        actual_digest.update(actual)
        tail = output_offset + words * WORD_BYTES
        end = output_offset + output_bytes
        errors = [(index, wanted, got) for index, ((wanted,), (got,)) in enumerate(zip(
            struct.iter_unpack('<I', expected[output_offset:tail]), struct.iter_unpack('<I', actual[output_offset:tail]),
            strict=True)) if wanted != got]
        first_difference = next((i for i, (want, got) in enumerate(zip(expected, actual, strict=True)) if want != got), None)
        comparisons.append(dict(output_bytes=output_bytes, words_checked=words, mismatching_words=len(errors),
                                first_word_mismatch=errors[0] if errors else None,
                                numerical_tail_bytes=end-tail, numerical_tail_matches=actual[tail:end] == expected[tail:end],
                                input_unchanged=actual[input_offset:input_offset+input_bytes] ==
                                expected[input_offset:input_offset+input_bytes],
                                outside_output_matches=actual[:output_offset] == expected[:output_offset] and
                                actual[end:] == expected[end:], first_difference=first_difference))
        paths.append(path)
    assert cursor == len(data)
    return paths, comparisons, expected_digest.hexdigest(), actual_digest.hexdigest()


def trace_store_calls(directory, image, entry, calls, *, square=True, copy_last_to_first=False, fixture_base=None):
    """Trace a profile workload while checking its full output and boundary bytes."""
    paths, comparisons, _, _ = _measure(directory, image, entry, [(*call, 0, False) for call in calls], square,
                                        copy_last_to_first=copy_last_to_first, fixture_base=fixture_base)
    assert all(case['first_difference'] is None for case in comparisons), comparisons
    return paths


def _store_slots(image, entry, size):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    rows = list(decoder.disasm(image[entry:entry+size], entry))
    assert sum(row.size for row in rows) == size
    slots = []
    for row in rows:
        if row.mnemonic.startswith('vmov') and len(row.operands) == 2:
            destination = row.operands[0]
            if (destination.type == X86_OP_MEM and destination.mem.base in (X86_REG_RDI, X86_REG_R11) and
                    destination.size in (4, 32)):
                slots.append((row.address, destination.size // WORD_BYTES))
    return slots


def check_store_paths(directory, image, entry, size, *, square=True, copy_last_to_first=False, fixture_base=None):
    """Compare each indexed float store and the surrounding memory against the source semantics."""
    calls = [(*counts, input_alignment, output_alignment, False)
             for counts, input_alignment, output_alignment in product(COUNTS, ALIGNMENTS, ALIGNMENTS)]
    for (count, first, second), out in product(ADJACENT_COUNTS, ALIGNMENTS):
        calls.append((count, first, second, (out + max(count, first * WORD_BYTES)) % 32, out, True))
    paths, comparisons, expected_sha256, actual_sha256 = _measure(directory, image, entry, calls, square,
                                                                 copy_last_to_first=copy_last_to_first,
                                                                 fixture_base=fixture_base)
    slots = _store_slots(image, entry, size)
    cases = []
    for call, path, comparison in zip(calls, paths, comparisons, strict=True):
        count, first, second, input_alignment, output_alignment, adjacent = call
        visits = Counter(path)
        cases.append(dict(numerical_bytes=count, store_trips=first, other_read_trips=second, input_alignment=input_alignment,
                          output_alignment=output_alignment, adjacent=adjacent, store_visits=[visits[pc] for pc, _ in slots],
                          **comparison))
    return dict(store_slots=slots, cases=cases, matching_cases=sum(case['first_difference'] is None for case in cases),
                expected_memory_sha256=expected_sha256, actual_memory_sha256=actual_sha256)
