#define _GNU_SOURCE
#ifdef CAPTURE_READ_ARITHMETIC
#include "capture_read_result.h"
#endif
#include "fixed_fixture_step.h"

#include <stdio.h>
#include <string.h>

extern uint64_t run_fixture(uint8_t *output, const float *input, uint64_t count, uint64_t *record);

enum { VALUES = 96, ALIGNMENT = 32, PADDING = 16, SENTINEL = 0xa5 };

int main(void)
{
    if (install_single_step() != 0) {
        perror("sigaction");
        return 1;
    }

    uint32_t offsets[16384];
#ifdef SQUARE_STORE_ARENA
    uint32_t input[5];
#else
    const uint32_t end_of_call = UINT32_MAX;
    uint32_t input[4];
#endif
    const size_t argument_count = sizeof(input) / sizeof(*input);
    for (size_t fields; (fields = fread(input, sizeof(*input), argument_count, stdin)); ) {
        if (fields != argument_count)
            return 4;
        uint32_t count = input[0], first = input[1], second = input[2];
        if (count > VALUES || first > VALUES || second > VALUES || (count && (!first || !second)))
            return 4;

#ifdef SQUARE_STORE_ARENA
        uint32_t input_offset = input[3], output_offset = input[4];
        size_t inputs = count > first ? count : first;
        if (second > inputs)
            inputs = second;
        const size_t square_bytes = first * sizeof(float);
        const size_t output_bytes = count > square_bytes ? count : square_bytes;
        _Alignas(ALIGNMENT) uint8_t arena[SQUARE_STORE_ARENA];
        if (input_offset % sizeof(float) || input_offset + inputs * sizeof(float) > sizeof(arena) ||
            output_offset + output_bytes > sizeof(arena) || fread(arena, 1, sizeof(arena), stdin) != sizeof(arena))
            return 4;
        const float *values = (const float *)(arena + input_offset);
        uint8_t *output = arena + output_offset;
#else
        const uint32_t alignment = input[3];
        if (alignment != 0 && alignment != sizeof(float))
            return 4;
        _Alignas(ALIGNMENT) float storage[VALUES + 1];
        float *values = storage + alignment / sizeof(float);
#ifdef CAPTURE_READ_ARITHMETIC
        if (fread(values, sizeof(*values), VALUES, stdin) != VALUES)
            return 4;
        result_count = 0;
#else
        for (size_t i = 0; i < VALUES; ++i)
            values[i] = (float)(i % 43 + 1) / 32.0f;
#endif
        uint8_t output_storage[VALUES + 2 * PADDING];
        memset(output_storage, SENTINEL, sizeof(output_storage));
        uint8_t *output = output_storage + PADDING;
#endif
        uint64_t record[4] = {UINT64_MAX, UINT64_MAX, first, second};
        struct trace trace = {.offsets = offsets, .capacity = sizeof(offsets) / sizeof(*offsets)};
#ifdef TRACE_VECTOR_FRAME
        int32_t depth[sizeof(offsets) / sizeof(*offsets)];
        trace.depth = depth;
#endif

        atomic_store_explicit(&active_trace, &trace, memory_order_relaxed);
        uint64_t returned = run_fixture(output, values, count, record);
        atomic_store_explicit(&active_trace, NULL, memory_order_relaxed);
        if (!trace.returned || returned != (count ? second : 0) || record[0] != (count ? first : 0) ||
            record[1] != returned || record[2] != first || record[3] != second)
            return 6;

#ifdef SQUARE_STORE_ARENA
        const uint32_t instruction_count = trace.visits;
        if (fwrite(&instruction_count, sizeof(instruction_count), 1, stdout) != 1 ||
            fwrite(offsets, sizeof(*offsets), trace.visits, stdout) != trace.visits ||
            fwrite(arena, 1, sizeof(arena), stdout) != sizeof(arena))
            return 8;
#else
#ifdef CHECK_LAST_SQUARE
        if (count) {
            float last = values[first - 1];
            float expected = last * last;
            if (count < sizeof(expected) || memcmp(output, &expected, sizeof(expected)) != 0)
                return 9;
        }
#endif
#ifdef CHECK_LAST_FMA
        if (count && (!result_count || result_samples[result_count - 1][0] != 1 ||
            memcmp(output, &result_samples[result_count - 1][1], sizeof(float)) != 0))
            return 9;
#endif
        for (size_t i = 0; i < sizeof(output_storage); ++i) {
            if ((i < PADDING || i >= PADDING + count) && output_storage[i] != SENTINEL)
                return 7;
        }

        if (fwrite(offsets, sizeof(*offsets), trace.visits, stdout) != trace.visits ||
            fwrite(&end_of_call, sizeof(end_of_call), 1, stdout) != 1)
            return 8;
#ifdef TRACE_VECTOR_FRAME
        uint32_t residue = trace.entry_sp & 31;
        if (fwrite(&residue, sizeof(residue), 1, stdout) != 1 ||
            fwrite(depth, sizeof(*depth), trace.visits, stdout) != trace.visits)
            return 8;
#endif
#ifdef CAPTURE_READ_ARITHMETIC
        if (fwrite(&result_count, sizeof(result_count), 1, stdout) != 1)
            return 8;
        for (uint32_t i = 0; i < result_count; ++i) {
            size_t count = 1 + result_samples[i][0];
            if (fwrite(result_samples[i], sizeof(uint32_t), count, stdout) != count)
                return 8;
        }
#endif
#endif
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
