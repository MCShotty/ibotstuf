#define _GNU_SOURCE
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
    const uint32_t end_of_call = UINT32_MAX;
    uint32_t input[4];
    for (size_t fields; (fields = fread(input, sizeof(*input), 4, stdin)); ) {
        if (fields != 4)
            return 4;
        uint32_t count = input[0], first = input[1], second = input[2], alignment = input[3];
        if (count > VALUES || first > VALUES || second > VALUES ||
            (count && (!first || !second)) || (alignment != 0 && alignment != sizeof(float)))
            return 4;

        _Alignas(ALIGNMENT) float storage[VALUES + 1];
        float *values = storage + alignment / sizeof(float);
        for (size_t i = 0; i < VALUES; ++i)
            values[i] = (float)(i % 43 + 1) / 32.0f;
        uint8_t output[VALUES + 2 * PADDING];
        memset(output, SENTINEL, sizeof(output));
        uint64_t record[4] = {UINT64_MAX, UINT64_MAX, first, second};
        struct trace trace = {.offsets = offsets, .capacity = sizeof(offsets) / sizeof(*offsets)};

        atomic_store_explicit(&active_trace, &trace, memory_order_relaxed);
        uint64_t returned = run_fixture(output + PADDING, values, count, record);
        atomic_store_explicit(&active_trace, NULL, memory_order_relaxed);
        if (!trace.returned || returned != (count ? second : 0) || record[0] != (count ? first : 0) ||
            record[1] != returned || record[2] != first || record[3] != second)
            return 6;
#ifdef CHECK_LAST_SQUARE
        if (count) {
            float last = values[first - 1];
            float expected = last * last;
            if (count < sizeof(expected) || memcmp(output + PADDING, &expected, sizeof(expected)) != 0)
                return 9;
        }
#endif
        for (size_t i = 0; i < sizeof(output); ++i) {
            if ((i < PADDING || i >= PADDING + count) && output[i] != SENTINEL)
                return 7;
        }

        if (fwrite(offsets, sizeof(*offsets), trace.visits, stdout) != trace.visits ||
            fwrite(&end_of_call, sizeof(end_of_call), 1, stdout) != 1)
            return 8;
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
