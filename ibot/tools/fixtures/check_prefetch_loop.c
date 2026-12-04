#define _GNU_SOURCE
#include "fixed_fixture_step.h"

#include <stdio.h>

extern uint32_t run_fixture(uint32_t entry, uint32_t count, uint32_t seed, const uint32_t *values);

int main(void)
{
    if (install_single_step() != 0) {
        perror("sigaction");
        return 1;
    }

    uint32_t values[1024];
    for (uint32_t i = 0; i < sizeof(values) / sizeof(*values); ++i)
        values[i] = (i - 16) * UINT32_C(0x9e3779b9) + UINT32_C(0x10203040);

    uint32_t input[3], offsets[4096];
    for (size_t fields; (fields = fread(input, sizeof(*input), 3, stdin)); ) {
        if (fields != 3 || input[0] >= (uintptr_t)fixture_end - (uintptr_t)fixture_start || input[1] > 128)
            return 4;
        struct trace trace = {.offsets = offsets, .capacity = sizeof(offsets) / sizeof(*offsets)};
        atomic_store_explicit(&active_trace, &trace, memory_order_relaxed);
        uint32_t result = run_fixture(input[0], input[1], input[2], values + 16);
        atomic_store_explicit(&active_trace, NULL, memory_order_relaxed);
        if (!trace.returned || trace.rcx != 0)
            return 5;

        const uint32_t header[2] = {result, trace.visits};
        if (fwrite(header, sizeof(*header), 2, stdout) != 2 ||
            fwrite(offsets, sizeof(*offsets), trace.visits, stdout) != trace.visits)
            return 6;
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
