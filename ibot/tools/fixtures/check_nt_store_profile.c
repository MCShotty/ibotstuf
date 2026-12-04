#define _GNU_SOURCE
#include "fixed_fixture_step.h"

#include <stdio.h>
#include <string.h>

extern void run_fixture(uint32_t iterations, uint32_t unused, uint8_t *destination);

int main(void)
{
    if (install_single_step() != 0) {
        perror("sigaction");
        return 1;
    }

    const uint32_t end_of_call = UINT32_MAX;
    uint32_t input[2];
    for (size_t fields; (fields = fread(input, sizeof(*input), 2, stdin)); ) {
        if (fields != 2 || !input[0])
            return 4;

        size_t written = input[0] * (size_t)STORE_BYTES_PER_ITERATION;
        size_t size = written + 2 * ALIGNMENT;
        uint8_t *buffer = aligned_alloc(ALIGNMENT, size);
        struct trace trace = {.capacity = 8 * (size_t)input[0] + 32};
        trace.offsets = malloc(trace.capacity * sizeof(*trace.offsets));
        if (!buffer || !trace.offsets)
            return 5;
        memset(buffer, SENTINEL, size);

        atomic_store_explicit(&active_trace, &trace, memory_order_relaxed);
        run_fixture(input[0], input[1], buffer + ALIGNMENT);
        atomic_store_explicit(&active_trace, NULL, memory_order_relaxed);
        if (!trace.returned || trace.rcx != 0)
            return 6;
        for (size_t i = 0; i < size; ++i) {
            uint8_t expected = ALIGNMENT <= i && i < ALIGNMENT + written ? 0xff : SENTINEL;
            if (buffer[i] != expected)
                return 7;
        }

        if (fwrite(trace.offsets, sizeof(*trace.offsets), trace.visits, stdout) != trace.visits ||
            fwrite(&end_of_call, sizeof(end_of_call), 1, stdout) != 1)
            return 8;
        free(trace.offsets);
        free(buffer);
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
