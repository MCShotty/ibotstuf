#define _GNU_SOURCE
#include "fixed_fixture_step.h"

#include <stdio.h>

extern uint32_t run_fixture(uint32_t entry, uint32_t argument);

int main(void)
{
#ifndef FIXTURE_VALUES_ONLY
    if (install_single_step() != 0) {
        perror("sigaction");
        return 1;
    }
    uint32_t offsets[1024];
#endif

    uint32_t input[2];
    for (size_t count; (count = fread(input, sizeof(*input), 2, stdin)); ) {
        if (count != 2 || input[0] >= (uintptr_t)fixture_end - (uintptr_t)fixture_start)
            return 4;

#ifdef FIXTURE_VALUES_ONLY
        uint32_t result = run_fixture(input[0], input[1]);
        if (fwrite(&result, sizeof(result), 1, stdout) != 1)
            return 5;
#else
        struct trace trace = {.offsets = offsets, .capacity = sizeof(offsets) / sizeof(*offsets)};
#ifdef TRACE_LOAD_ADDRESSES
        struct address_registers addresses[sizeof(offsets) / sizeof(*offsets)];
        trace.addresses = addresses;
#endif
        atomic_store_explicit(&active_trace, &trace, memory_order_relaxed);
        uint32_t result = run_fixture(input[0], input[1]);
        atomic_store_explicit(&active_trace, NULL, memory_order_relaxed);
        uint32_t summary[2] = {result, trace.visits};
        if (!trace.returned || fwrite(summary, sizeof(*summary), 2, stdout) != 2 ||
            fwrite(offsets, sizeof(*offsets), trace.visits, stdout) != trace.visits)
            return 5;
#ifdef TRACE_LOAD_ADDRESSES
        if (fwrite(addresses, sizeof(*addresses), trace.visits, stdout) != trace.visits)
            return 5;
#endif
#endif
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
