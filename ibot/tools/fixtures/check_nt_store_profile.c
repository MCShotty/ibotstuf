#define _GNU_SOURCE
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

extern const uint8_t fixture_start[], fixture_end[], fixture_return[];
extern void run_fixture(uint32_t iterations, uint32_t unused, uint8_t *destination);

struct trace {
    uint32_t *offsets;
    size_t visits;
    size_t capacity;
    int returned;
};

static _Atomic(struct trace *) active_trace;
enum { X86_DEBUG_EXCEPTION = 1, X86_TRAP_FLAG = 1 << 8 };

static void single_step(int signum, siginfo_t *info, void *context)
{
    (void)signum;
    struct trace *trace = atomic_load_explicit(&active_trace, memory_order_relaxed);
    ucontext_t *frame = context;
    greg_t *registers = frame->uc_mcontext.gregs;
    uintptr_t pc = registers[REG_RIP];

    // Some hosts report TRAP_BRKPT for a single step. The saved exception
    // vector and trap flag distinguish the debug exception from an INT3.
    if (!trace || info->si_code <= 0 || registers[REG_TRAPNO] != X86_DEBUG_EXCEPTION ||
        !(registers[REG_EFL] & X86_TRAP_FLAG))
        _Exit(2);
    if (pc == (uintptr_t)fixture_return) {
        trace->returned = registers[REG_RCX] == 0;
        registers[REG_EFL] &= ~X86_TRAP_FLAG;
        return;
    }
    if (pc < (uintptr_t)fixture_start || pc >= (uintptr_t)fixture_end || trace->visits == trace->capacity)
        _Exit(3);
    trace->offsets[trace->visits++] = pc - (uintptr_t)fixture_start;
}

int main(void)
{
    struct sigaction handler = {0};
    handler.sa_sigaction = single_step;
    handler.sa_flags = SA_SIGINFO;
    sigemptyset(&handler.sa_mask);
    if (sigaction(SIGTRAP, &handler, NULL) != 0) {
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
        if (!trace.returned)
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
