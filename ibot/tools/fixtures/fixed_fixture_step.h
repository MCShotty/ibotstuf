#ifndef FIXED_FIXTURE_STEP_H
#define FIXED_FIXTURE_STEP_H

#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <ucontext.h>

extern const uint8_t fixture_start[], fixture_end[], fixture_return[];

#ifdef TRACE_LOAD_ADDRESSES
struct address_registers {
    uint64_t r10, rdx;
};
#endif

struct trace {
    uint32_t *offsets;
    size_t visits;
    size_t capacity;
    int returned;
    uint64_t rcx;
#ifdef TRACE_VECTOR_FRAME
    uintptr_t entry_sp;
    int32_t *depth;
#endif
#ifdef TRACE_LOAD_ADDRESSES
    struct address_registers *addresses;
#endif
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
        trace->returned = 1;
        trace->rcx = registers[REG_RCX];
        registers[REG_EFL] &= ~X86_TRAP_FLAG;
        return;
    }
    if (pc < (uintptr_t)fixture_start || pc >= (uintptr_t)fixture_end || trace->visits == trace->capacity)
        _Exit(3);
#ifdef TRACE_VECTOR_FRAME
    if (trace->visits == 0)
        trace->entry_sp = registers[REG_RSP];
    trace->depth[trace->visits] = (int32_t)(trace->entry_sp - (uintptr_t)registers[REG_RSP]);
#endif
#ifdef CAPTURE_READ_ARITHMETIC
    capture_read_result(pc - (uintptr_t)fixture_start, frame);
#endif
#ifdef TRACE_LOAD_ADDRESSES
    trace->addresses[trace->visits] = (struct address_registers){registers[REG_R10], registers[REG_RDX]};
#endif
    trace->offsets[trace->visits++] = pc - (uintptr_t)fixture_start;
}

static int install_single_step(void)
{
    struct sigaction handler = {0};
    handler.sa_sigaction = single_step;
    handler.sa_flags = SA_SIGINFO;
    sigemptyset(&handler.sa_mask);
    return sigaction(SIGTRAP, &handler, NULL);
}

#endif
