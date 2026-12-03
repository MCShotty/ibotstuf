/* Exercise the six compiled-in numerical fixtures with the Win64 loader and unwinder. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct row { DWORD begin, end, info; };
struct frame { unsigned stack_offset, return_rva; };
struct observation {
    unsigned pc, sp, depth;
    struct frame frames[3];
    const char *stack;
};
#include "numeric_case.h"

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static DWORD64 base;

static void fail(const char *reason, unsigned rva) {
    fprintf(stderr, "%s at fixture RVA %#x\n", reason, rva);
    exit(1);
}

static PRUNTIME_FUNCTION lookup(unsigned rva) {
    DWORD64 reported = 0;
    PRUNTIME_FUNCTION found = RtlLookupFunctionEntry(base + rva, &reported, NULL);
    for (unsigned i = 0; i < COUNT(rows); ++i) {
        if (rva < rows[i].begin || rva >= rows[i].end)
            continue;
        if (reported != base || (DWORD64)found != base + directory_rva + i * sizeof(*found))
            fail("lookup returned the wrong directory row", rva);
        if (found->BeginAddress != rows[i].begin || found->EndAddress != rows[i].end ||
            found->UnwindData != rows[i].info)
            fail("loaded directory row has the wrong bounds or unwind data", rva);
        return found;
    }
    if (found)
        fail("lookup covered a gap", rva);
    return NULL;
}

static void harness_return(void) {}

static DWORD64 return_address(const struct frame *frame) {
    return frame->return_rva ? base + frame->return_rva : (DWORD64)&harness_return;
}

static void unwind(const struct observation *state) {
    /* Rebase the observed stack and active return slots into this process. */
    BYTE storage[stack_bytes + 8] __attribute__((aligned(16)));
    BYTE *stack = storage + 8;
    memcpy(stack, state->stack, stack_bytes);
    for (unsigned i = 0; i < state->depth; ++i) {
        const struct frame *frame = &state->frames[i];
        DWORD64 target = return_address(frame);
        memcpy(stack + frame->stack_offset, &target, sizeof(target));
    }
    CONTEXT c = {0};
    c.ContextFlags = CONTEXT_FULL;
    c.Rip = base + state->pc;
    c.Rsp = (DWORD64)(stack + state->sp);
    c.Rbx = reg_first;     c.Rbp = reg_first + 1;
    c.Rsi = reg_first + 2; c.Rdi = reg_first + 3;
    c.R12 = reg_first + 4; c.R13 = reg_first + 5;
    c.R14 = reg_first + 6; c.R15 = reg_first + 7;
    for (unsigned i = 0; i < state->depth; ++i) {
        const struct frame *frame = &state->frames[i];
        PRUNTIME_FUNCTION fn = lookup((unsigned)(c.Rip - base));
        if (!fn)
            fail("active frame has no unwind entry", state->pc);
        PVOID handler_data = NULL;
        DWORD64 establisher = 0;
        if (RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, fn, &c, &handler_data, &establisher, NULL))
            fail("unexpected handler", state->pc);
        if (c.Rip != return_address(frame) || c.Rsp != (DWORD64)(stack + frame->stack_offset + 8))
            fail("unwind returned the wrong instruction or stack pointer", state->pc);
        if (c.Rbx != reg_first || c.Rbp != reg_first + 1 || c.Rsi != reg_first + 2 || c.Rdi != reg_first + 3 ||
            c.R12 != reg_first + 4 || c.R13 != reg_first + 5 || c.R14 != reg_first + 6 || c.R15 != reg_first + 7)
            fail("unwind changed a preserved register", state->pc);
    }
}

int main(void) {
    HMODULE image = LoadLibraryExW(L".\\numeric-fixture.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!image) {
        fprintf(stderr, "LoadLibraryExW failed with %lu\n", GetLastError());
        return 1;
    }
    base = (DWORD64)image;
    unsigned gaps = 0, frames = 0, returns = 0;
    for (unsigned i = 0; i < COUNT(boundaries); ++i)
        gaps += lookup(boundaries[i]) == NULL;
    for (unsigned i = 0; i < COUNT(observations); ++i) {
        unwind(&observations[i]);
        frames += observations[i].depth;
    }
    const unsigned inputs[] = {0, 1, 0x7fffffffu, 0x80000000u, 0xfffffff8u, 0xfffffff9u, UINT32_MAX};
    for (unsigned i = 0; i < COUNT(rows); ++i) {
        uint32_t (*const add_seven)(uint32_t) = (void *)(base + rows[i].begin);
        for (unsigned j = 0; j < COUNT(inputs); ++j) {
            if (add_seven(inputs[j]) != inputs[j] + 7u)
                fail("incorrect arithmetic result", rows[i].begin);
            ++returns;
        }
    }
    printf("%u %u %u %u %u\n", (unsigned)COUNT(boundaries), gaps, (unsigned)COUNT(observations), frames, returns);
    return 0;
}
